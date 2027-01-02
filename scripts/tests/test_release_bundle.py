import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "release_bundle.py"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_raw_target(root: Path, version: str, target: str, commit: str = "abc123") -> Path:
    raw = root / target
    raw.mkdir(parents=True)
    gateway = f"scopegate-gateway-{version}-{target}"
    cli = f"scopegatectl-{version}-{target}"
    (raw / gateway).write_bytes(f"gateway-{target}".encode())
    (raw / cli).write_bytes(f"ctl-{target}".encode())
    artifacts = []
    checks = []
    for name in [gateway, cli]:
        data = (raw / name).read_bytes()
        artifacts.append({"name": name, "sha256": sha256(data), "size": len(data)})
        checks.append(f"{sha256(data)}  {name}")
    (raw / "SHA256SUMS").write_text("\n".join(checks) + "\n", encoding="utf-8")
    manifest = {
        "version": version,
        "commit": {"full": commit + "0000", "short": commit},
        "built_utc": "2026-12-23T00:00:00Z",
        "rustc_version": "rustc test",
        "target": target,
        "artifacts": artifacts,
    }
    (raw / "release-manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    return raw


def write_sboms(sbom_dir: Path, version: str, targets: list[str]) -> None:
    sbom_dir.mkdir(parents=True)
    names = []
    for target in targets:
        names.extend([f"scopegate-gateway-{version}-{target}", f"scopegatectl-{version}-{target}"])
    names.append("scopegate-source")
    for name in names:
        payload = {"bomFormat": "CycloneDX", "specVersion": "1.5"}
        if name == "scopegate-source":
            payload["components"] = [{"name": "example"}]
        (sbom_dir / f"{name}.cdx.json").write_text(json.dumps(payload), encoding="utf-8")


class ReleaseBundleTests(unittest.TestCase):
    def run_script(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            text=True,
            capture_output=True,
            check=False,
        )

    def test_assemble_and_verify_multi_target_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            version = "0.5.0-beta.1"
            targets = ["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"]
            raw = root / "raw"
            for target in targets:
                write_raw_target(raw, version, target)
            sboms = root / "sboms"
            write_sboms(sboms, version, targets)
            containers = root / "container-images.json"
            containers.write_text(
                json.dumps({"version": version, "published": False, "images": []}),
                encoding="utf-8",
            )
            out = root / "bundle"
            result = self.run_script(
                "assemble",
                "--version",
                version,
                "--raw-dir",
                str(raw),
                "--sbom-dir",
                str(sboms),
                "--out-dir",
                str(out),
                "--containers-json",
                str(containers),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((out / "SHA256SUMS").is_file())
            manifest = json.loads((out / "release-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["version"], version)
            self.assertEqual(len(manifest["targets"]), 2)
            self.assertEqual(len(manifest["artifacts"]), 4)
            self.assertEqual(len(manifest["sboms"]), 5)
            self.assertEqual(manifest["containers"]["name"], "container-images.json")
            verify = self.run_script("verify", str(out), "--version", version)
            self.assertEqual(verify.returncode, 0, verify.stderr)
            self.assertIn("release_bundle: OK", verify.stdout)

            # Single-target raw build output is also verifiable.
            raw_one = write_raw_target(root / "single", version, targets[0])
            verify_raw = self.run_script("verify", str(raw_one), "--version", version)
            self.assertEqual(verify_raw.returncode, 0, verify_raw.stderr)

            # Tampering must fail verification.
            gateway = out / f"scopegate-gateway-{version}-{targets[0]}"
            gateway.write_bytes(b"tampered")
            verify_bad = self.run_script("verify", str(out))
            self.assertNotEqual(verify_bad.returncode, 0)
            self.assertIn("mismatch", verify_bad.stderr)

    def test_assemble_requires_expected_sbom(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            version = "0.5.0-beta.1"
            target = "x86_64-unknown-linux-gnu"
            raw = root / "raw"
            write_raw_target(raw, version, target)
            sboms = root / "sboms"
            sboms.mkdir()
            result = self.run_script(
                "assemble",
                "--version",
                version,
                "--raw-dir",
                str(raw),
                "--sbom-dir",
                str(sboms),
                "--out-dir",
                str(root / "bundle"),
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("missing SBOM", result.stderr)

    def test_assemble_rejects_duplicate_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            version = "0.5.0-beta.1"
            target = "x86_64-unknown-linux-gnu"
            raw = root / "raw"
            write_raw_target(raw / "one", version, target)
            write_raw_target(raw / "two", version, target)
            sboms = root / "sboms"
            write_sboms(sboms, version, [target])
            result = self.run_script(
                "assemble",
                "--version",
                version,
                "--raw-dir",
                str(raw),
                "--sbom-dir",
                str(sboms),
                "--out-dir",
                str(root / "bundle"),
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("duplicate target", result.stderr)

    def test_verify_rejects_bad_checksum(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            version = "0.5.0-beta.1"
            target = "x86_64-unknown-linux-gnu"
            raw = write_raw_target(root / "raw", version, target)
            (raw / "SHA256SUMS").write_text("0" * 64 + "  nope\n", encoding="utf-8")
            result = self.run_script("verify", str(raw))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("missing", result.stderr)

    def test_safe_name_rejects_dot_whitespace_and_drive_prefixes(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("release_bundle", SCRIPT)
        assert spec and spec.loader
        release_bundle = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(release_bundle)

        for bad in ("", "   ", ".", "./foo", "C:foo", "foo\x00bar", "../x", "/abs"):
            with self.assertRaises(release_bundle.BundleError, msg=bad):
                release_bundle.safe_name(bad)
        self.assertEqual(release_bundle.safe_name("scopegate-v0.5.0.tar.gz"), "scopegate-v0.5.0.tar.gz")

    def test_check_artifact_rejects_bool_size_and_non_hex_sha256(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("release_bundle", SCRIPT)
        assert spec and spec.loader
        release_bundle = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(release_bundle)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifact = root / "app.bin"
            artifact.write_bytes(b"a")
            digest = sha256(b"a")

            with self.assertRaises(release_bundle.BundleError):
                release_bundle.check_artifact(root, {"name": "app.bin", "sha256": digest, "size": True})
            with self.assertRaises(release_bundle.BundleError):
                release_bundle.check_artifact(root, {"name": "app.bin", "sha256": "z" * 64, "size": 1})
            with self.assertRaises(release_bundle.BundleError):
                release_bundle.check_artifact(root, {"name": "app.bin", "sha256": digest.upper(), "size": 1})


if __name__ == "__main__":
    unittest.main()
