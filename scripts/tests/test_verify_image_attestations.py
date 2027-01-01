import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "verify_image_attestations.py"
PROVENANCE = "https://slsa.dev/provenance/v1"
SBOM = "https://spdx.dev/Document"
PREDICATES = {
    PROVENANCE: {"buildDefinition": {"buildType": "test"}},
    SBOM: {"packages": [{"name": "test"}]},
}


def write_archive(path: Path, predicates: dict | None, subject: str | None = None) -> None:
    """Write a type=oci build archive; `predicates=None` means no attestations."""
    files: dict[str, bytes] = {}

    def blob(value: object) -> str:
        data = json.dumps(value).encode()
        digest = hashlib.sha256(data).hexdigest()
        files[f"blobs/sha256/{digest}"] = data
        return f"sha256:{digest}"

    top = image = blob({"layers": []})
    if predicates is not None:
        layers = []
        for predicate_type, predicate in predicates.items():
            described = (subject or image).removeprefix("sha256:")
            statement = {
                "predicateType": predicate_type,
                "subject": [{"digest": {"sha256": described}}],
                "predicate": predicate,
            }
            layers.append({"digest": blob(statement)})
        top = blob(
            {
                "manifests": [
                    {"digest": image, "platform": {"os": "linux", "architecture": "amd64"}},
                    {
                        "digest": blob({"layers": layers}),
                        "platform": {"os": "unknown", "architecture": "unknown"},
                        "annotations": {
                            "vnd.docker.reference.type": "attestation-manifest",
                            "vnd.docker.reference.digest": image,
                        },
                    },
                ]
            }
        )
    files["index.json"] = json.dumps({"manifests": [{"digest": top}]}).encode()
    with tarfile.open(path, "w") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))


class VerifyImageAttestationsTests(unittest.TestCase):
    def run_script(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args], capture_output=True, text=True
        )

    def check(self, predicates, platform="linux/amd64", subject=None):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "image.tar"
            write_archive(path, predicates, subject)
            return self.run_script("oci", str(path), "--platform", platform)

    def test_accepts_provenance_and_sbom(self) -> None:
        result = self.check(PREDICATES)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("provenance=yes sbom=yes", result.stdout)

    def test_rejects_incomplete_attestations(self) -> None:
        cases = {
            "platform image not found": None,
            "missing SBOM and provenance": {},
            "missing SBOM": {PROVENANCE: PREDICATES[PROVENANCE]},
            "missing provenance": {SBOM: PREDICATES[SBOM]},
            "SBOM lists no packages": {**PREDICATES, SBOM: {"packages": []}},
            "provenance is empty": {**PREDICATES, PROVENANCE: {}},
        }
        for message, predicates in cases.items():
            with self.subTest(message):
                result = self.check(predicates)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(message, result.stderr)

    def test_rejects_malformed_package_lists(self) -> None:
        for packages in ("not a list", {"name": "x"}, ["x"], [{}], None):
            with self.subTest(packages=packages):
                result = self.check({**PREDICATES, SBOM: {"packages": packages}})
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("SBOM lists no packages", result.stderr)

    def test_rejects_missing_platform(self) -> None:
        result = self.check(PREDICATES, platform="linux/arm64")
        self.assertEqual(result.returncode, 1)
        self.assertIn("linux/arm64", result.stderr)

    def test_rejects_attestation_for_another_image(self) -> None:
        result = self.check(PREDICATES, subject="sha256:" + "0" * 64)
        self.assertEqual(result.returncode, 1)
        self.assertIn("does not describe", result.stderr)

    def test_registry_requires_digest_reference(self) -> None:
        result = self.run_script("registry", "example.test/image:tag", "--platform", "linux/amd64")
        self.assertEqual(result.returncode, 1)
        self.assertIn("expected REF@sha256:DIGEST", result.stderr)

    def test_containers_rejects_unpublished_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "container-images.json"
            path.write_text(json.dumps({"published": False, "images": []}), encoding="utf-8")
            result = self.run_script("containers", str(path))
        self.assertEqual(result.returncode, 1)
        self.assertIn("no published images", result.stderr)


if __name__ == "__main__":
    unittest.main()
