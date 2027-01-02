import base64
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "fuzz_campaign.sh"
TARGETS = (
    "fuzz_jsonrpc",
    "fuzz_token",
    "fuzz_policy",
    "fuzz_yaml",
    "fuzz_config",
    "fuzz_resp",
)


FAKE_CARGO = r"""#!/usr/bin/env python3
import os
import pathlib
import sys

args = sys.argv[1:]
targets = {
    "fuzz_jsonrpc",
    "fuzz_token",
    "fuzz_policy",
    "fuzz_yaml",
    "fuzz_config",
    "fuzz_resp",
}
if len(args) < 2 or args[0] != "fuzz":
    raise SystemExit(2)
if args[1] == "build":
    raise SystemExit(0)
if args[1] != "run":
    raise SystemExit(2)
target = next((arg for arg in args if arg in targets), None)
if target is None:
    raise SystemExit(2)
artifact = next(
    (arg.split("=", 1)[1] for arg in args if arg.startswith("-artifact_prefix=")),
    None,
)
if artifact is None:
    raise SystemExit(2)
pathlib.Path(artifact).mkdir(parents=True, exist_ok=True)
if os.environ.get("FAKE_CARGO_INFRA_ERROR") in ("1", target):
    raise SystemExit(2)
target_index = args.index(target)
if target_index + 1 < len(args) and args[target_index + 1] != "--":
    input_path = pathlib.Path(args[target_index + 1])
    if input_path.is_dir():
        (input_path / "fake-corpus").write_bytes(b"new coverage")
if os.environ.get("FAKE_CARGO_CRASH") in ("1", target):
    pathlib.Path(artifact, "crash-fake").write_bytes(b"fake crash")
    raise SystemExit(1)
raise SystemExit(0)
"""


class FuzzCampaignTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.work = Path(self.tempdir.name)
        self.cargo = self.work / "fake-cargo"
        self.cargo.write_text(FAKE_CARGO, encoding="utf-8")
        self.cargo.chmod(0o755)
        self.env = os.environ.copy()
        self.env.update(
            {
                "CARGO_BIN": str(self.cargo),
                "FUZZ_DURATION_SECONDS": "1",
                "FUZZ_CORPUS_DIR": str(self.work / "corpus"),
                "FUZZ_ARTIFACT_DIR": str(self.work / "artifacts"),
                "FUZZ_INJECTED_DIR": str(self.work / "injected"),
            }
        )
        self.env.pop("FUZZ_SEED_BASE64", None)
        self.env.pop("FAKE_CARGO_CRASH", None)
        self.env.pop("FAKE_CARGO_INFRA_ERROR", None)

    def run_campaign(self, *targets: str, env: dict[str, str] | None = None):
        command_env = self.env.copy()
        if env:
            command_env.update(env)
        return subprocess.run(
            ["bash", str(SCRIPT), *targets],
            cwd=ROOT,
            env=command_env,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_normal_campaign_passes_and_writes_corpus(self) -> None:
        result = self.run_campaign()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("all fuzz targets passed", result.stdout)
        for target in TARGETS:
            corpus = self.work / "corpus" / target
            self.assertTrue((corpus / "fake-corpus").is_file(), target)
        self.assertTrue(
            (self.work / "corpus" / "fuzz_yaml" / "bundled-allow-readonly.yaml").is_file()
        )
        self.assertTrue(
            (self.work / "corpus" / "fuzz_config" / "bundled-example.toml").is_file()
        )

    def test_crash_is_nonzero_and_preserves_artifact(self) -> None:
        result = self.run_campaign(
            "fuzz_jsonrpc", env={"FAKE_CARGO_CRASH": "fuzz_jsonrpc"}
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("FAILURES DETECTED", result.stderr)
        self.assertTrue(
            (self.work / "artifacts" / "fuzz_jsonrpc" / "crash-fake").is_file()
        )

    def test_injected_seed_is_a_red_test_with_input_artifact(self) -> None:
        seed = b"known panic input"
        result = self.run_campaign(
            "fuzz_jsonrpc",
            env={
                "FAKE_CARGO_CRASH": "1",
                "FUZZ_SEED_BASE64": base64.b64encode(seed).decode("ascii"),
            },
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("crashed as expected", result.stderr)
        artifact = self.work / "artifacts" / "fuzz_jsonrpc" / "injected-seed"
        self.assertEqual(artifact.read_bytes(), seed)

    def test_infrastructure_failure_is_not_reported_as_a_crash(self) -> None:
        seed = b"known panic input"
        result = self.run_campaign(
            "fuzz_jsonrpc",
            env={
                "FAKE_CARGO_INFRA_ERROR": "1",
                "FUZZ_SEED_BASE64": base64.b64encode(seed).decode("ascii"),
            },
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("seed replay failed", result.stderr)
        self.assertNotIn("crashed as expected", result.stderr)
        artifact_dir = self.work / "artifacts" / "fuzz_jsonrpc"
        self.assertFalse((artifact_dir / "crash-fake").exists())
        self.assertEqual((artifact_dir / "injected-seed").read_bytes(), seed)

    def test_non_crashing_seed_still_fails_and_preserves_input(self) -> None:
        seed = b"not a crash"
        result = self.run_campaign(
            "fuzz_jsonrpc",
            env={"FUZZ_SEED_BASE64": base64.b64encode(seed).decode("ascii")},
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("did not trigger a crash", result.stderr)
        artifact = self.work / "artifacts" / "fuzz_jsonrpc" / "injected-seed"
        self.assertEqual(artifact.read_bytes(), seed)

    def test_new_run_does_not_inherit_stale_crash_artifacts(self) -> None:
        crashed = self.run_campaign(
            "fuzz_jsonrpc", env={"FAKE_CARGO_CRASH": "fuzz_jsonrpc"}
        )
        self.assertEqual(crashed.returncode, 1, crashed.stderr)
        artifact = self.work / "artifacts" / "fuzz_jsonrpc" / "crash-fake"
        self.assertTrue(artifact.is_file())

        passed = self.run_campaign("fuzz_jsonrpc")
        self.assertEqual(passed.returncode, 0, passed.stderr)
        self.assertFalse(artifact.exists())

    def test_invalid_target_and_seed_are_rejected_before_build(self) -> None:
        unknown = self.run_campaign("not_a_target")
        self.assertEqual(unknown.returncode, 2)
        self.assertIn("unknown target", unknown.stderr)

        invalid_seed = self.run_campaign(
            "fuzz_jsonrpc", env={"FUZZ_SEED_BASE64": "not base64!"}
        )
        self.assertEqual(invalid_seed.returncode, 2)
        self.assertIn("could not decode", invalid_seed.stderr)

        invalid_duration = self.run_campaign(
            "fuzz_jsonrpc", env={"FUZZ_DURATION_SECONDS": "0"}
        )
        self.assertEqual(invalid_duration.returncode, 2)
        self.assertIn("FUZZ_DURATION_SECONDS", invalid_duration.stderr)


if __name__ == "__main__":
    unittest.main()
