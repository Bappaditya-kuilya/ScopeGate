#!/usr/bin/env python3
"""Assemble and verify ScopeGate release bundles.

Usage:
  python3 scripts/release_bundle.py assemble --version VERSION \
      --raw-dir DIR --sbom-dir DIR --out-dir DIR [--containers-json FILE]
  python3 scripts/release_bundle.py verify DIR [--version VERSION]

`assemble` consumes per-target outputs from scripts/build_release.sh plus
CycloneDX SBOMs and optional container metadata, validates them, copies all
release files into `out-dir`, and writes a combined `release-manifest.json`
and `SHA256SUMS`.

`verify` checks a raw single-target build directory or a combined bundle.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path, PurePosixPath

CHECKSUM_RE = re.compile(r"^([0-9a-f]{64})  (.+)$")


class BundleError(Exception):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_name(name: object) -> str:
    if not isinstance(name, str) or not name.strip() or "\x00" in name:
        raise BundleError(f"invalid file name: {name!r}")
    path = PurePosixPath(name)
    if (
        path.is_absolute()
        or not path.parts
        or any(part in {"", ".", ".."} for part in name.split("/"))
        or "\\" in name
        or ":" in name
    ):
        raise BundleError(f"unsafe file name: {name!r}")
    return name


def load_json(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise BundleError(f"missing JSON file: {path}") from exc
    except json.JSONDecodeError as exc:
        raise BundleError(f"invalid JSON in {path}: {exc}") from exc


def parse_checksums(path: Path) -> dict[str, str]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError as exc:
        raise BundleError(f"missing checksum file: {path}") from exc
    entries: dict[str, str] = {}
    for lineno, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        match = CHECKSUM_RE.match(line)
        if not match:
            raise BundleError(f"{path}:{lineno}: malformed checksum line")
        digest, name = match.groups()
        safe_name(name)
        if name in entries:
            raise BundleError(f"{path}:{lineno}: duplicate checksum entry for {name}")
        entries[name] = digest
    if not entries:
        raise BundleError(f"{path}: no checksum entries")
    return entries


def check_artifact(base: Path, entry: object) -> dict[str, object]:
    if not isinstance(entry, dict):
        raise BundleError(f"{base}: artifact entry is not an object")
    name = safe_name(entry.get("name"))
    expected_hash = entry.get("sha256")
    expected_size = entry.get("size")
    if not isinstance(expected_hash, str) or len(expected_hash) != 64:
        raise BundleError(f"{base}: invalid sha256 for {name}")
    if not isinstance(expected_size, int) or expected_size < 0:
        raise BundleError(f"{base}: invalid size for {name}")
    path = base / name
    if not path.is_file():
        raise BundleError(f"{base}: missing file {name}")
    actual_size = path.stat().st_size
    if actual_size != expected_size:
        raise BundleError(f"{base}: size mismatch for {name} ({actual_size} != {expected_size})")
    actual_hash = sha256_file(path)
    if actual_hash != expected_hash:
        raise BundleError(f"{base}: sha256 mismatch for {name}")
    return entry


def verify_checksum_entries(base: Path, checksum_file: Path) -> set[str]:
    entries = parse_checksums(checksum_file)
    for name, expected in entries.items():
        path = base / name
        if not path.is_file():
            raise BundleError(f"{checksum_file}: listed file missing: {name}")
        actual = sha256_file(path)
        if actual != expected:
            raise BundleError(f"{checksum_file}: sha256 mismatch for {name}")
    return set(entries.keys())


def verify_manifest(base: Path, version: str | None = None) -> tuple[dict[str, object], int, int]:
    manifest_path = base / "release-manifest.json"
    manifest = load_json(manifest_path)
    if not isinstance(manifest, dict):
        raise BundleError(f"{manifest_path}: manifest must be a JSON object")
    found_version = manifest.get("version")
    if not isinstance(found_version, str) or not found_version:
        raise BundleError(f"{manifest_path}: missing version")
    if version is not None and found_version != version:
        raise BundleError(f"{manifest_path}: version {found_version} != expected {version}")

    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        raise BundleError(f"{manifest_path}: artifacts must be a non-empty list")
    artifact_names: set[str] = set()
    for entry in artifacts:
        checked = check_artifact(base, entry)
        name = str(checked["name"])
        if name in artifact_names:
            raise BundleError(f"{manifest_path}: duplicate artifact {name}")
        artifact_names.add(name)

    sbom_names: set[str] = set()
    sboms = manifest.get("sboms")
    if sboms is not None:
        if not isinstance(sboms, list):
            raise BundleError(f"{manifest_path}: sboms must be a list")
        for entry in sboms:
            checked = check_artifact(base, entry)
            name = str(checked["name"])
            if name in sbom_names or name in artifact_names:
                raise BundleError(f"{manifest_path}: duplicate file {name}")
            sbom_names.add(name)

    required_checksum_names = artifact_names | sbom_names
    combined_shape = any(key in manifest for key in ("targets", "sboms", "containers"))
    if combined_shape:
        required_checksum_names.add("release-manifest.json")
    containers = manifest.get("containers")
    if containers is not None:
        if not isinstance(containers, dict):
            raise BundleError(f"{manifest_path}: containers must be an object")
        checked = check_artifact(base, containers)
        name = str(checked["name"])
        if name in artifact_names or name in sbom_names:
            raise BundleError(f"{manifest_path}: duplicate file {name}")
        required_checksum_names.add(name)

    checksum_file = base / "SHA256SUMS"
    checksum_names = verify_checksum_entries(base, checksum_file)
    missing = sorted(required_checksum_names - checksum_names)
    if missing:
        raise BundleError(f"{checksum_file}: missing entries for {missing}")

    targets = manifest.get("targets")
    target_count = 1
    if targets is not None:
        if not isinstance(targets, list) or not targets:
            raise BundleError(f"{manifest_path}: targets must be a non-empty list")
        target_count = len(targets)
        seen_targets: set[str] = set()
        for target in targets:
            if not isinstance(target, dict):
                raise BundleError(f"{manifest_path}: target entry must be an object")
            target_name = target.get("target")
            if not isinstance(target_name, str) or not target_name:
                raise BundleError(f"{manifest_path}: target entry missing target")
            if target_name in seen_targets:
                raise BundleError(f"{manifest_path}: duplicate target {target_name}")
            seen_targets.add(target_name)
            target_artifacts = target.get("artifacts")
            if not isinstance(target_artifacts, list) or not target_artifacts:
                raise BundleError(f"{manifest_path}: target {target_name} has no artifacts")
            for entry in target_artifacts:
                if not isinstance(entry, dict) or entry.get("name") not in artifact_names:
                    raise BundleError(f"{manifest_path}: target {target_name} references unknown artifact")

    return manifest, len(artifact_names), target_count


def validate_cyclonedx(path: Path, require_components: bool = False) -> None:
    data = load_json(path)
    if not isinstance(data, dict):
        raise BundleError(f"{path}: SBOM must be a JSON object")
    if data.get("bomFormat") != "CycloneDX":
        raise BundleError(f"{path}: bomFormat is not CycloneDX")
    if not isinstance(data.get("specVersion"), str) or not data["specVersion"].strip():
        raise BundleError(f"{path}: missing specVersion")
    components = data.get("components", [])
    if not isinstance(components, list):
        raise BundleError(f"{path}: components must be a list when present")
    if any(not isinstance(item, dict) for item in components):
        raise BundleError(f"{path}: components entries must be JSON objects")
    if require_components and not components:
        raise BundleError(f"{path}: expected non-empty components")


def validate_raw_manifest(raw_dir: Path, expected_version: str) -> dict[str, object]:
    manifest, artifact_count, _ = verify_manifest(raw_dir, expected_version)
    # Raw per-target manifests must come from scripts/build_release.sh.
    target = manifest.get("target")
    if not isinstance(target, str) or not target or target == "unknown":
        raise BundleError(f"{raw_dir}: missing host target")
    commit = manifest.get("commit")
    if not isinstance(commit, dict):
        raise BundleError(f"{raw_dir}: missing commit object")
    if not isinstance(commit.get("full"), str) or not commit.get("full"):
        raise BundleError(f"{raw_dir}: missing commit.full")
    if not isinstance(commit.get("short"), str) or not commit.get("short"):
        raise BundleError(f"{raw_dir}: missing commit.short")
    artifacts = manifest.get("artifacts")
    assert isinstance(artifacts, list)
    names = [entry["name"] for entry in artifacts]
    gateway = [name for name in names if name.startswith("scopegate-gateway-")]
    cli = [name for name in names if name.startswith("scopegatectl-")]
    if len(gateway) != 1 or len(cli) != 1 or len(names) != 2:
        raise BundleError(
            f"{raw_dir}: expected exactly one gateway and one scopegatectl artifact, got {names}"
        )
    if artifact_count != 2:
        raise BundleError(f"{raw_dir}: expected two artifacts")
    return manifest


def command_assemble(args: argparse.Namespace) -> int:
    version = args.version
    if not version:
        raise BundleError("version must not be empty")
    raw_dir = Path(args.raw_dir).resolve()
    sbom_dir = Path(args.sbom_dir).resolve()
    out_dir = Path(args.out_dir).resolve()
    if not raw_dir.is_dir():
        raise BundleError(f"raw dir does not exist: {raw_dir}")
    if not sbom_dir.is_dir():
        raise BundleError(f"sbom dir does not exist: {sbom_dir}")
    if out_dir.exists():
        raise BundleError(f"out dir already exists: {out_dir}")

    manifests = sorted(raw_dir.rglob("release-manifest.json"))
    if not manifests:
        raise BundleError(f"no release-manifest.json found under {raw_dir}")

    artifacts: list[dict[str, object]] = []
    targets: list[dict[str, object]] = []
    sources: dict[str, Path] = {}
    seen_targets: set[str] = set()
    commit_full = ""
    commit_short = ""

    for manifest_path in manifests:
        base = manifest_path.parent
        manifest = validate_raw_manifest(base, version)
        target = str(manifest["target"])
        if target in seen_targets:
            raise BundleError(f"duplicate target manifest: {target}")
        seen_targets.add(target)
        commit = manifest["commit"]
        assert isinstance(commit, dict)
        full = str(commit["full"])
        short = str(commit["short"])
        if not commit_full:
            commit_full, commit_short = full, short
        elif full != commit_full or short != commit_short:
            raise BundleError(f"commit mismatch across targets: {full} != {commit_full}")
        raw_artifacts = manifest["artifacts"]
        assert isinstance(raw_artifacts, list)
        target_entries: list[dict[str, object]] = []
        for entry in raw_artifacts:
            assert isinstance(entry, dict)
            name = str(entry["name"])
            if name in sources:
                raise BundleError(f"duplicate artifact across targets: {name}")
            src = base / name
            sources[name] = src
            artifact = {
                "name": name,
                "sha256": entry["sha256"],
                "size": entry["size"],
                "target": target,
            }
            artifacts.append(artifact)
            target_entries.append(artifact)
        targets.append(
            {
                "target": target,
                "built_utc": manifest.get("built_utc"),
                "rustc_version": manifest.get("rustc_version"),
                "artifacts": target_entries,
            }
        )

    sbom_sources: dict[str, Path] = {}
    for path in sorted(sbom_dir.rglob("*.cdx.json")):
        if not path.is_file():
            continue
        name = safe_name(path.name)
        if name in sbom_sources:
            raise BundleError(f"duplicate SBOM file name: {name}")
        validate_cyclonedx(path, require_components=(name == "scopegate-source.cdx.json"))
        sbom_sources[name] = path

    sboms: list[dict[str, object]] = []
    for name in sorted(sources):
        expected = f"{name}.cdx.json"
        if expected not in sbom_sources:
            raise BundleError(f"missing SBOM for {name}: expected {expected}")
        path = sbom_sources[expected]
        sboms.append(
            {
                "name": expected,
                "sha256": sha256_file(path),
                "size": path.stat().st_size,
                "kind": "binary",
            }
        )
    if "scopegate-source.cdx.json" in sbom_sources:
        path = sbom_sources["scopegate-source.cdx.json"]
        sboms.append(
            {
                "name": "scopegate-source.cdx.json",
                "sha256": sha256_file(path),
                "size": path.stat().st_size,
                "kind": "source",
            }
        )
    known_sboms = {str(entry["name"]) for entry in sboms}
    extra_sboms = sorted(set(sbom_sources) - known_sboms)
    if extra_sboms:
        raise BundleError(f"unexpected SBOM files: {extra_sboms}")

    containers_entry: dict[str, object] | None = None
    containers_src: Path | None = None
    if args.containers_json:
        containers_src = Path(args.containers_json).resolve()
        data = load_json(containers_src)
        if not isinstance(data, dict):
            raise BundleError("container metadata must be a JSON object")
        if data.get("version") != version:
            raise BundleError(
                f"container metadata version {data.get('version')!r} != {version!r}"
            )
        if not isinstance(data.get("published"), bool):
            raise BundleError("container metadata missing boolean published")
        containers_entry = {
            "name": "container-images.json",
            "sha256": sha256_file(containers_src),
            "size": containers_src.stat().st_size,
        }

    out_dir.mkdir(parents=True)
    for name, src in sorted(sources.items()):
        dest = out_dir / name
        shutil.copy2(src, dest)
        dest.chmod(0o755)
    for path in sorted(sbom_sources.values()):
        shutil.copy2(path, out_dir / path.name)
    if containers_src is not None and containers_entry is not None:
        shutil.copy2(containers_src, out_dir / str(containers_entry["name"]))

    combined: dict[str, object] = {
        "version": version,
        "commit": {"full": commit_full, "short": commit_short},
        "targets": sorted(targets, key=lambda item: str(item["target"])),
        "artifacts": sorted(artifacts, key=lambda item: str(item["name"])),
        "sboms": sorted(sboms, key=lambda item: str(item["name"])),
    }
    if containers_entry is not None:
        combined["containers"] = containers_entry
    (out_dir / "release-manifest.json").write_text(
        json.dumps(combined, indent=2) + "\n", encoding="utf-8"
    )

    files = sorted(
        path for path in out_dir.iterdir() if path.is_file() and path.name != "SHA256SUMS"
    )
    lines = [f"{sha256_file(path)}  {path.name}" for path in files]
    (out_dir / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(
        f"release_bundle: assembled version={version} targets={len(targets)} "
        f"artifacts={len(artifacts)} sboms={len(sboms)} out={out_dir}"
    )
    return 0


def command_verify(args: argparse.Namespace) -> int:
    base = Path(args.dir).resolve()
    if not base.is_dir():
        raise BundleError(f"bundle dir does not exist: {base}")
    manifest, artifact_count, target_count = verify_manifest(base, args.version)
    sboms = manifest.get("sboms")
    sbom_count = len(sboms) if isinstance(sboms, list) else 0
    print(
        f"release_bundle: OK version={manifest['version']} targets={target_count} "
        f"artifacts={artifact_count} sboms={sbom_count} dir={base}"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    assemble = sub.add_parser("assemble", help="assemble a combined release bundle")
    assemble.add_argument("--version", required=True)
    assemble.add_argument("--raw-dir", required=True)
    assemble.add_argument("--sbom-dir", required=True)
    assemble.add_argument("--out-dir", required=True)
    assemble.add_argument("--containers-json")
    assemble.set_defaults(func=command_assemble)

    verify = sub.add_parser("verify", help="verify a raw build dir or combined bundle")
    verify.add_argument("dir")
    verify.add_argument("--version")
    verify.set_defaults(func=command_verify)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except BundleError as exc:
        print(f"release_bundle: ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
