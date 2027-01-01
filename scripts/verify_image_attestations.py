#!/usr/bin/env python3
"""Check that container images carry provenance and SBOM attestations.

Usage:
  python3 scripts/verify_image_attestations.py registry REF@DIGEST --platform OS/ARCH [...]
  python3 scripts/verify_image_attestations.py containers container-images.json
  python3 scripts/verify_image_attestations.py oci ARCHIVE.tar --platform OS/ARCH [...]

BuildKit stores attestations next to each platform image in the image index, as
a manifest annotated with the digest of the image that it describes. For every
requested platform this script requires that manifest, with a SLSA provenance
statement and an SPDX SBOM that lists at least one package.

`registry` checks one pushed image, `containers` checks every image in the
release workflow's container-images.json, and `oci` checks an unpushed
`type=oci` build, which must be tagged because BuildKit only records the subject of
named images. The registry modes need `docker buildx`.

Images and attestation manifests are matched through the index annotation. The
subject inside each statement is checked only by `oci`, because `docker buildx
imagetools inspect` does not expose it for a registry image. No mode verifies
signatures.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Callable

PROVENANCE_PREFIX = "https://slsa.dev/provenance/"
SBOM_PREFIX = "https://spdx.dev/Document"
REF_RE = re.compile(r"^[^@\s]+@sha256:[0-9a-f]{64}$")

# Returns (predicate type, subject digests, predicate) for each statement in an
# attestation manifest. `None` subjects mean that the source does not expose them.
Statement = tuple[str, "list[str] | None", object]


class AttestationError(Exception):
    pass


def as_dict(value: object, what: str) -> dict:
    if not isinstance(value, dict):
        raise AttestationError(f"{what}: expected a JSON object")
    return value


def check_index(
    name: str,
    index: dict,
    platforms: list[str],
    read_statements: Callable[[str, str], list[Statement]],
) -> None:
    """Require provenance and SBOM for each platform image in `index`."""
    images: dict[str, str] = {}
    attestations: dict[str, str] = {}
    for entry in index.get("manifests") or []:
        annotations = entry.get("annotations") or {}
        if annotations.get("vnd.docker.reference.type") == "attestation-manifest":
            attestations[annotations.get("vnd.docker.reference.digest", "")] = entry["digest"]
        else:
            platform = entry.get("platform") or {}
            images[f"{platform.get('os')}/{platform.get('architecture')}"] = entry["digest"]

    for platform in platforms:
        where = f"{name} ({platform})"
        digest = images.get(platform)
        if digest is None:
            raise AttestationError(f"{where}: platform image not found, got {sorted(images)}")
        if digest not in attestations:
            raise AttestationError(f"{where}: no attestation manifest for {digest}")

        found = set()
        for predicate_type, subjects, predicate in read_statements(platform, attestations[digest]):
            if subjects is not None and digest not in subjects:
                raise AttestationError(f"{where}: {predicate_type} does not describe {digest}")
            if predicate_type.startswith(PROVENANCE_PREFIX):
                if not predicate:
                    raise AttestationError(f"{where}: provenance is empty")
                found.add("provenance")
            elif predicate_type.startswith(SBOM_PREFIX):
                packages = as_dict(predicate, f"{where}: SBOM").get("packages")
                if not isinstance(packages, list) or not any(
                    isinstance(package, dict) and package.get("name") for package in packages
                ):
                    raise AttestationError(f"{where}: SBOM lists no packages")
                found.add("SBOM")
        missing = {"provenance", "SBOM"} - found
        if missing:
            raise AttestationError(f"{where}: missing {' and '.join(sorted(missing))}")
        print(f"attestations verified: {where} image={digest} provenance=yes sbom=yes")


def imagetools(*args: str) -> dict:
    cmd = ["docker", "buildx", "imagetools", "inspect", *args]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise AttestationError(f"{' '.join(cmd)} failed: {result.stderr.strip()}")
    try:
        return as_dict(json.loads(result.stdout), " ".join(cmd))
    except json.JSONDecodeError as exc:
        raise AttestationError(f"{' '.join(cmd)}: invalid JSON: {exc}") from exc


def check_registry(target: str, platforms: list[str]) -> None:
    if not REF_RE.match(target):
        raise AttestationError(f"expected REF@sha256:DIGEST, got {target!r}")
    repository = target.split("@", 1)[0]

    def read_statements(platform: str, digest: str) -> list[Statement]:
        layers = imagetools("--raw", f"{repository}@{digest}").get("layers") or []
        statements: list[Statement] = []
        for layer in layers:
            predicate_type = (layer.get("annotations") or {}).get("in-toto.io/predicate-type", "")
            predicate: object = None
            for prefix, field, key in (
                (PROVENANCE_PREFIX, "Provenance", "SLSA"),
                (SBOM_PREFIX, "SBOM", "SPDX"),
            ):
                if predicate_type.startswith(prefix):
                    data = imagetools(target, "--format", f"{{{{json .{field}}}}}")
                    # Keyed by platform only when the index has several platform images.
                    predicate = as_dict(data.get(platform, data), field).get(key)
            statements.append((predicate_type, None, predicate))
        return statements

    check_index(target, imagetools("--raw", target), platforms, read_statements)


def check_containers(path: Path) -> None:
    document = as_dict(json.loads(path.read_text(encoding="utf-8")), str(path))
    images = document.get("images")
    if document.get("published") is not True or not images:
        raise AttestationError(f"{path}: no published images to check")
    for image in images:
        if not image.get("platforms"):
            raise AttestationError(f"{path}: {image.get('name')} lists no platforms")
        check_registry(f"{image['ref']}@{image['digest']}", image["platforms"])


def check_oci(path: Path, platforms: list[str]) -> None:
    with tarfile.open(path) as archive:

        def read(name: str) -> dict:
            try:
                member = archive.extractfile(name)
            except KeyError as exc:
                raise AttestationError(f"{path}: missing {name}") from exc
            if member is None:
                raise AttestationError(f"{path}: {name} is not a file")
            return as_dict(json.load(member), f"{path}: {name}")

        def blob(digest: str) -> dict:
            return read("blobs/" + digest.replace(":", "/"))

        def read_statements(_platform: str, digest: str) -> list[Statement]:
            statements: list[Statement] = []
            for layer in blob(digest).get("layers") or []:
                statement = blob(layer["digest"])
                subjects = [
                    f"sha256:{subject.get('digest', {}).get('sha256')}"
                    for subject in statement.get("subject") or []
                ]
                statements.append(
                    (statement.get("predicateType", ""), subjects, statement.get("predicate"))
                )
            return statements

        entries = read("index.json").get("manifests") or []
        if len(entries) != 1:
            raise AttestationError(f"{path}: expected one image, got {len(entries)}")
        # Without attestations BuildKit exports a bare image manifest, which has no
        # `manifests` list, so the platform lookup below fails.
        check_index(str(path), blob(entries[0]["digest"]), platforms, read_statements)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    registry = sub.add_parser("registry", help="check a pushed image by digest")
    registry.add_argument("target", metavar="REF@DIGEST")
    registry.add_argument("--platform", action="append", required=True)
    containers = sub.add_parser("containers", help="check images in container-images.json")
    containers.add_argument("path", type=Path)
    oci = sub.add_parser("oci", help="check a type=oci build archive")
    oci.add_argument("path", type=Path)
    oci.add_argument("--platform", action="append", required=True)
    args = parser.parse_args()

    try:
        if args.command == "registry":
            check_registry(args.target, args.platform)
        elif args.command == "containers":
            check_containers(args.path)
        else:
            check_oci(args.path, args.platform)
    except (AttestationError, OSError, tarfile.TarError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
