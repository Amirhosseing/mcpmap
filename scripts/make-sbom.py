#!/usr/bin/env python3
"""Generate CycloneDX 1.5 JSON SBOMs for release archives (stdlib only).

Each dist/*.tar.gz and dist/*.zip archive gets a sibling
dist/<archive basename without extension>.cdx.json describing every regular
file member (SHA-256, size, archive path). After writing all SBOMs,
dist/checksums.txt is rewritten so it covers archives and SBOMs.
"""

import argparse
import hashlib
import json
import os
import posixpath
import sys
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

TOOL_NAME = "agentsec-make-sbom"
TOOL_VERSION = "1.0.0"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_timestamp(value):
    if value:
        return value
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch:
        return datetime.fromtimestamp(int(epoch), tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    return utc_now()


def clean_member_path(name: str) -> str:
    name = name.replace("\\", "/")
    while name.startswith("./"):
        name = name[2:]
    return name.lstrip("/")


def archive_members(archive: Path):
    """Yield (member_path, bytes) for every regular file member."""
    if archive.name.endswith(".tar.gz"):
        with tarfile.open(archive, mode="r:gz") as tar:
            for member in tar.getmembers():
                if not member.isfile():
                    continue
                handle = tar.extractfile(member)
                if handle is None:
                    continue
                with handle:
                    yield clean_member_path(member.name), handle.read()
    elif archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive, mode="r") as zf:
            for info in sorted(zf.infolist(), key=lambda i: i.filename):
                if info.is_dir() or info.filename.endswith("/"):
                    continue
                with zf.open(info, mode="r") as handle:
                    yield clean_member_path(info.filename), handle.read()
    else:
        raise ValueError("unsupported archive type: " + archive.name)


def sbom_output_path(archive: Path) -> Path:
    base = archive.name
    if base.endswith(".tar.gz"):
        stem = base[: -len(".tar.gz")]
    elif base.endswith(".zip"):
        stem = base[: -len(".zip")]
    else:
        raise ValueError("unsupported archive type: " + archive.name)
    return archive.with_name(stem + ".cdx.json")


def build_sbom(archive: Path, tool: str, version: str, timestamp: str):
    tool_binary_names = {tool.lower(), tool.lower() + ".exe"}
    components = []
    for member_path, data in archive_members(archive):
        base = posixpath.basename(member_path)
        digest = hashlib.sha256(data).hexdigest()
        is_main_binary = base.lower() in tool_binary_names
        components.append(
            {
                "type": "application" if is_main_binary else "file",
                "name": base,
                "version": version,
                "hashes": [{"alg": "SHA-256", "content": digest}],
                "properties": [
                    {"name": "archive", "value": archive.name},
                    {"name": "path", "value": member_path},
                    {"name": "size_bytes", "value": str(len(data))},
                ],
            }
        )
    components.sort(
        key=lambda c: (
            next(p["value"] for p in c["properties"] if p["name"] == "archive"),
            next(p["value"] for p in c["properties"] if p["name"] == "path"),
        )
    )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": tool,
                "version": version,
            },
        },
        "components": components,
    }


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def find_archives(dist: Path):
    archives = list(dist.glob("*.tar.gz")) + list(dist.glob("*.zip"))
    return sorted(archives, key=lambda p: p.name)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate CycloneDX 1.5 SBOMs for dist archives and refresh checksums.txt"
    )
    parser.add_argument("--dist", required=True, help="directory containing release archives")
    parser.add_argument("--tool", required=True, help="tool display name (e.g. MCPMap)")
    parser.add_argument("--version", required=True, help="release version (semver, no leading v)")
    parser.add_argument(
        "--timestamp",
        default=None,
        help="RFC3339 timestamp for metadata.timestamp (default: SOURCE_DATE_EPOCH or now UTC)",
    )
    args = parser.parse_args(argv)

    dist = Path(args.dist)
    if not dist.is_dir():
        print(f"error: dist directory not found: {dist}", file=sys.stderr)
        return 1

    archives = find_archives(dist)
    if not archives:
        print(f"error: no .tar.gz or .zip archives found in {dist}", file=sys.stderr)
        return 1

    timestamp = resolve_timestamp(args.timestamp)
    for archive in archives:
        sbom = build_sbom(archive, args.tool, args.version, timestamp)
        out = sbom_output_path(archive)
        out.write_text(
            json.dumps(sbom, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(f"wrote {out} ({len(sbom['components'])} components)")

    checksum_files = (
        list(dist.glob("*.tar.gz"))
        + list(dist.glob("*.zip"))
        + list(dist.glob("*.cdx.json"))
    )
    lines = []
    for path in sorted(checksum_files, key=lambda p: p.name):
        lines.append(f"{sha256_file(path)}  {path.name}")
    (dist / "checksums.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {dist / 'checksums.txt'} ({len(lines)} entries)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
