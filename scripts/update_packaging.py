#!/usr/bin/env python3
"""Refresh MCPMap Homebrew, Scoop and winget manifests from release checksums.

Usage:
  python3 scripts/update_packaging.py --version 0.5.1 --checksums dist/checksums.txt
  python3 scripts/update_packaging.py --version 0.5.1 --checksums dist/checksums.txt --check
"""

import argparse
import json
import re
import sys
from pathlib import Path

SCRIPT_ROOT = Path(__file__).resolve().parent.parent
REPO = "Amirhosseing/mcpmap"
TOOL = "mcpmap"

FORMULA_REL = Path("Formula") / "mcpmap.rb"
BUCKET_REL = Path("bucket") / "mcpmap.json"
WINGET_REL = Path("packaging") / "winget" / "Amirhosseing.MCPMap.yaml"


def release_asset(version: str, suffix: str) -> str:
    return f"{TOOL}_{version}_{suffix}"


def required_assets(version: str) -> list[str]:
    return [
        release_asset(version, "darwin_amd64.tar.gz"),
        release_asset(version, "darwin_arm64.tar.gz"),
        release_asset(version, "linux_amd64.tar.gz"),
        release_asset(version, "linux_arm64.tar.gz"),
        release_asset(version, "windows_amd64.zip"),
    ]


def parse_checksums(path: Path) -> dict[str, str]:
    if not path.is_file():
        raise SystemExit(f"checksums file not found: {path}")
    sums: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        parts = raw.split()
        if len(parts) < 2:
            continue
        digest = parts[0].lower()
        name = parts[-1].lstrip("*")
        if re.fullmatch(r"[0-9a-f]{64}", digest):
            sums[name] = digest
    return sums


def render_formula(current: str, version: str, sums: dict[str, str]) -> str:
    out = current
    out = re.sub(r'(?m)^(\s*version\s+)"[^"]+"', rf'\g<1>"{version}"', out)
    out = re.sub(r"(releases/download/)v[^/]+/", rf"\g<1>v{version}/", out)
    out = re.sub(
        rf"{TOOL}_[0-9A-Za-z.+-]+_(darwin|linux)_(amd64|arm64)(\.tar\.gz)",
        rf"{TOOL}_{version}_\1_\2\3",
        out,
    )
    out = re.sub(rf'"{TOOL} [0-9A-Za-z.+-]+"', f'"{TOOL} {version}"', out)
    lines = out.splitlines()
    for i, line in enumerate(lines):
        match = re.search(rf'releases/download/v[^/]+/({TOOL}_[^"]+)"', line)
        if match and i + 1 < len(lines) and "sha256" in lines[i + 1]:
            asset = match.group(1)
            if asset not in sums:
                raise SystemExit(f"missing checksum for {asset}")
            lines[i + 1] = re.sub(
                r'sha256 "[0-9a-f]{64}"', f'sha256 "{sums[asset]}"', lines[i + 1]
            )
    return "\n".join(lines) + "\n"


def render_bucket(current: str, version: str, sums: dict[str, str]) -> str:
    data = json.loads(current)
    data["version"] = version
    asset = release_asset(version, "windows_amd64.zip")
    if asset not in sums:
        raise SystemExit(f"missing checksum for {asset}")
    entry = data["architecture"]["64bit"]
    entry["url"] = f"https://github.com/{REPO}/releases/download/v{version}/{asset}"
    entry["hash"] = sums[asset]
    data["extract_dir"] = release_asset(version, "windows_amd64")
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def render_winget(current: str, version: str, sums: dict[str, str]) -> str:
    asset = release_asset(version, "windows_amd64.zip")
    if asset not in sums:
        raise SystemExit(f"missing checksum for {asset}")
    url = f"https://github.com/{REPO}/releases/download/v{version}/{asset}"
    nested = f"{release_asset(version, 'windows_amd64')}/mcpmap.exe"
    replacements = (
        ("PackageVersion", version),
        ("InstallerUrl", url),
        ("InstallerSha256", sums[asset]),
        ("RelativeFilePath", nested),
    )
    out = []
    for line in current.splitlines():
        for key, value in replacements:
            marker = f"{key}:"
            idx = line.find(marker)
            if idx != -1 and line[:idx].strip() in ("", "-"):
                line = line[: idx + len(marker)] + f" {value}"
                break
        out.append(line)
    return "\n".join(out) + "\n"


def update_manifest(
    root: Path, rel: Path, renderer, version: str, sums: dict[str, str], check: bool
) -> bool:
    path = root / rel
    if not path.is_file():
        print(f"manifest not found: {path}", file=sys.stderr)
        return False
    current = path.read_text(encoding="utf-8")
    updated = renderer(current, version, sums)
    if current == updated:
        return True
    if check:
        print(f"{rel.as_posix()} is out of date for v{version}", file=sys.stderr)
        return False
    path.write_text(updated, encoding="utf-8", newline="\n")
    print(f"updated {rel.as_posix()} for v{version}")
    return True


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Refresh MCPMap Homebrew, Scoop and winget manifests from checksums.txt"
    )
    parser.add_argument("--version", required=True, help="release version (leading v allowed)")
    parser.add_argument("--checksums", required=True, type=Path, help="path to checksums.txt")
    parser.add_argument(
        "--repo",
        type=Path,
        default=SCRIPT_ROOT,
        help="repository root containing Formula/, bucket/ and packaging/winget/ (default: script's repo)",
    )
    parser.add_argument(
        "--check", action="store_true", help="verify manifests are up to date without writing"
    )
    args = parser.parse_args(argv)

    version = args.version.lstrip("v")
    if not re.fullmatch(r"[0-9A-Za-z.+-]+", version):
        print(f"invalid version: {args.version}", file=sys.stderr)
        return 2
    sums = parse_checksums(args.checksums)
    missing = [a for a in required_assets(version) if a not in sums]
    if missing:
        print("checksums file is missing: " + ", ".join(missing), file=sys.stderr)
        return 2

    root = args.repo.resolve()
    ok = True
    for rel, renderer in (
        (FORMULA_REL, render_formula),
        (BUCKET_REL, render_bucket),
        (WINGET_REL, render_winget),
    ):
        if not update_manifest(root, rel, renderer, version, sums, args.check):
            ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
