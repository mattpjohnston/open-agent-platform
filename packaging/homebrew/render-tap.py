#!/usr/bin/env python3
"""Render GitHub Release `release-manifest.json` and Homebrew Formula/oap.rb from SHA256SUMS.txt."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

REPO_URL = "https://github.com/mattpjohnston/open-agent-platform"
TARGETS = (
    ("darwin", "arm64"),
    ("darwin", "amd64"),
    ("linux", "arm64"),
    ("linux", "amd64"),
)
SHA256_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")
TAG_RE = re.compile(
    r"\Av(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?\Z"
)


def validate_version_tag(version: str, tag: str) -> str:
    if not TAG_RE.match(tag):
        raise ValueError(f"invalid release tag {tag!r} (expected vX.Y.Z or vX.Y.Z-pre)")
    clean = version[1:] if version[:1] in ("v", "V") else version
    if clean != tag[1:]:
        raise ValueError(f"version {version!r} does not match tag {tag!r}")
    return clean


def parse_checksums(path: Path) -> dict[str, str]:
    entries: dict[str, str] = {}
    for line_no, raw_line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(
                f"{path}:{line_no}: expected '<sha256> <filename>', got {raw_line!r}"
            )
        digest, name = parts[0].lower(), parts[1].lstrip("*")
        if not SHA256_RE.match(digest):
            raise ValueError(
                f"{path}:{line_no}: invalid SHA-256 hex digest {digest!r}"
            )
        if name in {"SHA256SUMS.txt", "release-manifest.json"}:
            continue
        if name in entries:
            raise ValueError(f"{path}:{line_no}: duplicate checksum entry for {name!r}")
        entries[name] = digest
    if not entries:
        raise ValueError(f"{path}: no checksum entries found")
    return entries


def infer_target(filename: str) -> str | None:
    for goos, goarch in TARGETS:
        if filename.endswith(f"_{goos}_{goarch}.tar.gz"):
            return f"{goos}/{goarch}"
        if filename == f"oap-{goos}-{goarch}":
            return f"{goos}/{goarch}"
    return None


def require_asset_sha(checksums: dict[str, str], name: str) -> str:
    if name not in checksums:
        available = ", ".join(sorted(checksums))
        raise KeyError(
            f"missing expected asset {name!r} in checksums (found: {available})"
        )
    return checksums[name]


def build_release_manifest(
    version: str, tag: str, checksums: dict[str, str]
) -> dict[str, object]:
    clean = validate_version_tag(version, tag)
    assets = [
        {
            "name": name,
            "sha256": checksums[name],
            "target": infer_target(name),
        }
        for name in sorted(checksums)
    ]
    return {
        "schema_version": 1,
        "version": clean,
        "tag": tag,
        "prerelease": "-" in clean,
        "release_url": f"{REPO_URL}/releases/tag/{tag}",
        "assets": assets,
    }


def render_formula_ruby(version: str, tag: str, checksums: dict[str, str]) -> str:
    validate_version_tag(version, tag)
    mac_arm = f"oap_{tag}_darwin_arm64.tar.gz"
    mac_amd = f"oap_{tag}_darwin_amd64.tar.gz"
    linux_arm = f"oap_{tag}_linux_arm64.tar.gz"
    linux_amd = f"oap_{tag}_linux_amd64.tar.gz"

    return f'''class Oap < Formula
  desc "Open Agent Platform CLI, sandboxed runner, and session viewer"
  homepage "{REPO_URL}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "{REPO_URL}/releases/download/{tag}/{mac_arm}"
      sha256 "{require_asset_sha(checksums, mac_arm)}"
    end

    on_intel do
      url "{REPO_URL}/releases/download/{tag}/{mac_amd}"
      sha256 "{require_asset_sha(checksums, mac_amd)}"
    end
  end

  on_linux do
    on_arm do
      url "{REPO_URL}/releases/download/{tag}/{linux_arm}"
      sha256 "{require_asset_sha(checksums, linux_arm)}"
    end

    on_intel do
      url "{REPO_URL}/releases/download/{tag}/{linux_amd}"
      sha256 "{require_asset_sha(checksums, linux_amd)}"
    end
  end

  def install
    bin.install "oap"
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/oap version")
  end
end
'''


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--checksums", required=True, type=Path)
    parser.add_argument("--manifest-out", type=Path)
    parser.add_argument("--tap-out-dir", type=Path)
    args = parser.parse_args()

    checksums = parse_checksums(args.checksums)
    if args.manifest_out is not None:
        manifest = build_release_manifest(args.version, args.tag, checksums)
        args.manifest_out.parent.mkdir(parents=True, exist_ok=True)
        args.manifest_out.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    if args.tap_out_dir is not None:
        formula_path = args.tap_out_dir / "Formula" / "oap.rb"
        formula_path.parent.mkdir(parents=True, exist_ok=True)
        formula_path.write_text(
            render_formula_ruby(args.version, args.tag, checksums), encoding="utf-8"
        )


if __name__ == "__main__":
    main()
