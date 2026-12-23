#!/usr/bin/env python3
"""Behavior tests for packaging/homebrew/render-tap.py."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).with_name("render-tap.py")
SPEC = importlib.util.spec_from_file_location("oap_render_tap", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
render_tap = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(render_tap)

SAMPLE_CHECKSUMS = "\n".join(
    [
        f"{'1' * 64}  oap-linux-amd64",
        f"{'2' * 64}  oap-linux-arm64",
        f"{'3' * 64}  oap_v0.5.0_darwin_amd64.tar.gz",
        f"{'4' * 64}  oap_v0.5.0_darwin_arm64.tar.gz",
        f"{'5' * 64}  oap_v0.5.0_linux_amd64.tar.gz",
        f"{'6' * 64}  oap_v0.5.0_linux_arm64.tar.gz",
    ]
)


class RenderTapTests(unittest.TestCase):
    def test_renders_manifest_and_formula(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sums = root / "SHA256SUMS.txt"
            sums.write_text(SAMPLE_CHECKSUMS + "\n", encoding="utf-8")
            manifest_out = root / "release-manifest.json"
            tap_out = root / "tap"

            subprocess.run(
                [
                    sys.executable,
                    str(MODULE_PATH),
                    "--version",
                    "0.5.0",
                    "--tag",
                    "v0.5.0",
                    "--checksums",
                    str(sums),
                    "--manifest-out",
                    str(manifest_out),
                    "--tap-out-dir",
                    str(tap_out),
                ],
                check=True,
            )

            manifest = json.loads(manifest_out.read_text(encoding="utf-8"))
            self.assertEqual(manifest["schema_version"], 1)
            self.assertEqual(manifest["tag"], "v0.5.0")
            self.assertFalse(manifest["prerelease"])
            self.assertEqual(len(manifest["assets"]), 6)

            formula = (tap_out / "Formula" / "oap.rb").read_text(encoding="utf-8")
            self.assertIn("oap_v0.5.0_darwin_arm64.tar.gz", formula)
            self.assertNotIn('\n  version "0.5.0"', formula)
            self.assertIn(f'sha256 "{"4" * 64}"', formula)
            self.assertIn('bin.install "oap"', formula)


if __name__ == "__main__":
    unittest.main()
