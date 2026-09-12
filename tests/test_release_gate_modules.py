"""ES modules use the existing text scanner, never the opaque-binary path."""

import json
import tempfile
import unittest
from pathlib import Path

from tools.release_gate import run


class ModuleReleaseTests(unittest.TestCase):
    def check_module(self, body):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            (source / "module.mjs").write_bytes(body)
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps({
                "profile": "open_source", "target": "module-test",
                "include": ["module.mjs"],
            }), encoding="utf-8")
            return run(source, manifest, root / "out", root / "no-policy", check=True)

    def test_utf8_module_is_scanned_as_text(self):
        code, report = self.check_module(b"export const answer = 42;\n")
        self.assertEqual(code, 0, report)
        self.assertEqual(report["verdict"], "CLEAN")

    def test_secret_shaped_module_is_rejected(self):
        marker = "ghp_" + "A" * 36
        code, report = self.check_module(
            ("export const token = '" + marker + "';\n").encode("utf-8")
        )
        self.assertNotEqual(code, 0)
        self.assertIn("secret", {f["rule"] for f in report["findings"]})

    def test_non_utf8_module_is_not_published(self):
        code, report = self.check_module(b"\xff\xfe\x00")
        self.assertNotEqual(code, 0)
        self.assertIn("undecodable", {f["rule"] for f in report["findings"]})


if __name__ == "__main__":
    unittest.main()
