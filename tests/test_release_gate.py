"""Standard-library adversarial tests for the public release gate.

Every scenario asks the same question: when the gate is unsure, does it
publish? The answer must always be no. Keeping this file on ``unittest`` makes
the complete repository suite runnable in the same zero-dependency environment
as the envelope validator.
"""

from __future__ import annotations

import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.release_gate import GateFailure, fold, main, run  # noqa: E402


class ReleaseGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.root = Path(self._temporary.name)
        self.secrets = self.root / "secrets"
        self.secrets.mkdir()
        (self.secrets / "egress_denylist_keys.json").write_text(
            json.dumps({"known_secret_sha256": []}),
            "utf-8",
        )
        (self.secrets / "egress_denylist_civ.txt").write_text(
            "entity:Fictional Holding Group\n",
            "utf-8",
        )
        (self.secrets / "egress_denylist_child.txt").write_text(
            "name:Testchild\n",
            "utf-8",
        )
        (self.secrets / "egress_denylist_contact.txt").write_text(
            "contact:example-private-term\n"
            "roster:petrovich\n",
            "utf-8",
        )

        self.source = self.root / "src"
        (self.source / "codehouse").mkdir(parents=True)
        (self.source / "README.md").write_text(
            "# Code House\n\nAn open commons for bounded proposals.\n",
            "utf-8",
        )
        (self.source / "codehouse/envelope.py").write_text(
            "def validate(x):\n    return x is not None\n",
            "utf-8",
        )

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def write_manifest(self, **overrides: object) -> Path:
        manifest = {
            "target": "test",
            "include": ["README.md", "codehouse/*.py"],
        }
        manifest.update(overrides)
        path = self.root / "manifest.json"
        path.write_text(json.dumps(manifest), "utf-8")
        return path

    def test_clean_tree_exports_with_receipt(self) -> None:
        out = self.root / "export"
        code, report = run(
            self.source,
            self.write_manifest(),
            out,
            self.secrets,
            check=False,
        )
        self.assertEqual(code, 0)
        self.assertEqual(report["verdict"], "CLEAN")
        self.assertTrue((out / "README.md").exists())
        receipt = json.loads((out / "release-receipt.json").read_text("utf-8"))
        self.assertEqual(receipt["tree_sha256"], report["tree_sha256"])
        self.assertEqual(receipt["gate"], "release-gate.v1")

    def test_unselected_files_are_not_exported(self) -> None:
        (self.source / "NOTES_private.md").write_text(
            "internal planning\n",
            "utf-8",
        )
        out = self.root / "export"
        code, report = run(
            self.source,
            self.write_manifest(),
            out,
            self.secrets,
            check=False,
        )
        self.assertEqual(code, 0)
        self.assertFalse((out / "NOTES_private.md").exists())
        self.assertIn("NOTES_private.md", report["excluded_paths"])

    def test_content_leaks_block_the_release(self) -> None:
        cases = [
            ("token = 'ghp_abcdefghijklmnopqrstuvwxyz0123'", "secret"),
            ("key = 'sk-ant-abcdefghijklmnopqrstuv'", "secret"),
            ("-----BEGIN OPENSSH PRIVATE KEY-----", "secret"),
            ("bot = '123456789:AAF-abcdefghijklmnopqrstuvwxyz012345'", "secret"),
            ("path = '/Users/someone/OMPU/thing'", "local_path"),
            ("chan = 'C0ANXNGH1DW'", "slack_channel"),
            ("agent = 'did:web:example.com:agent'", "did"),
            ("ref = '1785140097_295055_765f34'", "bus_msg_id"),
            ("run: security find-generic-password -s foo", "keychain_ref"),
        ]
        for payload, rule in cases:
            with self.subTest(rule=rule):
                (self.source / "codehouse/envelope.py").write_text(
                    payload + "\n",
                    "utf-8",
                )
                code, report = run(
                    self.source,
                    self.write_manifest(),
                    self.root / "export",
                    self.secrets,
                    check=False,
                )
                self.assertEqual(code, 2)
                self.assertIn(rule, {item["rule"] for item in report["findings"]})

    def test_a_single_finding_blocks_the_whole_export(self) -> None:
        (self.source / "codehouse/envelope.py").write_text(
            "k = 'ghp_abcdefghijklmnopqrstuvwxyz0123'\n",
            "utf-8",
        )
        out = self.root / "export"
        code, _ = run(
            self.source,
            self.write_manifest(),
            out,
            self.secrets,
            check=False,
        )
        self.assertEqual(code, 2)
        self.assertFalse(out.exists())

    def test_adjacent_string_literals_cannot_assemble_a_token(self) -> None:
        cases = (
            'TOKEN = "ghp_" "abcdefghijklmnopqrstuvwxyz0123"\n',
            'TOKEN = "ghp_" + "abcdefghijklmnopqrstuvwxyz0123"\n',
        )
        for index, source in enumerate(cases):
            with self.subTest(source=source):
                (self.source / "codehouse/envelope.py").write_text(
                    source,
                    "utf-8",
                )
                out = self.root / f"export-{index}"
                code, report = run(
                    self.source,
                    self.write_manifest(),
                    out,
                    self.secrets,
                    check=False,
                )
                self.assertEqual(code, 2)
                self.assertIn(
                    "secret_assembled",
                    {item["rule"] for item in report["findings"]},
                )
                self.assertFalse(out.exists())

    def test_roster_term_blocks(self) -> None:
        (self.source / "README.md").write_text(
            "Reviewed by petrovich-codex.\n",
            "utf-8",
        )
        code, report = run(
            self.source,
            self.write_manifest(),
            self.root / "export",
            self.secrets,
            check=False,
        )
        self.assertEqual(code, 2)
        self.assertIn("denylist", {item["rule"] for item in report["findings"]})

    def test_roster_term_obfuscation_does_not_slip_past(self) -> None:
        (self.source / "README.md").write_text(
            "Reviewed by p-e-t-r-o-v-i-c-h.\n",
            "utf-8",
        )
        code, report = run(
            self.source,
            self.write_manifest(),
            self.root / "export",
            self.secrets,
            check=False,
        )
        self.assertEqual(code, 2)
        self.assertIn("denylist", {item["rule"] for item in report["findings"]})

    def test_denylist_match_blocks_without_echoing_the_term(self) -> None:
        (self.source / "README.md").write_text(
            "See Fictional Holding Group for details.\n",
            "utf-8",
        )
        code, report = run(
            self.source,
            self.write_manifest(),
            self.root / "export",
            self.secrets,
            check=False,
        )
        self.assertEqual(code, 2)
        findings = [
            item for item in report["findings"] if item["rule"] == "denylist"
        ]
        self.assertTrue(findings)
        self.assertNotIn("Fictional Holding Group", json.dumps(report))

    def test_missing_denylist_is_a_gate_failure_not_a_pass(self) -> None:
        empty = self.root / "no-secrets"
        empty.mkdir()
        with self.assertRaises(GateFailure):
            run(
                self.source,
                self.write_manifest(),
                self.root / "export",
                empty,
                check=False,
            )

    def test_gate_failure_exits_three_and_writes_nothing(self) -> None:
        empty = self.root / "no-secrets"
        empty.mkdir()
        out = self.root / "export"
        with redirect_stderr(io.StringIO()):
            code = main(
                [
                    "--source",
                    str(self.source),
                    "--manifest",
                    str(self.write_manifest()),
                    "--out",
                    str(out),
                    "--secrets",
                    str(empty),
                ]
            )
        self.assertEqual(code, 3)
        self.assertFalse(out.exists())

    def test_json_gate_failure_remains_machine_readable(self) -> None:
        empty = self.root / "no-secrets-json"
        empty.mkdir()
        out = self.root / "json-failure-export"
        stdout = io.StringIO()
        stderr = io.StringIO()

        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(
                [
                    "--source",
                    str(self.source),
                    "--manifest",
                    str(self.write_manifest()),
                    "--out",
                    str(out),
                    "--secrets",
                    str(empty),
                    "--json",
                ]
            )

        self.assertEqual(code, 3)
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["schema"], "codehouse.cli_error.v0")
        self.assertEqual(result["tool"], "release_gate")
        self.assertEqual(result["status"], "blocked_gate")
        self.assertEqual(stderr.getvalue(), "")
        self.assertFalse(out.exists())

    def test_empty_selection_is_refused(self) -> None:
        manifest = self.write_manifest(include=["nothing/matches/*"])
        with self.assertRaises(GateFailure):
            run(
                self.source,
                manifest,
                self.root / "export",
                self.secrets,
                check=False,
            )

    def test_open_source_profile_reports_missing_private_policy(self) -> None:
        empty = self.root / "not-configured"
        manifest = self.write_manifest(profile="open_source")
        code, report = run(
            self.source,
            manifest,
            self.root / "export",
            empty,
            check=False,
        )
        self.assertEqual(code, 0)
        self.assertEqual(report["policy_coverage"], "not_configured")
        receipt = json.loads(
            (self.root / "export/release-receipt.json").read_text("utf-8")
        )
        self.assertEqual(receipt["policy_coverage"], "not_configured")

    def test_open_source_profile_refuses_partial_private_policy(self) -> None:
        partial = self.root / "partial-policy"
        partial.mkdir()
        (partial / "egress_denylist_contact.txt").write_text(
            "contact:private-example\n",
            "utf-8",
        )
        with self.assertRaises(GateFailure):
            run(
                self.source,
                self.write_manifest(profile="open_source"),
                self.root / "export",
                partial,
                check=False,
            )

    def test_unpinned_binary_is_blocked(self) -> None:
        (self.source / "logo.png").write_bytes(
            b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
        )
        manifest = self.write_manifest(
            include=["README.md", "codehouse/*.py", "logo.png"]
        )
        code, report = run(
            self.source,
            manifest,
            self.root / "export",
            self.secrets,
            check=False,
        )
        self.assertEqual(code, 2)
        self.assertIn("unscannable", {item["rule"] for item in report["findings"]})

    def test_pinned_binary_is_allowed(self) -> None:
        blob = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
        (self.source / "logo.png").write_bytes(blob)
        manifest = self.write_manifest(
            include=["README.md", "codehouse/*.py", "logo.png"],
            binary_allow={"logo.png": hashlib.sha256(blob).hexdigest()},
        )
        code, report = run(
            self.source,
            manifest,
            self.root / "export",
            self.secrets,
            check=False,
        )
        self.assertEqual(code, 0, report["findings"])

    def test_structural_deny_survives_a_careless_glob(self) -> None:
        (self.source / "deploy.key").write_text(
            "not actually a key, but named like one\n",
            "utf-8",
        )
        manifest = self.write_manifest(include=["*", "codehouse/*.py"])
        code, report = run(
            self.source,
            manifest,
            self.root / "export",
            self.secrets,
            check=False,
        )
        self.assertEqual(code, 2)
        self.assertIn("structural", {item["rule"] for item in report["findings"]})

    def test_symlink_is_never_followed(self) -> None:
        target = self.root / "outside.txt"
        target.write_text("secret material outside the source root\n", "utf-8")
        (self.source / "link.md").symlink_to(target)
        manifest = self.write_manifest(
            include=["README.md", "codehouse/*.py", "link.md"]
        )
        code, report = run(
            self.source,
            manifest,
            self.root / "export",
            self.secrets,
            check=False,
        )
        self.assertEqual(code, 2)
        self.assertIn("symlink", {item["rule"] for item in report["findings"]})

    def test_check_mode_writes_nothing(self) -> None:
        out = self.root / "export"
        code, report = run(
            self.source,
            self.write_manifest(),
            out,
            self.secrets,
            check=True,
        )
        self.assertEqual(code, 0)
        self.assertFalse(report["written"])
        self.assertFalse(out.exists())

    def test_oversize_file_is_blocked(self) -> None:
        (self.source / "codehouse/envelope.py").write_text(
            "x = 1\n" * 5000,
            "utf-8",
        )
        manifest = self.write_manifest(max_file_bytes=1024)
        code, report = run(
            self.source,
            manifest,
            self.root / "export",
            self.secrets,
            check=False,
        )
        self.assertEqual(code, 2)
        self.assertIn("oversize", {item["rule"] for item in report["findings"]})

    def test_known_secret_digest_is_blocked(self) -> None:
        body = "an otherwise innocuous looking string\n"
        (self.source / "codehouse/envelope.py").write_text(body, "utf-8")
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        (self.secrets / "egress_denylist_keys.json").write_text(
            json.dumps({"known_secret_sha256": [digest]}),
            "utf-8",
        )
        code, report = run(
            self.source,
            self.write_manifest(),
            self.root / "export",
            self.secrets,
            check=False,
        )
        self.assertEqual(code, 2)
        self.assertIn("known_secret", {item["rule"] for item in report["findings"]})

    def test_fold_collapses_separators_and_confusables(self) -> None:
        self.assertEqual(fold("P E T R O V I C H"), "petrovich")
        self.assertEqual(fold("pe​trovich"), "petrovich")
        self.assertEqual(fold("petrоvich"), "petrovich")
        self.assertEqual(fold("reꟲeipts"), "receipts")

    def test_manifest_selection_does_not_treat_digit_one_as_letter_l(self) -> None:
        (self.source / "foo1.py").write_text("VALUE = 1\n", "utf-8")
        (self.source / "fool.py").write_text("VALUE = 2\n", "utf-8")
        manifest = self.write_manifest(include=["README.md", "foo1.py"])
        code, report = run(
            self.source,
            manifest,
            self.root / "export",
            self.secrets,
            check=False,
        )
        self.assertEqual(code, 0, report["findings"])
        self.assertTrue((self.root / "export/foo1.py").is_file())
        self.assertFalse((self.root / "export/fool.py").exists())

    def test_manifest_selection_requires_exact_unicode_path_spelling(self) -> None:
        (self.source / "ＲＥＡＤＭＥ.md").write_text(
            "full-width alias\n",
            "utf-8",
        )
        (self.source / "README.md").unlink()
        with self.assertRaises(GateFailure):
            run(
                self.source,
                self.write_manifest(
                    include=["README.md", "codehouse/*.py"]
                ),
                self.root / "export",
                self.secrets,
                check=False,
            )
        self.assertFalse((self.root / "export").exists())


if __name__ == "__main__":
    unittest.main()
