"""Hardening contract for the public release gate.

These tests intentionally exercise the blockers recorded in
``2026-07-27_petrovich_release_gate_cold_review_v0.md``. They are independent
of the gate implementation and do not patch production code on disk.

The old v0 gate is expected to fail this file. A repaired gate may either
refuse a concurrent source mutation or publish the exact immutable bytes it
scanned, but it must never publish later bytes from the mutable source tree.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import tools.release_gate as release_gate  # noqa: E402


HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")
PUBLIC_RECEIPT_ALLOWED_KEYS = {
    "created_at",
    "excluded",
    "files",
    "gate",
    "gate_sha256",
    "gate_version",
    "manifest_sha256",
    "payload_bytes",
    "policy_coverage",
    "policy_revision",
    "policy_sha256",
    "profile",
    "receipt_version",
    "schema",
    "scope",
    "selected",
    "selected_file_count",
    "target",
    "tree_sha256",
    "verdict",
}
PUBLIC_RECEIPT_REQUIRED_KEYS = {
    "excluded",
    "files",
    "gate_sha256",
    "manifest_sha256",
    "payload_bytes",
    "policy_coverage",
    "policy_sha256",
    "profile",
    "schema",
    "selected",
    "target",
    "tree_sha256",
}
PUBLIC_RECEIPT_FORBIDDEN_KEYS = {
    "denylist",
    "denylist_terms",
    "diagnostics",
    "errors",
    "excluded_paths",
    "findings",
    "out",
    "output",
    "private",
    "secrets",
    "source",
    "source_path",
    "staging",
    "written",
}


class ReleaseGateHardeningTests(unittest.TestCase):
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

        self.source = self.root / "source"
        (self.source / "codehouse").mkdir(parents=True)
        (self.source / "README.md").write_bytes(
            b"# Code House\n\nA public, bounded contribution commons.\n"
        )
        (self.source / "codehouse/module.py").write_bytes(
            b"def identity(value):\n    return value\n"
        )

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def write_manifest(
        self,
        *,
        include: list[str] | None = None,
        name: str = "manifest.json",
    ) -> Path:
        manifest = {
            "target": "hardening-fixture",
            "scope": "synthetic-public-core",
            "include": include or ["README.md", "codehouse/*.py"],
        }
        path = self.root / name
        path.write_bytes(
            json.dumps(
                manifest,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        )
        return path

    def run_gate(
        self,
        *,
        source: Path | None = None,
        manifest: Path | None = None,
        out: Path | None = None,
    ) -> tuple[int, dict]:
        return release_gate.run(
            source or self.source,
            manifest or self.write_manifest(),
            out or (self.root / "export"),
            self.secrets,
            check=False,
        )

    def run_clean_export(
        self,
        out: Path,
        *,
        source: Path | None = None,
        manifest: Path | None = None,
    ) -> tuple[dict, dict, bytes]:
        code, report = self.run_gate(
            source=source,
            manifest=manifest,
            out=out,
        )
        self.assertEqual(code, 0, report)
        receipt_path = out / "release-receipt.json"
        self.assertTrue(receipt_path.is_file())
        raw = receipt_path.read_bytes()
        return report, json.loads(raw.decode("utf-8")), raw

    def snapshot_tree(self, root: Path) -> dict[str, tuple[str, object]]:
        if not root.exists() and not root.is_symlink():
            return {"<root>": ("missing", None)}

        snapshot: dict[str, tuple[str, object]] = {
            "<root>": ("symlink", os.readlink(root))
            if root.is_symlink()
            else ("directory", None)
        }
        if root.is_symlink():
            return snapshot

        for path in sorted(root.rglob("*")):
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                snapshot[rel] = ("symlink", os.readlink(path))
            elif path.is_dir():
                snapshot[rel] = ("directory", None)
            else:
                snapshot[rel] = ("file", path.read_bytes())
        return snapshot

    def assert_refused_without_mutation(
        self,
        *,
        source: Path,
        manifest: Path,
        out: Path,
    ) -> None:
        before = self.snapshot_tree(self.root)
        result: tuple[int, dict] | None = None
        raised: Exception | None = None
        try:
            result = self.run_gate(
                source=source,
                manifest=manifest,
                out=out,
            )
        except Exception as exc:  # A fail-closed exception is acceptable here.
            raised = exc

        after = self.snapshot_tree(self.root)
        self.assertEqual(
            after,
            before,
            "an unsafe destination must be rejected before any filesystem mutation",
        )
        if raised is None:
            self.assertIsNotNone(result)
            self.assertNotEqual(
                result[0],
                0,
                "an unsafe destination must not return a clean release",
            )

    def assert_blocked_without_export(
        self,
        *,
        manifest: Path,
        out: Path,
    ) -> dict:
        code, report = self.run_gate(manifest=manifest, out=out)
        self.assertNotEqual(code, 0, report)
        self.assertFalse(out.exists(), "a blocked release must not leave an export")
        return report

    def test_scanned_bytes_are_the_exact_exported_bytes_under_mutation(self) -> None:
        clean = (self.source / "README.md").read_bytes()
        post_scan = b"token = 'ghp_abcdefghijklmnopqrstuvwxyz0123'\n"
        out = self.root / "mutation-export"
        manifest = self.write_manifest()
        mutation_observed = False

        def mutate_source_once(rel: Path) -> None:
            nonlocal mutation_observed
            if rel.as_posix() == "README.md" and not mutation_observed:
                (self.source / rel).write_bytes(post_scan)
                mutation_observed = True

        original_scan_snapshot = release_gate.scan_snapshot

        def scan_snapshot_then_mutate(
            snapshot: release_gate.Snapshot,
            deny: release_gate.Denylists,
            loaded_manifest: dict,
        ) -> list[release_gate.Finding]:
            findings = original_scan_snapshot(snapshot, deny, loaded_manifest)
            mutate_source_once(snapshot.rel)
            return findings

        with mock.patch.object(
            release_gate,
            "scan_snapshot",
            side_effect=scan_snapshot_then_mutate,
        ):
            code, report = self.run_gate(manifest=manifest, out=out)

        self.assertTrue(mutation_observed, "the mutation stand did not execute")
        if code != 0:
            self.assertFalse(
                out.exists(),
                "a gate that detects concurrent mutation must publish nothing",
            )
            return

        exported = (out / "README.md").read_bytes()
        self.assertEqual(
            exported,
            clean,
            "the gate exported bytes read after the clean scan",
        )
        self.assertNotEqual(exported, post_scan)
        receipt = json.loads((out / "release-receipt.json").read_text("utf-8"))
        self.assertEqual(
            receipt["files"]["README.md"],
            hashlib.sha256(exported).hexdigest(),
            "the receipt must bind the same immutable bytes that were exported",
        )
        self.assertEqual(report["files"]["README.md"], receipt["files"]["README.md"])

    def test_public_receipt_omits_private_diagnostics_and_terms(self) -> None:
        excluded_name = "Mnema_PRIVATE_INTERNAL_PLAN.md"
        (self.source / excluded_name).write_text(
            "Fictional Holding Group and example-private-term\n",
            "utf-8",
        )
        out = self.root / "public-receipt-export"
        _, receipt, raw = self.run_clean_export(
            out,
            manifest=self.write_manifest(),
        )
        rendered = raw.decode("utf-8")

        forbidden_values = (
            self.root.as_posix(),
            self.source.as_posix(),
            excluded_name,
            "Fictional Holding Group",
            "Testchild",
            "example-private-term",
            "Mnema",
            "Petrovich",
        )
        for value in forbidden_values:
            with self.subTest(value=value):
                self.assertNotIn(value.casefold(), rendered.casefold())

        for key in PUBLIC_RECEIPT_FORBIDDEN_KEYS:
            with self.subTest(key=key):
                self.assertNotIn(key, receipt)

    def test_out_equal_to_source_is_rejected_before_mutation(self) -> None:
        self.assert_refused_without_mutation(
            source=self.source,
            manifest=self.write_manifest(),
            out=self.source,
        )

    def test_out_inside_source_is_rejected_before_mutation(self) -> None:
        self.assert_refused_without_mutation(
            source=self.source,
            manifest=self.write_manifest(),
            out=self.source / "nested-export",
        )

    def test_source_inside_out_is_rejected_before_mutation(self) -> None:
        outer = self.root / "outer-release"
        nested_source = outer / "source"
        (nested_source / "codehouse").mkdir(parents=True)
        (nested_source / "README.md").write_text("# Public fixture\n", "utf-8")
        (nested_source / "codehouse/module.py").write_text("VALUE = 1\n", "utf-8")

        self.assert_refused_without_mutation(
            source=nested_source,
            manifest=self.write_manifest(name="nested-manifest.json"),
            out=outer,
        )

    def test_preexisting_out_is_refused_and_not_recursively_deleted(self) -> None:
        out = self.root / "existing-export"
        (out / "operator-owned").mkdir(parents=True)
        (out / "operator-owned/keep.txt").write_bytes(b"must survive unchanged\n")

        self.assert_refused_without_mutation(
            source=self.source,
            manifest=self.write_manifest(),
            out=out,
        )

    def test_output_appearing_at_commit_is_not_replaced(self) -> None:
        out = self.root / "commit-race-export"
        original = release_gate._rename_noreplace

        def appear_then_commit(
            source_dir_fd,
            source_name,
            destination_dir_fd,
            destination_name,
        ):
            os.mkdir(destination_name, dir_fd=destination_dir_fd)
            return original(
                source_dir_fd,
                source_name,
                destination_dir_fd,
                destination_name,
            )

        with mock.patch.object(
            release_gate,
            "_rename_noreplace",
            side_effect=appear_then_commit,
        ):
            with self.assertRaises(release_gate.GateFailure):
                self.run_gate(out=out)

        self.assertTrue(out.is_dir())
        self.assertEqual(list(out.iterdir()), [])

    def test_staging_namespace_substitution_cannot_return_clean(self) -> None:
        out = self.root / "staging-swap-export"
        original = release_gate._rename_noreplace

        def substitute_then_commit(
            source_dir_fd,
            source_name,
            destination_dir_fd,
            destination_name,
        ):
            os.rename(
                source_name,
                "displaced-payload",
                src_dir_fd=source_dir_fd,
                dst_dir_fd=source_dir_fd,
            )
            os.mkdir(source_name, dir_fd=source_dir_fd)
            replacement_fd = os.open(
                source_name,
                os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
                dir_fd=source_dir_fd,
            )
            try:
                malicious = os.open(
                    "README.md",
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o644,
                    dir_fd=replacement_fd,
                )
                try:
                    os.write(malicious, b"post-scan replacement\n")
                finally:
                    os.close(malicious)
            finally:
                os.close(replacement_fd)
            return original(
                source_dir_fd,
                source_name,
                destination_dir_fd,
                destination_name,
            )

        with mock.patch.object(
            release_gate,
            "_rename_noreplace",
            side_effect=substitute_then_commit,
        ):
            with self.assertRaises(release_gate.GateFailure):
                self.run_gate(out=out)

        self.assertFalse(out.exists())

    def test_path_folding_blocks_uppercase_receipts_directory(self) -> None:
        (self.source / "Receipts").mkdir()
        (self.source / "Receipts/public-looking.md").write_text(
            "innocent fixture body\n",
            "utf-8",
        )
        self.assert_blocked_without_export(
            manifest=self.write_manifest(
                include=["README.md", "codehouse/*.py", "Receipts/*.md"],
            ),
            out=self.root / "uppercase-receipts-export",
        )

    def test_path_folding_blocks_roster_term_in_filename(self) -> None:
        (self.source / "Petrovich_Notes.md").write_text(
            "innocent fixture body\n",
            "utf-8",
        )
        self.assert_blocked_without_export(
            manifest=self.write_manifest(include=["README.md", "*.md"]),
            out=self.root / "roster-path-export",
        )

    def test_path_folding_blocks_private_denylist_term_in_filename(self) -> None:
        (self.source / "Fictional-Holding-Group.md").write_text(
            "innocent fixture body\n",
            "utf-8",
        )
        report = self.assert_blocked_without_export(
            manifest=self.write_manifest(include=["README.md", "*.md"]),
            out=self.root / "denylist-path-export",
        )
        self.assertNotIn(
            "Fictional Holding Group",
            json.dumps(report, ensure_ascii=False),
            "a path finding must not echo the matched private denylist term",
        )

    def test_nfkc_colliding_selected_paths_block_the_projection(self) -> None:
        (self.source / "A.md").write_text("first public file\n", "utf-8")
        (self.source / "\uff21.md").write_text("second public file\n", "utf-8")
        out = self.root / "nfkc-collision-export"

        with self.assertRaises(release_gate.GateFailure):
            self.run_gate(
                manifest=self.write_manifest(include=["*.md", "codehouse/*.py"]),
                out=out,
            )
        self.assertFalse(out.exists())

    def test_receipt_binds_exact_gate_and_private_policy_revision(self) -> None:
        manifest = self.write_manifest()
        _, receipt_a, _ = self.run_clean_export(
            self.root / "digest-export-a",
            manifest=manifest,
        )
        _, receipt_b, _ = self.run_clean_export(
            self.root / "digest-export-b",
            manifest=manifest,
        )

        gate_bytes = Path(release_gate.__file__).resolve().read_bytes()
        expected_gate_digest = hashlib.sha256(gate_bytes).hexdigest()
        expected_manifest_digest = hashlib.sha256(manifest.read_bytes()).hexdigest()

        for receipt in (receipt_a, receipt_b):
            self.assertRegex(receipt["gate_sha256"], HEX_SHA256)
            self.assertRegex(receipt["policy_sha256"], HEX_SHA256)
            self.assertEqual(receipt["gate_sha256"], expected_gate_digest)
            self.assertEqual(receipt["manifest_sha256"], expected_manifest_digest)

        self.assertEqual(receipt_a["gate_sha256"], receipt_b["gate_sha256"])
        self.assertEqual(receipt_a["policy_sha256"], receipt_b["policy_sha256"])

        (self.secrets / "egress_denylist_contact.txt").write_text(
            "contact:another-private-term\n",
            "utf-8",
        )
        _, receipt_c, _ = self.run_clean_export(
            self.root / "digest-export-c",
            manifest=manifest,
        )
        self.assertEqual(receipt_c["gate_sha256"], expected_gate_digest)
        self.assertNotEqual(
            receipt_c["policy_sha256"],
            receipt_a["policy_sha256"],
            "changing private policy bytes must change the public policy digest",
        )

    def test_generated_public_receipt_has_only_public_safe_shape(self) -> None:
        out = self.root / "shape-export"
        _, receipt, raw = self.run_clean_export(
            out,
            manifest=self.write_manifest(),
        )

        self.assertTrue(
            PUBLIC_RECEIPT_REQUIRED_KEYS.issubset(receipt),
            PUBLIC_RECEIPT_REQUIRED_KEYS - set(receipt),
        )
        self.assertTrue(
            set(receipt).issubset(PUBLIC_RECEIPT_ALLOWED_KEYS),
            set(receipt) - PUBLIC_RECEIPT_ALLOWED_KEYS,
        )
        self.assertTrue(PUBLIC_RECEIPT_FORBIDDEN_KEYS.isdisjoint(receipt))

        self.assertIsInstance(receipt["selected"], int)
        self.assertNotIsInstance(receipt["selected"], bool)
        self.assertGreater(receipt["selected"], 0)
        self.assertIsInstance(receipt["excluded"], int)
        self.assertNotIsInstance(receipt["excluded"], bool)
        self.assertGreaterEqual(receipt["excluded"], 0)
        if "selected_file_count" in receipt:
            self.assertEqual(receipt["selected_file_count"], receipt["selected"])
        self.assertIsInstance(receipt["payload_bytes"], int)
        self.assertNotIsInstance(receipt["payload_bytes"], bool)
        self.assertGreater(receipt["payload_bytes"], 0)
        self.assertEqual(receipt.get("verdict", "CLEAN"), "CLEAN")

        for key in (
            "gate_sha256",
            "manifest_sha256",
            "policy_sha256",
            "tree_sha256",
        ):
            with self.subTest(digest=key):
                self.assertIsInstance(receipt[key], str)
                self.assertRegex(receipt[key], HEX_SHA256)

        self.assertIsInstance(receipt["files"], dict)
        self.assertGreater(len(receipt["files"]), 0)
        for rel, digest in receipt["files"].items():
            with self.subTest(path=rel):
                path = Path(rel)
                self.assertFalse(path.is_absolute())
                self.assertNotIn("..", path.parts)
                self.assertRegex(digest, HEX_SHA256)

        rendered = raw.decode("utf-8")
        self.assertNotIn(self.root.as_posix(), rendered)
        self.assertNotRegex(rendered, r"(?m)(?:^|[\"'\s])/(?:Users|home|tmp)/")


if __name__ == "__main__":
    unittest.main()
