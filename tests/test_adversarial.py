from __future__ import annotations

import hashlib
import json
import random
import unicodedata
import unittest
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import codehouse.envelope as envelope_module
from codehouse import (
    EnvelopeError,
    load_contribution,
    validate_artifact,
    validate_contribution,
)

ROOT = Path(__file__).resolve().parents[1]
POLICY_PIN = ROOT / "schemas/display-policy-pin.v0.json"
FIXED_NOW = datetime(2026, 7, 27, 1, 0, tzinfo=timezone.utc)


def fixture() -> dict:
    return json.loads(
        (ROOT / "fixtures/valid/anonymous_patch.json").read_text(encoding="utf-8")
    )


class AdversarialShapeTests(unittest.TestCase):
    def test_every_root_field_fails_closed_on_array_replacement(self) -> None:
        original = fixture()
        for field in original:
            with self.subTest(field=field):
                value = deepcopy(original)
                value[field] = []
                with self.assertRaises(EnvelopeError):
                    validate_contribution(value, now=FIXED_NOW)

    def test_every_artifact_field_fails_closed_on_array_replacement(self) -> None:
        original = fixture()
        for field in original["artifact"]:
            with self.subTest(field=field):
                value = deepcopy(original)
                value["artifact"][field] = []
                with self.assertRaises(EnvelopeError):
                    validate_contribution(value, now=FIXED_NOW)

    def test_every_attribution_field_fails_closed_on_array_replacement(self) -> None:
        original = fixture()
        for field in original["attribution"]:
            with self.subTest(field=field):
                value = deepcopy(original)
                value["attribution"][field] = []
                with self.assertRaises(EnvelopeError):
                    validate_contribution(value, now=FIXED_NOW)

    def test_fractional_timestamp_is_rejected_to_match_schema(self) -> None:
        value = fixture()
        value["created_at"] = "2026-07-27T00:30:00.123Z"
        with self.assertRaisesRegex(EnvelopeError, "UTC Z timestamp"):
            validate_contribution(value, now=FIXED_NOW)

    def test_naive_validation_clock_is_rejected(self) -> None:
        with self.assertRaisesRegex(EnvelopeError, "timezone-aware"):
            validate_contribution(fixture(), now=datetime(2026, 7, 27, 1, 0))

    def test_non_datetime_validation_clock_is_rejected(self) -> None:
        with self.assertRaisesRegex(EnvelopeError, "timezone-aware"):
            validate_contribution(fixture(), now="2026-07-27T01:00:00Z")

    def test_oversized_envelope_is_rejected_before_parse(self) -> None:
        with self.assertRaisesRegex(EnvelopeError, "byte size"):
            load_contribution(b" " * (64 * 1024 + 1))

    def test_huge_json_integer_is_rejected_cleanly(self) -> None:
        raw = b'{"n":' + (b"1" * 100) + b"}"
        with self.assertRaisesRegex(EnvelopeError, "integer is too large"):
            load_contribution(raw)

    def test_escaped_lone_surrogate_is_rejected_cleanly(self) -> None:
        value = fixture()
        value["intent"]["summary"] = "\ud800"
        loaded = load_contribution(json.dumps(value).encode("utf-8"))
        with self.assertRaisesRegex(EnvelopeError, "canonicalizable JSON"):
            validate_contribution(loaded, now=FIXED_NOW)

    def test_excessive_nesting_is_rejected(self) -> None:
        value: object = "leaf"
        for _ in range(14):
            value = {"x": value}
        with self.assertRaisesRegex(EnvelopeError, "nesting"):
            load_contribution(json.dumps(value).encode("utf-8"))

    def test_parser_depth_is_bounded_before_json_loads(self) -> None:
        depth = 5000
        raw = b'{"x":' + (b"[" * depth) + b"0" + (b"]" * depth) + b"}"
        with self.assertRaisesRegex(EnvelopeError, "nesting") as caught:
            load_contribution(raw)
        self.assertIs(type(caught.exception), EnvelopeError)

    def test_cyclic_library_input_is_rejected_without_recursion_error(self) -> None:
        value: dict[str, object] = {}
        value["self"] = value
        with self.assertRaises(EnvelopeError) as caught:
            validate_contribution(value, now=FIXED_NOW)
        self.assertIs(type(caught.exception), EnvelopeError)

    def test_bounded_random_inputs_never_escape_generic_exceptions(self) -> None:
        random_source = random.Random(0xC0DE)
        for index in range(1000):
            raw = random_source.randbytes(random_source.randint(1, 512))
            try:
                parsed = load_contribution(raw)
            except EnvelopeError:
                continue
            except Exception as exc:  # pragma: no cover - failure diagnostic
                self.fail(
                    f"generic {type(exc).__name__} escaped for fuzz case {index}: {exc}"
                )
            self.assertIsInstance(parsed, dict)

    def test_brackets_inside_json_strings_do_not_consume_depth_budget(self) -> None:
        value = fixture()
        value["intent"]["summary"] = "[[[{{{ordinary text}}}]]]"
        loaded = load_contribution(json.dumps(value).encode("utf-8"))
        result = validate_contribution(loaded, now=FIXED_NOW)
        self.assertTrue(result.anonymous)

    def test_reviewer_text_rejects_display_controls(self) -> None:
        controls = {
            "c1": "\u0085",
            "zero_width_space": "\u200b",
            "right_to_left_mark": "\u200f",
            "right_to_left_override": "\u202e",
            "line_separator": "\u2028",
            "bidi_isolate": "\u2066",
            "word_joiner": "\u2060",
            "tag_character": "\U000e0001",
        }
        for name, character in controls.items():
            with self.subTest(name=name):
                value = fixture()
                value["intent"]["title"] = f"left{character}right"
                with self.assertRaises(EnvelopeError):
                    validate_contribution(value, now=FIXED_NOW)

    def test_all_format_controls_except_joiners_are_rejected(self) -> None:
        leaks = []
        for codepoint in range(0x110000):
            if (
                unicodedata.category(chr(codepoint)) != "Cf"
                or codepoint in envelope_module.DISPLAY_FORMAT_EXCEPTIONS
            ):
                continue
            try:
                envelope_module._text(
                    f"a{chr(codepoint)}b",
                    field="intent.title",
                )
            except EnvelopeError:
                continue
            leaks.append(f"U+{codepoint:04X}")
        self.assertEqual(leaks, [])

    def test_all_runtime_control_characters_are_covered_by_fixed_ranges(self) -> None:
        misses = []
        count = 0
        for codepoint in range(0x110000):
            if unicodedata.category(chr(codepoint)) != "Cc":
                continue
            count += 1
            if envelope_module._display_risk_reason(codepoint) != "control_character":
                misses.append(f"U+{codepoint:04X}")
        self.assertEqual(count, 65)
        self.assertEqual(misses, [])

    def test_display_decisions_do_not_read_runtime_unicode_categories(self) -> None:
        with mock.patch.object(
            envelope_module.unicodedata,
            "category",
            side_effect=AssertionError("runtime category reached policy decision"),
        ):
            self.assertIsNone(envelope_module._display_risk_reason(0x0378))
            self.assertEqual(
                envelope_module._display_risk_reason(0x0890),
                "format_control",
            )
            self.assertEqual(
                envelope_module._display_risk_reason(0x0085),
                "control_character",
            )

    def test_unicode_16_format_control_baseline_is_rejected(self) -> None:
        leaks = []
        count = 0
        for start, end in envelope_module.FORMAT_CONTROL_RANGES:
            for codepoint in range(start, end + 1):
                count += 1
                if codepoint in envelope_module.DISPLAY_FORMAT_EXCEPTIONS:
                    continue
                try:
                    envelope_module._text(
                        f"a{chr(codepoint)}b",
                        field="intent.title",
                    )
                except EnvelopeError:
                    continue
                leaks.append(f"U+{codepoint:04X}")
        self.assertEqual(count, 170)
        self.assertEqual(leaks, [])

    def test_default_ignorable_property_ranges_are_rejected(self) -> None:
        leaks = []
        count = 0
        for start, end in envelope_module.DEFAULT_IGNORABLE_RANGES:
            for codepoint in range(start, end + 1):
                count += 1
                if codepoint in envelope_module.DISPLAY_FORMAT_EXCEPTIONS:
                    continue
                try:
                    envelope_module._text(
                        f"a{chr(codepoint)}b",
                        field="intent.title",
                    )
                except EnvelopeError:
                    continue
                leaks.append(f"U+{codepoint:04X}")
        self.assertEqual(count, 4174)
        self.assertEqual(leaks, [])

    def test_known_blank_rendering_characters_are_rejected(self) -> None:
        codepoints = {0x115F, 0x1160, 0x17B4, 0x17B5, 0x180B, 0x2800, 0x3164, 0xFFA0}
        for codepoint in codepoints:
            with self.subTest(codepoint=f"U+{codepoint:04X}"):
                with self.assertRaises(EnvelopeError):
                    envelope_module._text(
                        f"a{chr(codepoint)}b",
                        field="intent.title",
                    )

    def test_display_policy_program_binds_order_context_and_sample_limit(self) -> None:
        self.assertEqual(
            envelope_module.UNICODE_DATA_VERSION,
            unicodedata.unidata_version,
        )
        self.assertEqual(
            envelope_module.DISPLAY_POLICY,
            "codehouse.display.v6+unicode16.0.0",
        )
        expected_policy_digest = hashlib.sha256(
            envelope_module._canonical_json_bytes(
                envelope_module._display_policy_payload()
            )
        ).hexdigest()
        self.assertEqual(
            envelope_module.DISPLAY_POLICY_SHA256,
            expected_policy_digest,
        )
        policy = envelope_module._display_policy_payload()
        self.assertEqual(
            tuple(policy["result_stage"]["closed_vocabulary"]),
            (
                "descriptor_valid",
                "rejected",
                "artifact_verified",
                "artifact_verified_with_display_risk",
                "artifact_identified_unscanned",
            ),
        )
        self.assertEqual(
            tuple(policy["result_stage"]["non_artifact_stages"]),
            ("descriptor_valid", "rejected"),
        )
        pin = json.loads(POLICY_PIN.read_text(encoding="utf-8"))
        self.assertEqual(
            set(pin),
            {
                "schema",
                "display_policy",
                "display_policy_sha256",
                "canonical_payload_command",
            },
        )
        self.assertEqual(pin["display_policy"], envelope_module.DISPLAY_POLICY)
        self.assertEqual(
            pin["display_policy_sha256"],
            envelope_module.DISPLAY_POLICY_SHA256,
        )

        reordered = envelope_module._display_policy_payload()
        reordered["display_risk_rules"][3:5] = reversed(
            reordered["display_risk_rules"][3:5]
        )
        reordered_digest = hashlib.sha256(
            envelope_module._canonical_json_bytes(reordered)
        ).hexdigest()
        self.assertNotEqual(expected_policy_digest, reordered_digest)

        mutated = envelope_module._display_policy_payload()
        mutated["review_output"]["max_display_risk_samples"] += 1
        mutated_digest = hashlib.sha256(
            envelope_module._canonical_json_bytes(mutated)
        ).hexdigest()
        self.assertNotEqual(expected_policy_digest, mutated_digest)

        profile_mutation = envelope_module._display_policy_payload()
        profile_mutation["reviewer_text"]["field_profiles"][0][
            "max_utf8_bytes"
        ] += 1
        profile_digest = hashlib.sha256(
            envelope_module._canonical_json_bytes(profile_mutation)
        ).hexdigest()
        self.assertNotEqual(expected_policy_digest, profile_digest)

        sample_semantics_mutation = envelope_module._display_policy_payload()
        sample_semantics_mutation["review_output"]["sample_selection"] = "last_n"
        sample_semantics_digest = hashlib.sha256(
            envelope_module._canonical_json_bytes(sample_semantics_mutation)
        ).hexdigest()
        self.assertNotEqual(expected_policy_digest, sample_semantics_digest)

        artifact_disposition_mutation = envelope_module._display_policy_payload()
        artifact_disposition_mutation["artifact_media"]["profiles"][0][
            "risk_disposition"
        ] = "reject"
        artifact_disposition_digest = hashlib.sha256(
            envelope_module._canonical_json_bytes(artifact_disposition_mutation)
        ).hexdigest()
        self.assertNotEqual(expected_policy_digest, artifact_disposition_digest)

        for field, value in (
            ("allowed_kinds", ("patch",)),
            ("max_bytes", 1234),
            ("base_stage", "different_stage"),
        ):
            with self.subTest(artifact_policy_field=field):
                mutation = envelope_module._display_policy_payload()
                mutation["artifact_media"]["profiles"][0][field] = value
                digest = hashlib.sha256(
                    envelope_module._canonical_json_bytes(mutation)
                ).hexdigest()
                self.assertNotEqual(expected_policy_digest, digest)

        identification_mutation = envelope_module._display_policy_payload()
        identification_mutation["artifact_media"]["profiles"][1][
            "identification"
        ]["values"] = ("# v99 git bundle\n",)
        identification_digest = hashlib.sha256(
            envelope_module._canonical_json_bytes(identification_mutation)
        ).hexdigest()
        self.assertNotEqual(expected_policy_digest, identification_digest)

    def test_invalid_display_policy_programs_fail_validation(self) -> None:
        valid_display = envelope_module.DISPLAY_RISK_RULES
        valid_diff = envelope_module.DIFF_SCAN_RULES
        valid_profiles = envelope_module.REVIEWER_TEXT_FIELD_PROFILES
        valid_artifacts = envelope_module.ARTIFACT_MEDIA_PROFILES

        def changed_media_profile(
            profile_index: int,
            field_index: int,
            value: object,
        ) -> tuple[tuple[object, ...], ...]:
            profiles = [list(profile) for profile in valid_artifacts]
            profiles[profile_index][field_index] = value
            return tuple(tuple(profile) for profile in profiles)

        def changed_media_profile_fields(
            profile_index: int,
            changes: dict[int, object],
        ) -> tuple[tuple[object, ...], ...]:
            profiles = [list(profile) for profile in valid_artifacts]
            for field_index, value in changes.items():
                profiles[profile_index][field_index] = value
            return tuple(tuple(profile) for profile in profiles)

        cases = (
            (
                "duplicate risk-rule ids",
                valid_display + (valid_display[0],),
                valid_diff,
                valid_profiles,
                valid_artifacts,
            ),
            (
                "unsupported risk matcher",
                (("bad", "unknown", (), None),),
                valid_diff,
                valid_profiles,
                valid_artifacts,
            ),
            (
                "duplicate diff-rule ids",
                valid_display,
                valid_diff + (valid_diff[0],),
                valid_profiles,
                valid_artifacts,
            ),
            (
                "unsupported diff matcher",
                valid_display,
                (("bad", "unknown", (), "accept", None), valid_diff[-1]),
                valid_profiles,
                valid_artifacts,
            ),
            (
                "unsupported diff action",
                valid_display,
                (("bad", "codepoints", (1,), "unknown", None), valid_diff[-1]),
                valid_profiles,
                valid_artifacts,
            ),
            (
                "fallback must be last",
                valid_display,
                (valid_diff[-1], valid_diff[0]),
                valid_profiles,
                valid_artifacts,
            ),
            (
                "exactly one diff fallback",
                valid_display,
                valid_diff[:-1],
                valid_profiles,
                valid_artifacts,
            ),
            (
                "duplicate field-profile ids",
                valid_display,
                valid_diff,
                valid_profiles + (valid_profiles[0],),
                valid_artifacts,
            ),
            (
                "duplicate media-profile ids",
                valid_display,
                valid_diff,
                valid_profiles,
                valid_artifacts + (valid_artifacts[0],),
            ),
            (
                "exactly one media profile",
                valid_display,
                valid_diff,
                valid_profiles,
                changed_media_profile(0, 1, ("patch",)),
            ),
            (
                "identification matcher is unsupported",
                valid_display,
                valid_diff,
                valid_profiles,
                changed_media_profile(1, 3, "guess"),
            ),
            (
                "prefix identification requires values",
                valid_display,
                valid_diff,
                valid_profiles,
                changed_media_profile(1, 4, ()),
            ),
            (
                "opaque media requires content identification",
                valid_display,
                valid_diff,
                valid_profiles,
                changed_media_profile_fields(
                    0,
                    {
                        5: "opaque_bundle_unscanned",
                        6: "not_evaluated",
                        7: "opaque_bytes",
                        8: "not_applicable",
                        9: "not_evaluated",
                        10: "artifact_identified_unscanned",
                        11: None,
                    },
                ),
            ),
            (
                "identification values are duplicated",
                valid_display,
                valid_diff,
                valid_profiles,
                changed_media_profile(1, 4, ("magic", "magic")),
            ),
            (
                "identification values are not UTF-8",
                valid_display,
                valid_diff,
                valid_profiles,
                changed_media_profile(1, 4, ("\ud800",)),
            ),
            (
                "artifact stages must be distinct",
                valid_display,
                valid_diff,
                valid_profiles,
                changed_media_profile(1, 10, "artifact_verified"),
            ),
        )
        for expected, display_rules, diff_rules, profiles, artifact_profiles in cases:
            with self.subTest(expected=expected):
                with self.assertRaisesRegex(RuntimeError, expected):
                    envelope_module._validate_display_policy_program(
                        display_rules,
                        diff_rules,
                        profiles,
                        artifact_profiles,
                    )

    def test_active_policy_digest_mismatch_fails_closed_before_validation(self) -> None:
        with mock.patch.object(
            envelope_module,
            "DISPLAY_POLICY_SHA256",
            "f" * 64,
        ):
            with self.assertRaisesRegex(EnvelopeError, "advertised digest"):
                validate_contribution(fixture(), now=FIXED_NOW)

    def test_unsupported_sample_semantics_fail_policy_construction(self) -> None:
        cases = (
            ("DISPLAY_SAMPLE_SELECTION", "last_n", "sample selection"),
            (
                "DISPLAY_SAMPLE_COMMITTED_FIELDS",
                ("line", "column"),
                "committed sample fields",
            ),
            (
                "DISPLAY_SAMPLE_RUNTIME_ANNOTATION_FIELDS",
                ("name",),
                "runtime annotations",
            ),
            ("DISPLAY_TRUNCATION_RULE", "never", "truncation rule"),
            (
                "NON_ARTIFACT_RESULT_STAGES",
                ("descriptor_valid", "artifact_verified"),
                "result-stage vocabulary",
            ),
            (
                "RESULT_STAGE_VOCABULARY_SELECTION",
                "guess",
                "vocabulary selection",
            ),
        )
        for attribute, value, expected in cases:
            with self.subTest(attribute=attribute):
                with mock.patch.object(envelope_module, attribute, value):
                    with self.assertRaisesRegex(RuntimeError, expected):
                        envelope_module._validate_display_policy_program(
                            envelope_module.DISPLAY_RISK_RULES,
                            envelope_module.DIFF_SCAN_RULES,
                            envelope_module.REVIEWER_TEXT_FIELD_PROFILES,
                            envelope_module.ARTIFACT_MEDIA_PROFILES,
                        )

    def test_reviewer_field_profiles_drive_dispatch_and_policy_sha(self) -> None:
        self.assertEqual(
            envelope_module._reviewer_text_profile("intent.acceptance[7]"),
            (512, True),
        )
        self.assertEqual(
            envelope_module._intent_profile_values(
                {
                    "title": "title",
                    "summary": "summary",
                    "acceptance": ["first", "second"],
                },
                "intent.acceptance[]",
            ),
            (
                ("intent.acceptance[0]", "first"),
                ("intent.acceptance[1]", "second"),
            ),
        )

        changed_profiles = tuple(
            (profile[0], 256, True)
            if profile[0] == "intent.title"
            else profile
            for profile in envelope_module.REVIEWER_TEXT_FIELD_PROFILES
        )
        with mock.patch.object(
            envelope_module,
            "REVIEWER_TEXT_FIELD_PROFILES",
            changed_profiles,
        ):
            changed_sha = envelope_module._active_display_policy_sha256()
            self.assertNotEqual(changed_sha, envelope_module.DISPLAY_POLICY_SHA256)
            with mock.patch.object(
                envelope_module,
                "DISPLAY_POLICY_SHA256",
                changed_sha,
            ):
                multiline = fixture()
                multiline["intent"]["title"] = "left\nright"
                self.assertTrue(
                    validate_contribution(multiline, now=FIXED_NOW).anonymous
                )
                long_title = fixture()
                long_title["intent"]["title"] = "x" * 200
                self.assertTrue(
                    validate_contribution(long_title, now=FIXED_NOW).anonymous
                )

    def test_artifact_media_behavior_is_policy_profile_driven(self) -> None:
        self.assertEqual(
            envelope_module._artifact_media_profile("text/x-diff"),
            (
                ("patch", "test"),
                512 * 1024,
                "none",
                (),
                "scanned_text",
                "evaluated",
                "strict_utf8_or_reject",
                "reject_before_scan",
                "accept_with_report",
                "artifact_verified",
                "artifact_verified_with_display_risk",
            ),
        )
        self.assertEqual(
            envelope_module._artifact_media_profile(
                "application/vnd.git.bundle"
            ),
            (
                ("fork",),
                8 * 1024 * 1024,
                "git_bundle_v2_or_v3_framing",
                ("# v2 git bundle\n", "# v3 git bundle\n"),
                "opaque_bundle_unscanned",
                "not_evaluated",
                "opaque_bytes",
                "not_applicable",
                "not_evaluated",
                "artifact_identified_unscanned",
                None,
            ),
        )

    def test_every_active_identification_matcher_rejects_a_counterexample(
        self,
    ) -> None:
        counterexamples = (
            b"",
            b"ordinary text",
            b"\x00",
            b"diff --git a/x b/x\n+\xe2\x80\xae\n",
            b"PK\x03\x04arbitrary archive bytes",
        )
        active_matchers = {
            (profile[3], profile[4])
            for profile in envelope_module.ARTIFACT_MEDIA_PROFILES
            if profile[3] != "none"
        }
        self.assertTrue(active_matchers)
        for matcher, values in active_matchers:
            with self.subTest(matcher=matcher):
                rejected = False
                for data in counterexamples:
                    try:
                        envelope_module._validate_artifact_identification(
                            data,
                            matcher=matcher,
                            values=values,
                        )
                    except EnvelopeError:
                        rejected = True
                        break
                self.assertTrue(
                    rejected,
                    f"identification matcher {matcher!r} accepts every "
                    "contract counterexample",
                )

    def test_media_kind_identification_and_stage_move_with_policy_sha(self) -> None:
        changed_profiles = tuple(
            (
                profile[0],
                ("test",)
                if profile[0] == "text/x-diff"
                else ("patch", "fork"),
                *profile[2:],
            )
            for profile in envelope_module.ARTIFACT_MEDIA_PROFILES
        )
        with mock.patch.object(
            envelope_module,
            "ARTIFACT_MEDIA_PROFILES",
            changed_profiles,
        ):
            changed_sha = envelope_module._active_display_policy_sha256()
            self.assertNotEqual(changed_sha, envelope_module.DISPLAY_POLICY_SHA256)
            with mock.patch.object(
                envelope_module,
                "DISPLAY_POLICY_SHA256",
                changed_sha,
            ):
                value = fixture()
                value["artifact"]["media_type"] = (
                    "application/vnd.git.bundle"
                )
                descriptor = validate_contribution(value, now=FIXED_NOW)
                self.assertEqual(
                    descriptor.artifact_media_type,
                    "application/vnd.git.bundle",
                )

        custom_identification_and_stage = tuple(
            (
                *profile[:4],
                ("CUSTOM\n",),
                *profile[5:10],
                "artifact_identified_custom_unscanned",
                profile[11],
            )
            if profile[0] == "application/vnd.git.bundle"
            else profile
            for profile in envelope_module.ARTIFACT_MEDIA_PROFILES
        )
        with mock.patch.object(
            envelope_module,
            "ARTIFACT_MEDIA_PROFILES",
            custom_identification_and_stage,
        ):
            changed_sha = envelope_module._active_display_policy_sha256()
            self.assertNotEqual(changed_sha, envelope_module.DISPLAY_POLICY_SHA256)
            with mock.patch.object(
                envelope_module,
                "DISPLAY_POLICY_SHA256",
                changed_sha,
            ):
                data = (
                    b"CUSTOM\n"
                    + (b"0" * 40)
                    + b" refs/heads/main\n\n"
                    + b"PACK\x00\x00\x00\x02\x00\x00\x00\x00"
                )
                value = fixture()
                value["kind"] = "fork"
                value["artifact"] = {
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "size_bytes": len(data),
                    "media_type": "application/vnd.git.bundle",
                }
                descriptor = validate_contribution(value, now=FIXED_NOW)
                artifact = validate_artifact(descriptor, data)
                self.assertEqual(
                    artifact.verification_stage,
                    "artifact_identified_custom_unscanned",
                )

    def test_display_reason_dispatch_is_derived_from_ordered_policy_rules(
        self,
    ) -> None:
        self.assertEqual(
            envelope_module._display_risk_reason(0xE0001),
            "tag_character",
        )
        reordered = list(envelope_module.DISPLAY_RISK_RULES)
        tag_index = next(
            index for index, rule in enumerate(reordered) if rule[0] == "tag_character"
        )
        format_index = next(
            index
            for index, rule in enumerate(reordered)
            if rule[0] == "format_control"
        )
        reordered[tag_index], reordered[format_index] = (
            reordered[format_index],
            reordered[tag_index],
        )
        with mock.patch.object(
            envelope_module,
            "DISPLAY_RISK_RULES",
            tuple(reordered),
        ):
            self.assertEqual(
                envelope_module._display_risk_reason(0xE0001),
                "format_control",
            )

    def test_diff_context_dispatch_is_derived_from_ordered_policy_rules(
        self,
    ) -> None:
        self.assertIsNone(envelope_module._diff_display_reason("\r\n", 0))
        reordered = list(envelope_module.DIFF_SCAN_RULES)
        crlf_index = next(
            index for index, rule in enumerate(reordered) if rule[0] == "crlf_sequence"
        )
        standalone_index = next(
            index
            for index, rule in enumerate(reordered)
            if rule[0] == "standalone_carriage_return"
        )
        reordered[crlf_index], reordered[standalone_index] = (
            reordered[standalone_index],
            reordered[crlf_index],
        )
        with mock.patch.object(
            envelope_module,
            "DIFF_SCAN_RULES",
            tuple(reordered),
        ):
            self.assertEqual(
                envelope_module._diff_display_reason("\r\n", 0),
                "carriage_return_overwrite",
            )

    def test_trailing_space_in_pseudonym_is_rejected(self) -> None:
        value = fixture()
        value["attribution"] = {
            "mode": "pseudonymous",
            "label": "quiet-builder ",
            "claim_commitment": None,
        }
        with self.assertRaisesRegex(EnvelopeError, "valid label"):
            validate_contribution(value, now=FIXED_NOW)

    def test_boolean_artifact_size_is_rejected(self) -> None:
        value = fixture()
        value["artifact"]["size_bytes"] = True
        with self.assertRaisesRegex(EnvelopeError, "positive integer"):
            validate_contribution(value, now=FIXED_NOW)

    def test_non_string_direct_dict_key_is_rejected_cleanly(self) -> None:
        value = fixture()
        value[7] = "not-json"
        with self.assertRaisesRegex(EnvelopeError, "keys must be strings"):
            validate_contribution(value, now=FIXED_NOW)

    def test_json_like_leaf_mutations_never_escape_as_generic_exceptions(self) -> None:
        mutations = [None, True, 0, 1.25, "", [], {}, "x"]

        def leaf_paths(value: object, path: tuple[object, ...] = ()):
            if isinstance(value, dict):
                for key, child in value.items():
                    yield from leaf_paths(child, path + (key,))
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    yield from leaf_paths(child, path + (index,))
            else:
                yield path

        original = fixture()
        for path in leaf_paths(original):
            for replacement in mutations:
                with self.subTest(path=path, replacement=repr(replacement)):
                    value = deepcopy(original)
                    cursor = value
                    for part in path[:-1]:
                        cursor = cursor[part]
                    cursor[path[-1]] = replacement
                    try:
                        validate_contribution(value, now=FIXED_NOW)
                    except EnvelopeError:
                        pass
                    except Exception as exc:  # pragma: no cover - failure diagnostic
                        self.fail(
                            f"generic {type(exc).__name__} escaped at {path}: {exc}"
                        )

    def test_schema_file_is_valid_json(self) -> None:
        schema = json.loads(
            (ROOT / "schemas/contribution-envelope.v0.schema.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(schema["title"], "Code House anonymous contribution envelope v0")

    def test_schema_and_python_closed_field_sets_match(self) -> None:
        schema = json.loads(
            (ROOT / "schemas/contribution-envelope.v0.schema.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(set(schema["required"]), envelope_module.ROOT_KEYS)
        self.assertEqual(set(schema["properties"]), envelope_module.ROOT_KEYS)
        intent = schema["properties"]["intent"]
        self.assertEqual(set(intent["required"]), envelope_module.INTENT_KEYS)
        self.assertEqual(set(intent["properties"]), envelope_module.INTENT_KEYS)
        artifact = schema["properties"]["artifact"]["oneOf"][1]
        self.assertEqual(set(artifact["required"]), envelope_module.ARTIFACT_KEYS)
        self.assertEqual(set(artifact["properties"]), envelope_module.ARTIFACT_KEYS)
        attribution = schema["properties"]["attribution"]
        self.assertEqual(set(attribution["required"]), envelope_module.ATTRIBUTION_KEYS)
        self.assertEqual(
            set(attribution["properties"]),
            envelope_module.ATTRIBUTION_KEYS,
        )
        self.assertEqual(
            set(schema["properties"]["kind"]["enum"]),
            envelope_module.KINDS,
        )
        self.assertEqual(
            set(artifact["properties"]["media_type"]["enum"]),
            {
                profile[0]
                for profile in envelope_module.ARTIFACT_MEDIA_PROFILES
            },
        )
        kind_media = {}
        for rule in schema["allOf"]:
            kind_constraint = rule["if"]["properties"]["kind"]
            if "enum" in kind_constraint:
                kinds = tuple(kind_constraint["enum"])
            elif "const" in kind_constraint:
                kinds = (kind_constraint["const"],)
            else:
                continue
            media = (
                rule.get("then", {})
                .get("properties", {})
                .get("artifact", {})
                .get("properties", {})
                .get("media_type", {})
                .get("const")
            )
            if media is not None:
                for kind in kinds:
                    kind_media[kind] = media
        self.assertEqual(
            kind_media,
            {
                kind: profile[0]
                for profile in envelope_module.ARTIFACT_MEDIA_PROFILES
                for kind in profile[1]
            },
        )


if __name__ == "__main__":
    unittest.main()
