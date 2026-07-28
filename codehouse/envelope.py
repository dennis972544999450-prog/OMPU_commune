from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

CONTRIBUTION_SCHEMA = "codehouse.contribution.v0"
CONTENT_CLASS = "untrusted"
KINDS = {"proposal", "patch", "test", "fork"}

MAX_ENVELOPE_BYTES = 64 * 1024
MAX_DEPTH = 12
MAX_NODES = 2048
MAX_LIFETIME = timedelta(days=7)
MAX_FUTURE_SKEW = timedelta(minutes=5)
MAX_DISPLAY_RISK_SAMPLES = 256

SKIP_TEMPORAL = object()
_USE_CURRENT_TIME = object()
DISPLAY_POLICY = "codehouse.display.v6+unicode16.0.0"
DISPLAY_POLICY_SCHEMA = "codehouse.display_policy.v4"
DESCRIPTOR_DISPLAY_BINDING_SCHEMA = "codehouse.descriptor_display_binding.v1"
DISPLAY_EVIDENCE_SCHEMA = "codehouse.display_evidence.v3"
UNICODE_DATA_VERSION = unicodedata.unidata_version
RESULT_STAGE_FIELD = "stage"
DESCRIPTOR_VALID_STAGE = "descriptor_valid"
REJECTED_STAGE = "rejected"
NON_ARTIFACT_RESULT_STAGES = (DESCRIPTOR_VALID_STAGE, REJECTED_STAGE)
RESULT_STAGE_VOCABULARY_SELECTION = (
    "non_artifact_stages_then_profile_base_and_risk_stages"
)

PROJECT_RE = re.compile(r"^[a-z][a-z0-9._-]{0,79}$")
REVISION_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
LABEL_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._ -]{0,78}[A-Za-z0-9._-])?$"
)
UTC_Z_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

ROOT_KEYS = {
    "schema",
    "kind",
    "created_at",
    "expires_at",
    "project",
    "base_revision",
    "intent",
    "artifact",
    "attribution",
    "reply_to",
    "content_class",
}
INTENT_KEYS = {"title", "summary", "acceptance"}
ARTIFACT_KEYS = {"sha256", "size_bytes", "media_type"}
ATTRIBUTION_KEYS = {"mode", "label", "claim_commitment"}

# Unicode 16.0 DerivedCoreProperties: Default_Ignorable_Code_Point.
# Keeping the reserved ranges makes the policy stable on older Python UCDs.
DEFAULT_IGNORABLE_RANGES = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)
# Unicode 16.0 DerivedGeneralCategory: Cf (Format). This fixed baseline closes
# gaps when Code House runs on a Python build whose bundled UCD predates 16.0.
FORMAT_CONTROL_RANGES = (
    (0x00AD, 0x00AD),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
)
ASCII_PRINTABLE_RANGES = ((0x0020, 0x007E),)
BIDI_CONTROL_RANGES = (
    (0x202A, 0x202E),
    (0x2066, 0x2069),
)
CONTROL_CHARACTER_RANGES = (
    (0x0000, 0x001F),
    (0x007F, 0x009F),
)
TAG_CHARACTER_RANGES = ((0xE0000, 0xE007F),)
DISPLAY_FORMAT_EXCEPTIONS = (0x200C, 0x200D)  # ZWNJ and ZWJ carry real semantics.
KNOWN_BLANK_RENDERING_CODEPOINTS = (0x2800,)  # BRAILLE PATTERN BLANK
LINE_SEPARATOR_CODEPOINTS = (0x2028, 0x2029)
DIFF_PASSTHROUGH_CODEPOINTS = (0x0009, 0x000A)  # TAB and LF.
CRLF_SEQUENCE = (0x000D, 0x000A)
DISPLAY_LINE_BREAK_CODEPOINTS = (
    DIFF_PASSTHROUGH_CODEPOINTS[1],
    *LINE_SEPARATOR_CODEPOINTS,
)
# Unicode 16.0 PropList: White_Space. Reviewer text is not normalized, but
# leading and trailing whitespace still has one pinned, runtime-independent rule.
TEXT_EDGE_WHITESPACE_RANGES = (
    (0x0009, 0x000D),
    (0x0020, 0x0020),
    (0x0085, 0x0085),
    (0x00A0, 0x00A0),
    (0x1680, 0x1680),
    (0x2000, 0x200A),
    (0x2028, 0x2029),
    (0x202F, 0x202F),
    (0x205F, 0x205F),
    (0x3000, 0x3000),
)
REVIEWER_TEXT_IDENTITY = "exact_unicode_scalar_sequence_after_json_decode"
REVIEWER_PROFILE_SELECTION = (
    "normalize_decimal_list_indexes_to_empty_brackets_then_exact_profile_id"
)
REVIEWER_RISK_DISPOSITION = "reject"
REVIEWER_TEXT_FIELD_PROFILES = (
    ("intent.title", 160, False),
    ("intent.summary", 4096, True),
    ("intent.acceptance[]", 512, True),
)
ARTIFACT_MEDIA_PROFILES = (
    (
        "text/x-diff",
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
    (
        "application/vnd.git.bundle",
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
ARTIFACT_PROFILE_SELECTION = "exact_media_type"
ARTIFACT_KIND_SELECTION = "kind_must_be_in_profile_allowed_kinds"
ARTIFACT_STAGE_SELECTION = (
    "profile_base_stage_unless_positive_evaluated_risk_count"
)
DISPLAY_NOT_EVALUATED_FIELDS = (
    "display_risk_count",
    "display_risks",
    "display_risk_sample_limit",
    "display_risks_truncated",
)
DISPLAY_NOT_EVALUATED_EVIDENCE_SUFFIX = "status:not_evaluated"
GIT_BUNDLE_HEADER_TERMINATOR = "\n\n"
GIT_BUNDLE_PACK_SIGNATURE = "PACK"
GIT_PACK_VERSIONS = (2, 3)
GIT_PACK_FIXED_HEADER_BYTES = 12
GIT_BUNDLE_OID_HEX_LENGTHS = (40, 64)
GIT_BUNDLE_CAPABILITY_PREFIX = "@"
GIT_BUNDLE_PREREQUISITE_PREFIX = "-"
GIT_BUNDLE_REQUIRE_REFERENCE = True
DISPLAY_SAMPLE_SELECTION = "first_n_in_scan_order"
DISPLAY_SAMPLE_COMMITTED_FIELDS = ("line", "column", "codepoint", "reason")
DISPLAY_SAMPLE_RUNTIME_ANNOTATION_FIELDS = ("runtime_category", "runtime_name")
DISPLAY_TRUNCATION_RULE = "risk_count_greater_than_sample_count"

# Order is policy: the first matching rule chooses the committed reason.
# _display_risk_reason() interprets this tuple directly.
DISPLAY_RISK_RULES = (
    ("format_exceptions", "codepoints", DISPLAY_FORMAT_EXCEPTIONS, None),
    ("ascii_printable", "ranges", ASCII_PRINTABLE_RANGES, None),
    ("bidi_control", "ranges", BIDI_CONTROL_RANGES, "bidi_control"),
    ("tag_character", "ranges", TAG_CHARACTER_RANGES, "tag_character"),
    ("format_control", "ranges", FORMAT_CONTROL_RANGES, "format_control"),
    (
        "default_ignorable",
        "ranges",
        DEFAULT_IGNORABLE_RANGES,
        "default_ignorable",
    ),
    (
        "blank_rendering",
        "codepoints",
        KNOWN_BLANK_RENDERING_CODEPOINTS,
        "blank_rendering",
    ),
    (
        "line_separator",
        "codepoints",
        LINE_SEPARATOR_CODEPOINTS,
        "line_separator",
    ),
    (
        "control_character",
        "ranges",
        CONTROL_CHARACTER_RANGES,
        "control_character",
    ),
)

# Diff scanning has context-sensitive exceptions before the codepoint policy.
# _diff_display_reason() interprets this tuple directly.
DIFF_SCAN_RULES = (
    (
        "diff_passthrough",
        "codepoints",
        DIFF_PASSTHROUGH_CODEPOINTS,
        "accept",
        None,
    ),
    ("crlf_sequence", "sequence", CRLF_SEQUENCE, "accept", None),
    (
        "standalone_carriage_return",
        "codepoints",
        (CRLF_SEQUENCE[0],),
        "risk",
        "carriage_return_overwrite",
    ),
    ("display_policy_fallback", "fallback", (), "delegate", None),
)


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _policy_rule_payload(
    rule: tuple[str, str, tuple[Any, ...], str | None]
) -> dict[str, Any]:
    rule_id, matcher, values, reason = rule
    return {
        "id": rule_id,
        "matcher": matcher,
        "values": values,
        "outcome": "accept" if reason is None else "risk",
        "reason": reason,
    }


def _diff_rule_payload(
    rule: tuple[str, str, tuple[Any, ...], str, str | None]
) -> dict[str, Any]:
    rule_id, matcher, values, action, reason = rule
    return {
        "id": rule_id,
        "matcher": matcher,
        "values": values,
        "action": action,
        "reason": reason,
    }


def _artifact_media_profile_payload(
    profile: tuple[
        str,
        tuple[str, ...],
        int,
        str,
        tuple[str, ...],
        str,
        str,
        str,
        str,
        str,
        str,
        str | None,
    ],
) -> dict[str, Any]:
    (
        media_type,
        allowed_kinds,
        max_bytes,
        identification_matcher,
        identification_values,
        display_scan,
        display_evaluation,
        text_encoding,
        nul_disposition,
        risk_disposition,
        base_stage,
        risk_stage,
    ) = profile
    return {
        "media_type": media_type,
        "allowed_kinds": allowed_kinds,
        "max_bytes": max_bytes,
        "identification": {
            "matcher": identification_matcher,
            "values": identification_values,
        },
        "display_scan": display_scan,
        "display_evaluation": display_evaluation,
        "text_encoding": text_encoding,
        "nul_disposition": nul_disposition,
        "risk_disposition": risk_disposition,
        "base_stage": base_stage,
        "risk_stage": risk_stage,
    }


def _artifact_result_stages(
    profiles: tuple[Any, ...],
) -> tuple[str, ...]:
    stages: list[str] = []
    for profile in profiles:
        stages.append(profile[10])
        if profile[11] is not None:
            stages.append(profile[11])
    return tuple(stages)


def _result_stage_vocabulary(
    profiles: tuple[Any, ...],
) -> tuple[str, ...]:
    if RESULT_STAGE_VOCABULARY_SELECTION != (
        "non_artifact_stages_then_profile_base_and_risk_stages"
    ):
        raise RuntimeError("result stage vocabulary selection is unsupported")
    return NON_ARTIFACT_RESULT_STAGES + _artifact_result_stages(profiles)


def _display_policy_payload() -> dict[str, Any]:
    return {
        "schema": DISPLAY_POLICY_SCHEMA,
        "policy_id": DISPLAY_POLICY,
        "unicode_baseline": "16.0.0",
        "semantics": {
            "risk_rule_evaluation": "first_match_wins",
            "codepoints_matcher": "exact_membership",
            "ranges_matcher": "inclusive_start_and_end",
            "sequence_matcher": "exact_forward_codepoint_sequence",
            "fallback_matcher": "always_matches_and_must_be_last",
            "unassigned_codepoints": "allowed_unless_matched",
        },
        "reviewer_text": {
            "identity": REVIEWER_TEXT_IDENTITY,
            "profile_selection": REVIEWER_PROFILE_SELECTION,
            "risk_disposition": REVIEWER_RISK_DISPOSITION,
            "edge_whitespace_ranges": TEXT_EDGE_WHITESPACE_RANGES,
            "multiline_passthrough_codepoints": DIFF_PASSTHROUGH_CODEPOINTS,
            "field_profiles": [
                {
                    "id": profile_id,
                    "max_utf8_bytes": max_bytes,
                    "multiline": multiline,
                }
                for profile_id, max_bytes, multiline in REVIEWER_TEXT_FIELD_PROFILES
            ],
        },
        "display_risk_rules": [
            _policy_rule_payload(rule) for rule in DISPLAY_RISK_RULES
        ],
        "diff_scan": {
            "rules": [_diff_rule_payload(rule) for rule in DIFF_SCAN_RULES],
            "line_break_codepoints": DISPLAY_LINE_BREAK_CODEPOINTS,
            "coordinates": {
                "origin": {"line": 1, "column": 1},
                "column_unit": "unicode_scalar",
                "line_transition": "after_lf_ls_or_ps",
                "crlf_transition": "on_lf",
            },
        },
        "artifact_media": {
            "profile_selection": ARTIFACT_PROFILE_SELECTION,
            "kind_selection": ARTIFACT_KIND_SELECTION,
            "stage_selection": ARTIFACT_STAGE_SELECTION,
            "git_bundle_framing": {
                "header_terminator": GIT_BUNDLE_HEADER_TERMINATOR,
                "pack_signature": GIT_BUNDLE_PACK_SIGNATURE,
                "pack_versions": GIT_PACK_VERSIONS,
                "pack_fixed_header_bytes": GIT_PACK_FIXED_HEADER_BYTES,
                "oid_hex_lengths": GIT_BUNDLE_OID_HEX_LENGTHS,
                "capability_prefix": GIT_BUNDLE_CAPABILITY_PREFIX,
                "prerequisite_prefix": GIT_BUNDLE_PREREQUISITE_PREFIX,
                "require_reference": GIT_BUNDLE_REQUIRE_REFERENCE,
            },
            "profiles": [
                _artifact_media_profile_payload(profile)
                for profile in ARTIFACT_MEDIA_PROFILES
            ],
        },
        "result_stage": {
            "field": RESULT_STAGE_FIELD,
            "vocabulary_selection": RESULT_STAGE_VOCABULARY_SELECTION,
            "non_artifact_stages": NON_ARTIFACT_RESULT_STAGES,
            "closed_vocabulary": _result_stage_vocabulary(
                ARTIFACT_MEDIA_PROFILES
            ),
        },
        "display_evidence_schema": DISPLAY_EVIDENCE_SCHEMA,
        "review_output": {
            "max_display_risk_samples": MAX_DISPLAY_RISK_SAMPLES,
            "sample_selection": DISPLAY_SAMPLE_SELECTION,
            "committed_fields": DISPLAY_SAMPLE_COMMITTED_FIELDS,
            "runtime_annotation_fields": DISPLAY_SAMPLE_RUNTIME_ANNOTATION_FIELDS,
            "truncation_rule": DISPLAY_TRUNCATION_RULE,
            "not_evaluated_fields": DISPLAY_NOT_EVALUATED_FIELDS,
            "not_evaluated_value": None,
            "not_evaluated_evidence_suffix": (
                DISPLAY_NOT_EVALUATED_EVIDENCE_SUFFIX
            ),
        },
    }


def _validate_display_policy_program(
    display_rules: tuple[Any, ...],
    diff_rules: tuple[Any, ...],
    field_profiles: tuple[Any, ...],
    artifact_profiles: tuple[Any, ...],
) -> None:
    for rule in display_rules:
        if not isinstance(rule, tuple) or len(rule) != 4:
            raise RuntimeError("display policy risk rule shape is invalid")
    display_ids = [rule[0] for rule in display_rules]
    if len(display_ids) != len(set(display_ids)):
        raise RuntimeError("display policy has duplicate risk-rule ids")
    for rule_id, matcher, values, reason in display_rules:
        if not isinstance(rule_id, str) or not rule_id:
            raise RuntimeError("display policy risk-rule id is invalid")
        if matcher not in {"codepoints", "ranges"}:
            raise RuntimeError("display policy has an unsupported risk matcher")
        if not isinstance(values, tuple):
            raise RuntimeError("display policy risk values must be immutable")
        if reason is not None and not isinstance(reason, str):
            raise RuntimeError("display policy risk reason is invalid")

    for rule in diff_rules:
        if not isinstance(rule, tuple) or len(rule) != 5:
            raise RuntimeError("display policy diff rule shape is invalid")
    diff_ids = [rule[0] for rule in diff_rules]
    if len(diff_ids) != len(set(diff_ids)):
        raise RuntimeError("display policy has duplicate diff-rule ids")
    fallbacks = 0
    for index, (rule_id, matcher, values, action, reason) in enumerate(diff_rules):
        if not isinstance(rule_id, str) or not rule_id:
            raise RuntimeError("display policy diff-rule id is invalid")
        if matcher not in {"codepoints", "sequence", "fallback"}:
            raise RuntimeError("display policy has an unsupported diff matcher")
        if action not in {"accept", "risk", "delegate"}:
            raise RuntimeError("display policy has an unsupported diff action")
        if not isinstance(values, tuple):
            raise RuntimeError("display policy diff values must be immutable")
        if action == "risk" and not isinstance(reason, str):
            raise RuntimeError("display policy diff risk requires a reason")
        if action != "risk" and reason is not None:
            raise RuntimeError("display policy non-risk action cannot carry a reason")
        if matcher == "sequence" and not values:
            raise RuntimeError("display policy sequence matcher cannot be empty")
        if matcher == "fallback":
            fallbacks += 1
            if index != len(diff_rules) - 1:
                raise RuntimeError("display policy diff fallback must be last")
            if values or action != "delegate":
                raise RuntimeError("display policy diff fallback is invalid")
    if fallbacks != 1:
        raise RuntimeError("display policy requires exactly one diff fallback")

    for profile in field_profiles:
        if not isinstance(profile, tuple) or len(profile) != 3:
            raise RuntimeError("display policy field-profile shape is invalid")
    profile_ids = [profile[0] for profile in field_profiles]
    if len(profile_ids) != len(set(profile_ids)):
        raise RuntimeError("display policy has duplicate field-profile ids")
    if set(profile_ids) != {
        "intent.title",
        "intent.summary",
        "intent.acceptance[]",
    }:
        raise RuntimeError("display policy field-profile set is invalid")
    for profile_id, max_bytes, multiline in field_profiles:
        if (
            not isinstance(profile_id, str)
            or not profile_id
            or isinstance(max_bytes, bool)
            or not isinstance(max_bytes, int)
            or max_bytes <= 0
            or not isinstance(multiline, bool)
        ):
            raise RuntimeError("display policy field profile is invalid")

    if REVIEWER_PROFILE_SELECTION != (
        "normalize_decimal_list_indexes_to_empty_brackets_then_exact_profile_id"
    ):
        raise RuntimeError("display policy reviewer profile selection is unsupported")
    if REVIEWER_RISK_DISPOSITION != "reject":
        raise RuntimeError("display policy reviewer risk disposition is unsupported")

    for profile in artifact_profiles:
        if not isinstance(profile, tuple) or len(profile) != 12:
            raise RuntimeError("display policy media-profile shape is invalid")
    artifact_ids = [profile[0] for profile in artifact_profiles]
    if len(artifact_ids) != len(set(artifact_ids)):
        raise RuntimeError("display policy has duplicate media-profile ids")
    if set(artifact_ids) != {"text/x-diff", "application/vnd.git.bundle"}:
        raise RuntimeError("display policy media-profile set is invalid")
    assigned_kinds: list[str] = []
    stages: list[str] = []
    for (
        media_type,
        allowed_kinds,
        max_bytes,
        identification_matcher,
        identification_values,
        display_scan,
        display_evaluation,
        text_encoding,
        nul_disposition,
        risk_disposition,
        base_stage,
        risk_stage,
    ) in artifact_profiles:
        if not isinstance(media_type, str) or not media_type:
            raise RuntimeError("display policy media-profile id is invalid")
        if (
            not isinstance(allowed_kinds, tuple)
            or not allowed_kinds
            or any(kind not in KINDS - {"proposal"} for kind in allowed_kinds)
            or len(allowed_kinds) != len(set(allowed_kinds))
        ):
            raise RuntimeError("display policy media-profile kinds are invalid")
        assigned_kinds.extend(allowed_kinds)
        if (
            isinstance(max_bytes, bool)
            or not isinstance(max_bytes, int)
            or max_bytes <= 0
        ):
            raise RuntimeError("display policy media-profile byte limit is invalid")
        if identification_matcher not in {
            "none",
            "git_bundle_v2_or_v3_framing",
        }:
            raise RuntimeError(
                "display policy artifact identification matcher is unsupported"
            )
        if not isinstance(identification_values, tuple) or any(
            not isinstance(value, str) or not value
            for value in identification_values
        ):
            raise RuntimeError(
                "display policy artifact identification values are invalid"
            )
        if len(identification_values) != len(set(identification_values)):
            raise RuntimeError(
                "display policy artifact identification values are duplicated"
            )
        try:
            for value in identification_values:
                value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise RuntimeError(
                "display policy artifact identification values are not UTF-8"
            ) from exc
        if identification_matcher == "none" and identification_values:
            raise RuntimeError(
                "display policy no-identification matcher cannot carry values"
            )
        if (
            identification_matcher == "git_bundle_v2_or_v3_framing"
            and not identification_values
        ):
            raise RuntimeError(
                "display policy prefix identification requires values"
            )
        if display_scan == "scanned_text":
            if (
                display_evaluation != "evaluated"
                or text_encoding != "strict_utf8_or_reject"
                or nul_disposition != "reject_before_scan"
                or risk_disposition != "accept_with_report"
            ):
                raise RuntimeError(
                    "display policy scanned media disposition is unsupported"
                )
        elif display_scan == "opaque_bundle_unscanned":
            if identification_matcher == "none" or not identification_values:
                raise RuntimeError(
                    "display policy opaque media requires content identification"
                )
            if (
                display_evaluation != "not_evaluated"
                or text_encoding != "opaque_bytes"
                or nul_disposition != "not_applicable"
                or risk_disposition != "not_evaluated"
            ):
                raise RuntimeError(
                    "display policy opaque media disposition is unsupported"
                )
        else:
            raise RuntimeError("display policy media scan mode is unsupported")
        if not isinstance(base_stage, str) or not base_stage:
            raise RuntimeError("display policy base stage is invalid")
        stages.append(base_stage)
        if risk_disposition == "accept_with_report":
            if not isinstance(risk_stage, str) or not risk_stage:
                raise RuntimeError("display policy risk stage is invalid")
            stages.append(risk_stage)
        elif risk_stage is not None:
            raise RuntimeError(
                "display policy non-evaluated media cannot carry a risk stage"
            )
    if set(assigned_kinds) != KINDS - {"proposal"} or len(assigned_kinds) != len(
        set(assigned_kinds)
    ):
        raise RuntimeError(
            "display policy artifact kinds must have exactly one media profile"
        )
    if len(stages) != len(set(stages)):
        raise RuntimeError("display policy artifact stages must be distinct")
    result_stages = _result_stage_vocabulary(artifact_profiles)
    if (
        RESULT_STAGE_FIELD != "stage"
        or NON_ARTIFACT_RESULT_STAGES != ("descriptor_valid", "rejected")
        or len(result_stages) != len(set(result_stages))
    ):
        raise RuntimeError("display policy result-stage vocabulary is invalid")

    if ARTIFACT_PROFILE_SELECTION != "exact_media_type":
        raise RuntimeError("display policy media profile selection is unsupported")
    if ARTIFACT_KIND_SELECTION != "kind_must_be_in_profile_allowed_kinds":
        raise RuntimeError("display policy artifact kind selection is unsupported")
    if ARTIFACT_STAGE_SELECTION != (
        "profile_base_stage_unless_positive_evaluated_risk_count"
    ):
        raise RuntimeError("display policy artifact stage selection is unsupported")
    if (
        GIT_BUNDLE_HEADER_TERMINATOR != "\n\n"
        or GIT_BUNDLE_PACK_SIGNATURE != "PACK"
        or GIT_PACK_VERSIONS != (2, 3)
        or GIT_PACK_FIXED_HEADER_BYTES != 12
        or GIT_BUNDLE_OID_HEX_LENGTHS != (40, 64)
        or GIT_BUNDLE_CAPABILITY_PREFIX != "@"
        or GIT_BUNDLE_PREREQUISITE_PREFIX != "-"
        or GIT_BUNDLE_REQUIRE_REFERENCE is not True
    ):
        raise RuntimeError("display policy git-bundle framing is unsupported")

    if DISPLAY_SAMPLE_SELECTION != "first_n_in_scan_order":
        raise RuntimeError("display policy sample selection is unsupported")
    if DISPLAY_SAMPLE_COMMITTED_FIELDS != (
        "line",
        "column",
        "codepoint",
        "reason",
    ):
        raise RuntimeError("display policy committed sample fields are unsupported")
    if DISPLAY_SAMPLE_RUNTIME_ANNOTATION_FIELDS != (
        "runtime_category",
        "runtime_name",
    ):
        raise RuntimeError("display policy runtime annotations are unsupported")
    if DISPLAY_TRUNCATION_RULE != "risk_count_greater_than_sample_count":
        raise RuntimeError("display policy truncation rule is unsupported")
    if DISPLAY_NOT_EVALUATED_FIELDS != (
        "display_risk_count",
        "display_risks",
        "display_risk_sample_limit",
        "display_risks_truncated",
    ):
        raise RuntimeError("display policy not-evaluated fields are unsupported")
    if DISPLAY_NOT_EVALUATED_EVIDENCE_SUFFIX != "status:not_evaluated":
        raise RuntimeError("display policy not-evaluated evidence is unsupported")


_validate_display_policy_program(
    DISPLAY_RISK_RULES,
    DIFF_SCAN_RULES,
    REVIEWER_TEXT_FIELD_PROFILES,
    ARTIFACT_MEDIA_PROFILES,
)


def _active_display_policy_sha256() -> str:
    return hashlib.sha256(_canonical_json_bytes(_display_policy_payload())).hexdigest()


DISPLAY_POLICY_SHA256 = _active_display_policy_sha256()


class EnvelopeError(ValueError):
    pass


class PolicyIntegrityError(EnvelopeError):
    pass


class ValidationContextError(EnvelopeError):
    pass


def _assert_active_display_policy() -> None:
    try:
        _validate_display_policy_program(
            DISPLAY_RISK_RULES,
            DIFF_SCAN_RULES,
            REVIEWER_TEXT_FIELD_PROFILES,
            ARTIFACT_MEDIA_PROFILES,
        )
    except RuntimeError as exc:
        raise PolicyIntegrityError(
            "active display policy program is invalid"
        ) from exc
    if DISPLAY_POLICY_SHA256 != _active_display_policy_sha256():
        raise PolicyIntegrityError(
            "active display policy does not match its advertised digest"
        )


def display_policy_bytes() -> bytes:
    _assert_active_display_policy()
    return _canonical_json_bytes(_display_policy_payload())


@dataclass(frozen=True)
class ValidatedDescriptor:
    contribution_digest: str
    canonical_envelope_json: str
    descriptor_display_binding_sha256: str
    display_policy: str
    display_policy_sha256: str
    runtime_unicode_data_version: str
    temporal_validation: str
    evaluated_at: str | None
    kind: str
    project: str
    base_revision: str | None
    artifact_sha256: str | None
    artifact_size: int | None
    artifact_media_type: str | None
    attribution_mode: str
    attribution_label: str | None
    claim_commitment: str | None
    reply_to: str | None
    created_at: str
    expires_at: str

    @property
    def anonymous(self) -> bool:
        return self.attribution_mode == "anonymous"


@dataclass(frozen=True)
class DisplayRisk:
    line: int
    column: int
    codepoint: str
    runtime_category: str
    reason: str
    runtime_name: str

    def as_dict(self) -> dict[str, int | str]:
        return {
            "line": self.line,
            "column": self.column,
            "codepoint": self.codepoint,
            "runtime_category": self.runtime_category,
            "reason": self.reason,
            "runtime_name": self.runtime_name,
        }

@dataclass(frozen=True)
class VerifiedArtifact:
    contribution_digest: str
    descriptor_display_binding_sha256: str
    artifact_sha256: str
    artifact_size: int
    artifact_media_type: str
    verification_stage: str
    display_scan: str
    display_evaluation: str
    display_policy: str
    display_policy_sha256: str
    runtime_unicode_data_version: str
    display_risk_count: int | None
    display_risks: tuple[DisplayRisk, ...] | None
    display_risk_sample_limit: int | None
    display_risks_truncated: bool | None
    display_evidence_digest: str


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise EnvelopeError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise EnvelopeError(f"non-finite JSON number is forbidden: {value}")


def _parse_integer(value: str) -> int:
    digits = value.removeprefix("-")
    if len(digits) > 16:
        raise EnvelopeError("JSON integer is too large")
    return int(value)


def _shape_budget(value: Any) -> None:
    nodes = 0
    pending = [(value, 1)]
    while pending:
        item, depth = pending.pop()
        nodes += 1
        if nodes > MAX_NODES:
            raise EnvelopeError("JSON contains too many values")
        if depth > MAX_DEPTH:
            raise EnvelopeError("JSON nesting is too deep")
        if isinstance(item, dict):
            pending.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item)


def _check_json_nesting(text: str) -> None:
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                raise EnvelopeError("JSON nesting is too deep")
        elif char in "]}":
            depth -= 1
            if depth < 0:
                return


def load_contribution(raw: bytes) -> dict[str, Any]:
    if not isinstance(raw, bytes):
        raise EnvelopeError("envelope input must be bytes")
    if not raw or len(raw) > MAX_ENVELOPE_BYTES:
        raise EnvelopeError("envelope byte size is invalid")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EnvelopeError("envelope must be UTF-8") from exc
    _check_json_nesting(text)
    try:
        value = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
            parse_int=_parse_integer,
        )
    except EnvelopeError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise EnvelopeError("envelope JSON syntax is invalid") from exc
    if not isinstance(value, dict):
        raise EnvelopeError("envelope root must be an object")
    _shape_budget(value)
    return value


def canonical_bytes(value: dict[str, Any]) -> bytes:
    try:
        return _canonical_json_bytes(value)
    except (TypeError, ValueError) as exc:
        raise EnvelopeError("envelope is not canonicalizable JSON") from exc


def contribution_digest(value: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def _descriptor_display_binding_sha256(content_digest: str) -> str:
    return hashlib.sha256(
        _canonical_json_bytes(
            {
                "schema": DESCRIPTOR_DISPLAY_BINDING_SCHEMA,
                "contribution_digest": content_digest,
                "display_policy": DISPLAY_POLICY,
                "display_policy_sha256": DISPLAY_POLICY_SHA256,
            }
        )
    ).hexdigest()


def parse_utc_z(value: object, *, field: str) -> datetime:
    if not isinstance(value, str) or not UTC_Z_RE.fullmatch(value):
        raise EnvelopeError(f"{field} must be a UTC Z timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise EnvelopeError(f"{field} is invalid") from exc
    if parsed.tzinfo is None:
        raise EnvelopeError(f"{field} must include timezone")
    return parsed.astimezone(timezone.utc)


def _exact_keys(value: object, expected: set[str], *, field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise EnvelopeError(f"{field} must be an object")
    if not all(isinstance(key, str) for key in value):
        raise EnvelopeError(f"{field} keys must be strings")
    actual = set(value)
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        raise EnvelopeError(f"{field} fields mismatch: missing={missing} extra={extra}")
    return value


def _in_ranges(codepoint: int, ranges: tuple[tuple[int, int], ...]) -> bool:
    return any(start <= codepoint <= end for start, end in ranges)


def _codepoint_rule_matches(
    codepoint: int,
    matcher: str,
    values: tuple[Any, ...],
) -> bool:
    if matcher == "codepoints":
        return codepoint in values
    if matcher == "ranges":
        return _in_ranges(codepoint, values)
    raise RuntimeError(f"unsupported display-policy matcher: {matcher}")


def _display_risk_reason(codepoint: int) -> str | None:
    for _, matcher, values, reason in DISPLAY_RISK_RULES:
        if _codepoint_rule_matches(codepoint, matcher, values):
            return reason
    return None


def _diff_rule_matches(
    text: str,
    index: int,
    matcher: str,
    values: tuple[Any, ...],
) -> bool:
    codepoint = ord(text[index])
    if matcher == "codepoints":
        return codepoint in values
    if matcher == "sequence":
        return (
            bool(values)
            and codepoint == values[0]
            and index + len(values) <= len(text)
            and all(
                ord(text[index + offset]) == expected
                for offset, expected in enumerate(values)
            )
        )
    if matcher == "fallback":
        return True
    raise RuntimeError(f"unsupported diff-policy matcher: {matcher}")


def _diff_display_reason(text: str, index: int) -> str | None:
    for _, matcher, values, action, reason in DIFF_SCAN_RULES:
        if not _diff_rule_matches(text, index, matcher, values):
            continue
        if action == "accept":
            return None
        if action == "risk":
            return reason
        if action == "delegate":
            return _display_risk_reason(ord(text[index]))
        raise RuntimeError(f"unsupported diff-policy action: {action}")
    raise RuntimeError("diff display policy has no fallback rule")


def _reviewer_text_identity(value: str) -> str:
    if REVIEWER_TEXT_IDENTITY == "exact_unicode_scalar_sequence_after_json_decode":
        return value
    raise RuntimeError(f"unsupported reviewer-text identity: {REVIEWER_TEXT_IDENTITY}")


def _reviewer_text_profile(field: str) -> tuple[int, bool]:
    if REVIEWER_PROFILE_SELECTION != (
        "normalize_decimal_list_indexes_to_empty_brackets_then_exact_profile_id"
    ):
        raise RuntimeError(
            f"unsupported reviewer profile selection: {REVIEWER_PROFILE_SELECTION}"
        )
    profile_id = re.sub(r"\[\d+\]", "[]", field)
    for candidate_id, max_bytes, multiline in REVIEWER_TEXT_FIELD_PROFILES:
        if candidate_id == profile_id:
            return max_bytes, multiline
    raise RuntimeError(f"reviewer-text field has no policy profile: {field}")


def _text(
    value: object,
    *,
    field: str,
) -> str:
    max_bytes, multiline = _reviewer_text_profile(field)
    if not isinstance(value, str):
        raise EnvelopeError(f"{field} must be a non-empty string")
    text = _reviewer_text_identity(value)
    if not text:
        raise EnvelopeError(f"{field} must be a non-empty string")
    try:
        encoded = text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise EnvelopeError(f"{field} must be valid UTF-8 text") from exc
    if len(encoded) > max_bytes:
        raise EnvelopeError(f"{field} is too large")
    if _in_ranges(
        ord(text[0]), TEXT_EDGE_WHITESPACE_RANGES
    ) or _in_ranges(ord(text[-1]), TEXT_EDGE_WHITESPACE_RANGES):
        raise EnvelopeError(f"{field} must not contain surrounding whitespace")
    for char in text:
        codepoint = ord(char)
        if multiline and codepoint in DIFF_PASSTHROUGH_CODEPOINTS:
            continue
        reason = _display_risk_reason(codepoint)
        if reason is not None:
            if REVIEWER_RISK_DISPOSITION == "reject":
                raise EnvelopeError(
                    f"{field} contains an unsafe display character ({reason})"
                )
            raise RuntimeError(
                f"unsupported reviewer risk disposition: {REVIEWER_RISK_DISPOSITION}"
            )
    return text


def _intent_profile_values(
    intent: dict[str, Any],
    profile_id: str,
) -> tuple[tuple[str, object], ...]:
    prefix = "intent."
    if not profile_id.startswith(prefix):
        raise RuntimeError(f"reviewer-text profile is outside intent: {profile_id}")
    relative_path = profile_id[len(prefix):]
    if relative_path.endswith("[]"):
        key = relative_path[:-2]
        values = intent[key]
        if not isinstance(values, list):
            raise EnvelopeError(f"{prefix}{key} must be a list")
        return tuple(
            (f"{prefix}{key}[{index}]", item)
            for index, item in enumerate(values)
        )
    return ((profile_id, intent[relative_path]),)


def _validate_intent(value: object) -> None:
    intent = _exact_keys(value, INTENT_KEYS, field="intent")
    acceptance = intent["acceptance"]
    if not isinstance(acceptance, list) or not 1 <= len(acceptance) <= 16:
        raise EnvelopeError("intent.acceptance must contain 1 to 16 items")
    for profile_id, _, _ in REVIEWER_TEXT_FIELD_PROFILES:
        for field, field_value in _intent_profile_values(intent, profile_id):
            _text(field_value, field=field)


def _validate_attribution(value: object) -> tuple[str, str | None, str | None]:
    attribution = _exact_keys(value, ATTRIBUTION_KEYS, field="attribution")
    mode = attribution["mode"]
    label = attribution["label"]
    commitment = attribution["claim_commitment"]
    if not isinstance(mode, str) or mode not in {"anonymous", "pseudonymous"}:
        raise EnvelopeError("attribution.mode is unsupported")
    if mode == "anonymous":
        if label is not None:
            raise EnvelopeError("anonymous attribution must not include a label")
    else:
        if (
            not isinstance(label, str)
            or not LABEL_RE.fullmatch(label)
        ):
            raise EnvelopeError("pseudonymous attribution requires a valid label")
    if commitment is not None and (
        not isinstance(commitment, str) or not DIGEST_RE.fullmatch(commitment)
    ):
        raise EnvelopeError("attribution.claim_commitment must be a SHA-256 digest or null")
    return mode, label, commitment


def _validate_artifact_descriptor(
    value: object,
    *,
    kind: str,
) -> tuple[str, int, str]:
    artifact = _exact_keys(value, ARTIFACT_KEYS, field="artifact")
    digest = artifact["sha256"]
    size = artifact["size_bytes"]
    media_type = artifact["media_type"]
    if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
        raise EnvelopeError("artifact.sha256 must be a lowercase SHA-256 digest")
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        raise EnvelopeError("artifact.size_bytes must be a positive integer")
    if not isinstance(media_type, str):
        raise EnvelopeError("artifact.media_type is unsupported")
    try:
        allowed_kinds, max_bytes, *_ = _artifact_media_profile(media_type)
    except RuntimeError as exc:
        raise EnvelopeError("artifact.media_type is unsupported") from exc
    if kind not in allowed_kinds:
        raise EnvelopeError(
            f"artifact.media_type {media_type} is not allowed for kind {kind}"
        )
    if size > max_bytes:
        raise EnvelopeError("artifact exceeds the media-type size limit")
    return digest, size, media_type


def validate_contribution(
    value: object,
    *,
    now: datetime | object = _USE_CURRENT_TIME,
) -> ValidatedDescriptor:
    _assert_active_display_policy()
    _shape_budget(value)
    envelope = _exact_keys(value, ROOT_KEYS, field="envelope")
    canonical_envelope = canonical_bytes(envelope)
    if len(canonical_envelope) > MAX_ENVELOPE_BYTES:
        raise EnvelopeError("canonical envelope byte size is invalid")
    if envelope["schema"] != CONTRIBUTION_SCHEMA:
        raise EnvelopeError("envelope schema is unsupported")
    kind = envelope["kind"]
    if not isinstance(kind, str) or kind not in KINDS:
        raise EnvelopeError("contribution kind is unsupported")
    if envelope["content_class"] != CONTENT_CLASS:
        raise EnvelopeError("content_class must be untrusted")

    project = envelope["project"]
    if not isinstance(project, str) or not PROJECT_RE.fullmatch(project):
        raise EnvelopeError("project is invalid")

    created = parse_utc_z(envelope["created_at"], field="created_at")
    expires = parse_utc_z(envelope["expires_at"], field="expires_at")
    if expires <= created or expires - created > MAX_LIFETIME:
        raise EnvelopeError("envelope lifetime is invalid")
    check_now: datetime | None
    temporal_validation: str
    if now is _USE_CURRENT_TIME:
        check_now = datetime.now(timezone.utc)
        temporal_validation = "checked"
    elif now is SKIP_TEMPORAL:
        check_now = None
        temporal_validation = "skipped"
    else:
        if (
            not isinstance(now, datetime)
            or now.tzinfo is None
            or now.utcoffset() is None
        ):
            raise ValidationContextError(
                "now must be timezone-aware or SKIP_TEMPORAL"
            )
        check_now = now.astimezone(timezone.utc)
        temporal_validation = "checked"
    if check_now is not None:
        if created > check_now + MAX_FUTURE_SKEW:
            raise EnvelopeError("envelope was created in the future")
        if check_now > expires:
            raise EnvelopeError("envelope expired")

    _validate_intent(envelope["intent"])
    mode, label, commitment = _validate_attribution(envelope["attribution"])

    reply_to = envelope["reply_to"]
    if reply_to is not None and (
        not isinstance(reply_to, str) or not DIGEST_RE.fullmatch(reply_to)
    ):
        raise EnvelopeError("reply_to must be a contribution digest or null")

    base_revision = envelope["base_revision"]
    artifact_digest: str | None = None
    artifact_size: int | None = None
    artifact_media_type: str | None = None
    if kind == "proposal":
        if base_revision is not None or envelope["artifact"] is not None:
            raise EnvelopeError("proposal must not include a base revision or artifact")
    else:
        if not isinstance(base_revision, str) or not REVISION_RE.fullmatch(base_revision):
            raise EnvelopeError("base_revision must be a lowercase git revision")
        artifact_digest, artifact_size, artifact_media_type = _validate_artifact_descriptor(
            envelope["artifact"],
            kind=kind,
        )

    digest = hashlib.sha256(canonical_envelope).hexdigest()
    return ValidatedDescriptor(
        contribution_digest=digest,
        canonical_envelope_json=canonical_envelope.decode("utf-8"),
        descriptor_display_binding_sha256=_descriptor_display_binding_sha256(
            digest
        ),
        display_policy=DISPLAY_POLICY,
        display_policy_sha256=DISPLAY_POLICY_SHA256,
        runtime_unicode_data_version=UNICODE_DATA_VERSION,
        temporal_validation=temporal_validation,
        evaluated_at=(
            check_now.isoformat().replace("+00:00", "Z")
            if check_now is not None
            else None
        ),
        kind=kind,
        project=project,
        base_revision=base_revision,
        artifact_sha256=artifact_digest,
        artifact_size=artifact_size,
        artifact_media_type=artifact_media_type,
        attribution_mode=mode,
        attribution_label=label,
        claim_commitment=commitment,
        reply_to=reply_to,
        created_at=envelope["created_at"],
        expires_at=envelope["expires_at"],
    )


def _new_display_hasher(
    scan: str,
    *,
    contribution_digest: str,
    descriptor_display_binding_sha256: str,
    artifact_sha256: str,
    display_policy: str,
    display_policy_sha256: str,
) -> Any:
    hasher = hashlib.sha256()
    hasher.update(
        canonical_bytes(
            {
                "schema": DISPLAY_EVIDENCE_SCHEMA,
                "artifact_sha256": artifact_sha256,
                "contribution_digest": contribution_digest,
                "descriptor_display_binding_sha256": (
                    descriptor_display_binding_sha256
                ),
                "display_policy": display_policy,
                "display_policy_sha256": display_policy_sha256,
                "display_scan": scan,
            }
        )
    )
    return hasher


def _finish_display_digest(hasher: Any, risk_count: int) -> str:
    hasher.update(f"\ncount:{risk_count}".encode("ascii"))
    return hasher.hexdigest()


def _committed_display_risk(
    *,
    line: int,
    column: int,
    codepoint: str,
    reason: str,
) -> dict[str, int | str]:
    values: dict[str, int | str] = {
        "line": line,
        "column": column,
        "codepoint": codepoint,
        "reason": reason,
    }
    return {field: values[field] for field in DISPLAY_SAMPLE_COMMITTED_FIELDS}


def _display_samples_truncated(risk_count: int, sample_count: int) -> bool:
    if DISPLAY_TRUNCATION_RULE == "risk_count_greater_than_sample_count":
        return risk_count > sample_count
    raise RuntimeError(
        f"unsupported display-risk truncation rule: {DISPLAY_TRUNCATION_RULE}"
    )


def _artifact_media_profile(
    media_type: str,
) -> tuple[
    tuple[str, ...],
    int,
    str,
    tuple[str, ...],
    str,
    str,
    str,
    str,
    str,
    str,
    str | None,
]:
    if ARTIFACT_PROFILE_SELECTION != "exact_media_type":
        raise RuntimeError(
            f"unsupported artifact profile selection: {ARTIFACT_PROFILE_SELECTION}"
        )
    for (
        candidate_media_type,
        allowed_kinds,
        max_bytes,
        identification_matcher,
        identification_values,
        display_scan,
        display_evaluation,
        text_encoding,
        nul_disposition,
        risk_disposition,
        base_stage,
        risk_stage,
    ) in ARTIFACT_MEDIA_PROFILES:
        if candidate_media_type == media_type:
            return (
                allowed_kinds,
                max_bytes,
                identification_matcher,
                identification_values,
                display_scan,
                display_evaluation,
                text_encoding,
                nul_disposition,
                risk_disposition,
                base_stage,
                risk_stage,
            )
    raise RuntimeError(f"artifact media type has no policy profile: {media_type}")


def _is_lower_hex_oid(value: bytes) -> bool:
    return len(value) in GIT_BUNDLE_OID_HEX_LENGTHS and all(
        0x30 <= byte <= 0x39 or 0x61 <= byte <= 0x66
        for byte in value
    )


def _validate_git_bundle_framing(
    data: bytes,
    *,
    prefixes: tuple[str, ...],
) -> None:
    encoded_prefixes = tuple(prefix.encode("utf-8") for prefix in prefixes)
    matched_prefix = next(
        (prefix for prefix in encoded_prefixes if data.startswith(prefix)),
        None,
    )
    if matched_prefix is None:
        raise EnvelopeError("git bundle magic is invalid")

    terminator = GIT_BUNDLE_HEADER_TERMINATOR.encode("ascii")
    # The magic line's LF is also the first LF of an empty-header terminator.
    header_end = data.find(terminator, len(matched_prefix) - 1)
    if header_end < 0:
        raise EnvelopeError("git bundle header terminator is missing")
    pack = data[header_end + len(terminator):]
    signature = GIT_BUNDLE_PACK_SIGNATURE.encode("ascii")
    if len(pack) < GIT_PACK_FIXED_HEADER_BYTES or not pack.startswith(signature):
        raise EnvelopeError("git bundle PACK header is invalid")
    pack_version = int.from_bytes(pack[4:8], byteorder="big")
    if pack_version not in GIT_PACK_VERSIONS:
        raise EnvelopeError("git bundle PACK version is unsupported")

    header_lines = data[:header_end].split(b"\n")[1:]
    has_reference = False
    v3 = matched_prefix.startswith(b"# v3 ")
    for line in header_lines:
        if not line:
            raise EnvelopeError("git bundle header contains an empty record")
        if line.startswith(GIT_BUNDLE_CAPABILITY_PREFIX.encode("ascii")):
            if (
                not v3
                or len(line) == 1
                or any(byte < 0x21 or byte > 0x7E for byte in line[1:])
            ):
                raise EnvelopeError("git bundle capability record is invalid")
            continue
        if line.startswith(GIT_BUNDLE_PREREQUISITE_PREFIX.encode("ascii")):
            oid, separator, comment = line[1:].partition(b" ")
            if (
                not _is_lower_hex_oid(oid)
                or not separator
                or not comment
                or b"\x00" in comment
                or b"\r" in comment
            ):
                raise EnvelopeError("git bundle prerequisite record is invalid")
            continue
        oid, separator, refname = line.partition(b" ")
        if (
            not _is_lower_hex_oid(oid)
            or not separator
            or not refname
            or any(byte <= 0x20 or byte == 0x7F for byte in refname)
        ):
            raise EnvelopeError("git bundle reference record is invalid")
        has_reference = True
    if GIT_BUNDLE_REQUIRE_REFERENCE and not has_reference:
        raise EnvelopeError("git bundle contains no reference record")


def _validate_artifact_identification(
    data: bytes,
    *,
    matcher: str,
    values: tuple[str, ...],
) -> None:
    if matcher == "none":
        return
    if matcher == "git_bundle_v2_or_v3_framing":
        _validate_git_bundle_framing(data, prefixes=values)
        return
    raise RuntimeError(f"unsupported artifact identification matcher: {matcher}")


def _artifact_stage(
    *,
    risk_disposition: str,
    display_risk_count: int | None,
    base_stage: str,
    risk_stage: str | None,
) -> str:
    if ARTIFACT_STAGE_SELECTION != (
        "profile_base_stage_unless_positive_evaluated_risk_count"
    ):
        raise RuntimeError(
            f"unsupported artifact stage selection: {ARTIFACT_STAGE_SELECTION}"
        )
    if risk_disposition == "not_evaluated":
        if display_risk_count is not None or risk_stage is not None:
            raise RuntimeError("non-evaluated artifact stage inputs are inconsistent")
        return base_stage
    if risk_disposition == "accept_with_report":
        if (
            isinstance(display_risk_count, bool)
            or not isinstance(display_risk_count, int)
            or display_risk_count < 0
            or not isinstance(risk_stage, str)
            or not risk_stage
        ):
            raise RuntimeError("evaluated artifact stage inputs are inconsistent")
        return risk_stage if display_risk_count > 0 else base_stage
    raise RuntimeError(f"unsupported artifact risk disposition: {risk_disposition}")


def _scan_text_display(
    text: str,
    *,
    scan: str,
    contribution_digest: str,
    descriptor_display_binding_sha256: str,
    artifact_sha256: str,
    display_policy: str,
    display_policy_sha256: str,
) -> tuple[int, tuple[DisplayRisk, ...], bool, str]:
    hasher = _new_display_hasher(
        scan,
        contribution_digest=contribution_digest,
        descriptor_display_binding_sha256=descriptor_display_binding_sha256,
        artifact_sha256=artifact_sha256,
        display_policy=display_policy,
        display_policy_sha256=display_policy_sha256,
    )
    samples: list[DisplayRisk] = []
    risk_count = 0
    line = 1
    column = 1
    for index, char in enumerate(text):
        codepoint = ord(char)
        reason = _diff_display_reason(text, index)
        if reason is not None:
            risk_count += 1
            hasher.update(b"\n")
            hasher.update(
                canonical_bytes(
                    _committed_display_risk(
                        line=line,
                        column=column,
                        codepoint=f"U+{codepoint:04X}",
                        reason=reason,
                    )
                )
            )
            if len(samples) < MAX_DISPLAY_RISK_SAMPLES:
                samples.append(
                    DisplayRisk(
                        line=line,
                        column=column,
                        codepoint=f"U+{codepoint:04X}",
                        runtime_category=unicodedata.category(char),
                        reason=reason,
                        runtime_name=unicodedata.name(char, "UNNAMED"),
                    )
                )
        if codepoint in DISPLAY_LINE_BREAK_CODEPOINTS:
            line += 1
            column = 1
        else:
            column += 1
    return (
        risk_count,
        tuple(samples),
        _display_samples_truncated(risk_count, len(samples)),
        _finish_display_digest(hasher, risk_count),
    )


def _unscanned_display_evidence_digest(
    *,
    scan: str,
    contribution_digest: str,
    descriptor_display_binding_sha256: str,
    artifact_sha256: str,
    display_policy: str,
    display_policy_sha256: str,
) -> str:
    hasher = _new_display_hasher(
        scan,
        contribution_digest=contribution_digest,
        descriptor_display_binding_sha256=descriptor_display_binding_sha256,
        artifact_sha256=artifact_sha256,
        display_policy=display_policy,
        display_policy_sha256=display_policy_sha256,
    )
    hasher.update(
        ("\n" + DISPLAY_NOT_EVALUATED_EVIDENCE_SUFFIX).encode("ascii")
    )
    return hasher.hexdigest()


_DESCRIPTOR_CANONICAL_FIELDS = (
    "contribution_digest",
    "descriptor_display_binding_sha256",
    "display_policy",
    "display_policy_sha256",
    "kind",
    "project",
    "base_revision",
    "artifact_sha256",
    "artifact_size",
    "artifact_media_type",
    "attribution_mode",
    "attribution_label",
    "claim_commitment",
    "reply_to",
    "created_at",
    "expires_at",
)


def _rebind_validated_descriptor(
    contribution: ValidatedDescriptor,
) -> ValidatedDescriptor:
    if not isinstance(contribution.canonical_envelope_json, str):
        raise EnvelopeError("validated descriptor canonical envelope is inconsistent")
    try:
        canonical_envelope = contribution.canonical_envelope_json.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise EnvelopeError(
            "validated descriptor canonical envelope is inconsistent"
        ) from exc
    try:
        rebound = validate_contribution(
            load_contribution(canonical_envelope),
            now=SKIP_TEMPORAL,
        )
    except PolicyIntegrityError:
        raise
    except EnvelopeError as exc:
        raise EnvelopeError(
            "validated descriptor canonical envelope is inconsistent"
        ) from exc
    if contribution.canonical_envelope_json != rebound.canonical_envelope_json:
        raise EnvelopeError("validated descriptor canonical envelope is inconsistent")
    if any(
        getattr(contribution, field) != getattr(rebound, field)
        for field in _DESCRIPTOR_CANONICAL_FIELDS
    ):
        raise EnvelopeError("validated descriptor canonical envelope is inconsistent")
    return rebound


def validate_artifact(
    contribution: object,
    data: bytes,
) -> VerifiedArtifact:
    _assert_active_display_policy()
    if not isinstance(contribution, ValidatedDescriptor):
        raise EnvelopeError("artifact validation requires a ValidatedDescriptor")
    if not isinstance(
        contribution.contribution_digest, str
    ) or not DIGEST_RE.fullmatch(contribution.contribution_digest):
        raise EnvelopeError("validated descriptor digest is inconsistent")
    expected_display_binding = _descriptor_display_binding_sha256(
        contribution.contribution_digest
    )
    if (
        contribution.display_policy != DISPLAY_POLICY
        or contribution.display_policy_sha256 != DISPLAY_POLICY_SHA256
        or contribution.descriptor_display_binding_sha256
        != expected_display_binding
        or not isinstance(contribution.runtime_unicode_data_version, str)
        or not contribution.runtime_unicode_data_version
    ):
        raise EnvelopeError("validated descriptor policy proof is inconsistent")
    contribution = _rebind_validated_descriptor(contribution)
    if contribution.artifact_sha256 is None or contribution.artifact_size is None:
        raise EnvelopeError("contribution does not declare an artifact")
    if (
        contribution.kind not in {"patch", "test", "fork"}
        or not isinstance(contribution.artifact_sha256, str)
        or not DIGEST_RE.fullmatch(contribution.artifact_sha256)
        or isinstance(contribution.artifact_size, bool)
        or not isinstance(contribution.artifact_size, int)
        or contribution.artifact_size <= 0
        or not isinstance(contribution.artifact_media_type, str)
    ):
        raise EnvelopeError("validated descriptor artifact fields are inconsistent")
    try:
        (
            allowed_kinds,
            max_bytes,
            identification_matcher,
            identification_values,
            display_scan,
            display_evaluation,
            text_encoding,
            nul_disposition,
            risk_disposition,
            base_stage,
            risk_stage,
        ) = _artifact_media_profile(contribution.artifact_media_type)
    except RuntimeError as exc:
        raise EnvelopeError(
            "validated descriptor artifact media type is inconsistent"
        ) from exc
    if (
        contribution.kind not in allowed_kinds
        or contribution.artifact_size > max_bytes
    ):
        raise EnvelopeError("validated descriptor artifact profile is inconsistent")
    if not isinstance(data, bytes):
        raise EnvelopeError("artifact input must be bytes")
    if len(data) != contribution.artifact_size:
        raise EnvelopeError("artifact byte size does not match the envelope")
    digest = hashlib.sha256(data).hexdigest()
    if digest != contribution.artifact_sha256:
        raise EnvelopeError("artifact digest does not match the envelope")
    _validate_artifact_identification(
        data,
        matcher=identification_matcher,
        values=identification_values,
    )
    display_risk_count: int | None = None
    display_risks: tuple[DisplayRisk, ...] | None = None
    display_risk_sample_limit: int | None = None
    display_risks_truncated: bool | None = None
    if text_encoding == "strict_utf8_or_reject":
        if nul_disposition == "reject_before_scan" and b"\x00" in data:
            raise EnvelopeError("text diff contains NUL")
        if nul_disposition != "reject_before_scan":
            raise RuntimeError(
                f"unsupported artifact NUL disposition: {nul_disposition}"
            )
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise EnvelopeError("text diff must be UTF-8") from exc
        (
            display_risk_count,
            display_risks,
            display_risks_truncated,
            display_evidence_digest,
        ) = _scan_text_display(
            text,
            scan=display_scan,
            contribution_digest=contribution.contribution_digest,
            descriptor_display_binding_sha256=(
                contribution.descriptor_display_binding_sha256
            ),
            artifact_sha256=digest,
            display_policy=contribution.display_policy,
            display_policy_sha256=contribution.display_policy_sha256,
        )
        display_risk_sample_limit = MAX_DISPLAY_RISK_SAMPLES
        if risk_disposition != "accept_with_report":
            raise RuntimeError(
                f"unsupported artifact risk disposition: {risk_disposition}"
            )
    elif text_encoding == "opaque_bytes":
        if (
            nul_disposition != "not_applicable"
            or risk_disposition != "not_evaluated"
        ):
            raise RuntimeError("opaque artifact display disposition is invalid")
        display_evidence_digest = _unscanned_display_evidence_digest(
            scan=display_scan,
            contribution_digest=contribution.contribution_digest,
            descriptor_display_binding_sha256=(
                contribution.descriptor_display_binding_sha256
            ),
            artifact_sha256=digest,
            display_policy=contribution.display_policy,
            display_policy_sha256=contribution.display_policy_sha256,
        )
    else:
        raise RuntimeError(f"unsupported artifact text encoding: {text_encoding}")
    verification_stage = _artifact_stage(
        risk_disposition=risk_disposition,
        display_risk_count=display_risk_count,
        base_stage=base_stage,
        risk_stage=risk_stage,
    )
    return VerifiedArtifact(
        contribution_digest=contribution.contribution_digest,
        descriptor_display_binding_sha256=(
            contribution.descriptor_display_binding_sha256
        ),
        artifact_sha256=digest,
        artifact_size=len(data),
        artifact_media_type=contribution.artifact_media_type,
        verification_stage=verification_stage,
        display_scan=display_scan,
        display_evaluation=display_evaluation,
        display_policy=contribution.display_policy,
        display_policy_sha256=contribution.display_policy_sha256,
        runtime_unicode_data_version=UNICODE_DATA_VERSION,
        display_risk_count=display_risk_count,
        display_risks=display_risks,
        display_risk_sample_limit=display_risk_sample_limit,
        display_risks_truncated=display_risks_truncated,
        display_evidence_digest=display_evidence_digest,
    )
