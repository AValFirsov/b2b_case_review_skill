#!/usr/bin/env python3
"""Validate the deterministic repository artifacts for b2b-case-review v1.2.0.

The validator deliberately covers only versioned repository artifacts and
structured test fixtures. It does not claim to validate arbitrary free-form
model output produced in a chat.
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import sys
from decimal import Decimal
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

import safe_fix_engine as safe_fix_runtime


ROOT = Path(__file__).resolve().parents[1]
STATE_MODEL_PATH = ROOT / "references" / "state-model.json"
READINESS_MATRIX_PATH = (
    ROOT / "references" / "editorial-readiness-matrix.json"
)
SAFE_FIX_MACHINE_PATH = (
    ROOT / "references" / "safe-fix-state-machine.json"
)
REPORT_TEMPLATE_PATH = ROOT / "templates" / "report.md"
CONTROL_EXAMPLE_PATH = ROOT / "examples" / "shop-global-review.md"
VALID_AUDIT_PATH = ROOT / "tests" / "fixtures" / "valid-audit.json"
NEGATIVE_CASES_PATH = (
    ROOT / "tests" / "fixtures" / "negative-artifact-cases.json"
)
SAFE_FIX_CASES_PATH = ROOT / "tests" / "fixtures" / "safe-fix-cases.json"
NEGATIVE_SAFE_FIX_CASES_PATH = (
    ROOT / "tests" / "fixtures" / "negative-safe-fix-cases.json"
)

REQUIRED_NEGATIVE_SAFE_FIX_SCENARIOS = {
    "APPLY_WITHOUT_PREVIEW",
    "STALE_SOURCE",
    "OVERLAPPING_FIXES",
}

SEMANTIC_CONFIRMATION_SAFETY_CLASSES = {
    "ADD_EXISTING_ATTRIBUTION",
    "LANGUAGE_UNAMBIGUOUS",
    "REMOVE_UNSUPPORTED_PART",
    "WEAKEN_TO_SUPPORTED",
}

REQUIRED_NAMESPACE_CODES: dict[str, set[str]] = {
    "input_status": {"COMPLETE", "PARTIAL", "BLOCKED"},
    "material_type": {
        "EVIDENCE_CASE",
        "IMPLEMENTATION_CASE",
        "SCENARIO",
    },
    "claim_support": {
        "SUPPORTED_IN_PACKAGE",
        "PARTIALLY_SUPPORTED_IN_PACKAGE",
        "NOT_SUPPORTED_IN_PACKAGE",
    },
    "conflict_type": {
        "NONE",
        "VALUE_MISMATCH",
        "DATE_MISMATCH",
        "ROLE_MISMATCH",
        "ENTITY_MISMATCH",
        "DIRECT_CONTRADICTION",
    },
    "finding_severity": {"BLOCKER", "IMPORTANT", "SUGGESTION"},
    "finding_resolution": {"OPEN", "RESOLVED", "ACCEPTED_EXCEPTION"},
    "gate_status": {"OPEN", "RESOLVED"},
    "owner_type": {
        "AUTHOR",
        "EDITOR",
        "CLIENT",
        "PARTNER",
        "INTEGRATOR",
        "DATA_OWNER",
        "LEGAL",
        "COMPLIANCE",
        "PRODUCT_OWNER",
        "OTHER",
    },
    "content_status": {
        "READY",
        "READY_WITH_NOTES",
        "REVISION_REQUIRED",
        "BLOCKED_BY_INPUT",
    },
    "approval_status": {
        "NOT_PROVIDED",
        "NOT_REQUIRED",
        "CONFIRMED",
        "DECISION_REQUIRED",
    },
    "editorial_readiness": {
        "READY",
        "CONDITIONAL",
        "NOT_READY",
        "UNKNOWN",
    },
    "criterion_state": {"PASS", "PARTIAL", "FAIL", "NOT_ASSESSED"},
    "score_status": {"FINAL", "PROVISIONAL", "NOT_SCORED"},
    "check_status": {"NOT_REQUESTED", "COMPLETED", "PARTIAL", "BLOCKED"},
    "source_type": {
        "CLIENT_PRIMARY",
        "CLIENT_STATEMENT",
        "VENDOR_CASE",
        "VENDOR_RELEASE",
        "OFFICIAL_PRODUCT_DOC",
        "INDEPENDENT_RESEARCH",
        "INDEPENDENT_MEDIA",
        "REPUBLICATION",
        "EDITORIAL_INFERENCE",
    },
    "language_issue_type": {
        "ORTHOGRAPHY",
        "PUNCTUATION",
        "GRAMMAR",
        "SYNTAX",
        "WORDING",
        "TYPOGRAPHY",
        "TERMINOLOGY",
    },
    "foreign_word_class": {
        "PROTECTED_NAME",
        "IN_DICTIONARY",
        "EXPLAIN",
        "REPLACE_CANDIDATE",
        "AMBIGUOUS",
    },
    "context_impact": {"NONE", "SUGGESTION", "IMPORTANT", "BLOCKER"},
    "fix_status": {
        "PROPOSED",
        "PREVIEWED",
        "APPROVED",
        "APPLIED",
        "SKIPPED",
        "REJECTED",
        "STALE",
        "CONFLICT",
    },
    "fix_eligibility": {"SAFE", "NEEDS_DATA", "NEEDS_DECISION", "UNSAFE"},
    "fix_safety_class": {
        "TYPOGRAPHY_ONLY",
        "LANGUAGE_UNAMBIGUOUS",
        "ADD_EXISTING_ATTRIBUTION",
        "WEAKEN_TO_SUPPORTED",
        "REMOVE_UNSUPPORTED_PART",
        "REMOVE_UNSUPPORTED_CLAIM",
    },
    "finding_category": {
        "EVIDENCE",
        "ARCHITECTURE",
        "EDITORIAL_POLICY",
        "TONE_OF_VOICE",
        "LANGUAGE",
        "TYPOGRAPHY",
        "TERMINOLOGY",
        "DYNAMIC_CONTEXT",
        "APPROVALS",
        "INPUT_SECURITY",
    },
    "confidence_level": {"HIGH", "MEDIUM", "LOW"},
    "claim_type": {
        "FACT",
        "METRIC",
        "COMPARISON",
        "CAUSALITY",
        "ASSESSMENT",
        "FORECAST",
        "GUARANTEE",
        "IMPLEMENTATION",
        "ROLE",
        "QUOTE",
        "PLAN",
        "TREND",
        "CAPABILITY",
    },
    "source_access": {
        "IN_PACKAGE",
        "AVAILABLE",
        "BROKEN_PUBLIC_LINK",
        "ACCESS_RESTRICTED",
        "TEMPORARILY_UNAVAILABLE",
        "NOT_CHECKED",
    },
}

EXPECTED_TRANSITIONS = {
    "PROPOSED": {"PREVIEWED"},
    "PREVIEWED": {"APPROVED", "REJECTED"},
    "APPROVED": {"APPLIED", "STALE", "CONFLICT", "SKIPPED"},
}
EXPECTED_TERMINAL_FIX_STATUSES = {
    "APPLIED",
    "REJECTED",
    "STALE",
    "CONFLICT",
    "SKIPPED",
}
ACTIVE_SAFE_FIX_STATUSES = {"PROPOSED", "PREVIEWED", "APPROVED"}
EXPECTED_CONTENT_RULES = [
    {
        "id": "CONTENT-01",
        "priority": 1,
        "result": "REVISION_REQUIRED",
        "condition": {
            "field": "open_findings.BLOCKER",
            "operator": "GREATER_THAN",
            "value": 0,
        },
    },
    {
        "id": "CONTENT-02",
        "priority": 2,
        "result": "REVISION_REQUIRED",
        "condition": {
            "field": "open_findings.IMPORTANT",
            "operator": "GREATER_THAN",
            "value": 0,
        },
    },
    {
        "id": "CONTENT-03",
        "priority": 3,
        "result": "BLOCKED_BY_INPUT",
        "condition": {
            "all": [
                {
                    "field": "input_status",
                    "operator": "EQUALS",
                    "value": "BLOCKED",
                },
                {
                    "field": "mandatory_criteria_not_assessed",
                    "operator": "GREATER_THAN",
                    "value": 0,
                },
            ]
        },
    },
    {
        "id": "CONTENT-04",
        "priority": 4,
        "result": "READY_WITH_NOTES",
        "condition": {
            "any": [
                {
                    "field": "open_findings.SUGGESTION",
                    "operator": "GREATER_THAN",
                    "value": 0,
                },
                {
                    "field": "accepted_exceptions",
                    "operator": "GREATER_THAN",
                    "value": 0,
                },
            ]
        },
    },
    {
        "id": "CONTENT-05",
        "priority": 5,
        "result": "READY",
        "condition": {"operator": "ALWAYS"},
    },
]
EXPECTED_APPROVAL_RULES = [
    {
        "id": "APPROVAL-01",
        "priority": 1,
        "result": "DECISION_REQUIRED",
        "condition": {
            "field": "open_blocking_gates",
            "operator": "GREATER_THAN",
            "value": 0,
        },
    },
    {
        "id": "APPROVAL-02",
        "priority": 2,
        "result": "NOT_REQUIRED",
        "condition": {
            "field": "user_declared_approvals_not_required",
            "operator": "EQUALS",
            "value": True,
        },
    },
    {
        "id": "APPROVAL-03",
        "priority": 3,
        "result": "CONFIRMED",
        "condition": {
            "all": [
                {
                    "field": "mandatory_approvals_total",
                    "operator": "GREATER_THAN",
                    "value": 0,
                },
                {
                    "left_field": "mandatory_approvals_confirmed",
                    "operator": "EQUALS_FIELD",
                    "right_field": "mandatory_approvals_total",
                },
            ]
        },
    },
    {
        "id": "APPROVAL-04",
        "priority": 4,
        "result": "NOT_PROVIDED",
        "condition": {"operator": "ALWAYS"},
    },
]
EXPECTED_SCORE_CATEGORIES = {
    "EVIDENCE": Decimal("40"),
    "ARCHITECTURE": Decimal("20"),
    "EDITORIAL_POLICY": Decimal("15"),
    "TONE_OF_VOICE": Decimal("10"),
    "LANGUAGE": Decimal("15"),
}
ID_PATTERNS = {
    "claims": re.compile(r"^CLM-(?=[0-9]*[1-9])[0-9]+$"),
    "sources": re.compile(r"^SRC-(?=[0-9]*[1-9])[0-9]+$"),
    "findings": re.compile(r"^F-(?=[0-9]*[1-9])[0-9]+$"),
    "gates": re.compile(r"^GATE-(?=[0-9]*[1-9])[0-9]+$"),
    "safe_fixes": re.compile(r"^FIX-(?=[0-9]*[1-9])[0-9]+$"),
}
APPROVAL_ID_PATTERN = re.compile(r"^APR-(?=[0-9]*[1-9])[0-9]+$")
RULE_ID_PATTERN = re.compile(r"^(?:CASE|PUB|TOV|LANG|TRUST)-\d+$")
EXCEPTION_ALLOWED_RULE_IDS = {"PUB-16"}
PROHIBITED_PLATFORM_PATTERNS = (
    re.compile(r"\bsber\.?pro\b", re.IGNORECASE),
    re.compile(r"\bсбер\.?про\b", re.IGNORECASE),
)


class ArtifactValidationError(ValueError):
    """Raised when a repository artifact violates its versioned contract."""


def load_json(path: Path) -> Any:
    """Load UTF-8 JSON and surface its path in deterministic errors."""

    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ArtifactValidationError(f"{path}: invalid JSON: {error}") from error


def _require(
    condition: bool,
    message: str,
) -> None:
    if not condition:
        raise ArtifactValidationError(message)


def _require_text(value: Any, location: str) -> None:
    _require(
        isinstance(value, str) and bool(value.strip()),
        f"{location} must be a non-empty string",
    )


def _namespace_values(
    state_model: Mapping[str, Any],
    namespace: str,
) -> Mapping[str, Any]:
    namespaces = state_model.get("namespaces")
    _require(isinstance(namespaces, Mapping), "state-model.namespaces is missing")
    definition = namespaces.get(namespace)
    _require(
        isinstance(definition, Mapping),
        f"missing namespace: {namespace}",
    )
    values = definition.get("values")
    _require(
        isinstance(values, Mapping),
        f"namespace {namespace} must contain an object named values",
    )
    return values


def validate_known_code(
    state_model: Mapping[str, Any],
    namespace: str,
    code: Any,
    location: str,
) -> None:
    values = _namespace_values(state_model, namespace)
    _require(
        isinstance(code, str) and code in values,
        f"{location}: unknown {namespace} code: {code!r}",
    )


def validate_state_model(state_model: Mapping[str, Any]) -> None:
    """Validate namespaces, required codes, and Russian display metadata."""

    _require(
        state_model.get("schema_version") == "1.1",
        "state-model.schema_version must be 1.1",
    )
    namespaces = state_model.get("namespaces")
    _require(isinstance(namespaces, Mapping), "state-model.namespaces is missing")

    for namespace, required_codes in REQUIRED_NAMESPACE_CODES.items():
        definition = namespaces.get(namespace)
        _require(
            isinstance(definition, Mapping),
            f"missing namespace: {namespace}",
        )
        _require_text(definition.get("label_ru"), f"{namespace}.label_ru")
        _require_text(
            definition.get("description_ru"),
            f"{namespace}.description_ru",
        )
        values = _namespace_values(state_model, namespace)
        missing = sorted(required_codes - set(values))
        _require(not missing, f"{namespace} is missing codes: {missing}")
        for code, entry in values.items():
            _require(
                isinstance(entry, Mapping),
                f"{namespace}.{code} must be an object",
            )
            _require_text(
                entry.get("label_ru"),
                f"{namespace}.{code}.label_ru",
            )
            _require_text(
                entry.get("description_ru"),
                f"{namespace}.{code}.description_ru",
            )

    severities = _namespace_values(state_model, "finding_severity")
    _require(
        "HUMAN_GATE" not in severities,
        "HUMAN_GATE must not be a finding_severity",
    )


def _matrix_values(
    readiness_matrix: Mapping[str, Any],
) -> Mapping[str, Mapping[str, str]]:
    matrix = readiness_matrix.get("matrix")
    _require(
        isinstance(matrix, list),
        "editorial-readiness-matrix.matrix must be a list",
    )
    lookup: dict[str, dict[str, str]] = {}
    for index, row in enumerate(matrix):
        _require(
            isinstance(row, Mapping),
            f"editorial-readiness-matrix.matrix[{index}] must be an object",
        )
        content_status = row.get("content_status")
        approval_status = row.get("approval_status")
        readiness = row.get("editorial_readiness")
        _require_text(
            content_status,
            f"matrix[{index}].content_status",
        )
        _require_text(
            approval_status,
            f"matrix[{index}].approval_status",
        )
        _require_text(
            readiness,
            f"matrix[{index}].editorial_readiness",
        )
        _require_text(row.get("label_ru"), f"matrix[{index}].label_ru")
        _require_text(
            row.get("description_ru"),
            f"matrix[{index}].description_ru",
        )
        approvals = lookup.setdefault(content_status, {})
        _require(
            approval_status not in approvals,
            "duplicate matrix combination: "
            f"{content_status} x {approval_status}",
        )
        approvals[approval_status] = readiness
    return lookup


def expected_editorial_readiness(
    content_status: str,
    approval_status: str,
) -> str:
    if content_status == "REVISION_REQUIRED":
        return "NOT_READY"
    if content_status == "BLOCKED_BY_INPUT":
        return "UNKNOWN"
    if approval_status in {"CONFIRMED", "NOT_REQUIRED"}:
        return "READY"
    return "CONDITIONAL"


def validate_readiness_matrix(
    readiness_matrix: Mapping[str, Any],
    state_model: Mapping[str, Any],
) -> None:
    """Validate priority rules and all 4 x 4 readiness combinations."""

    _require(
        readiness_matrix.get("schema_version") == "1.1",
        "editorial-readiness-matrix.schema_version must be 1.1",
    )
    evaluation_policy = readiness_matrix.get("evaluation_policy")
    _require(
        isinstance(evaluation_policy, Mapping),
        "evaluation_policy must be an object",
    )
    _require(
        evaluation_policy.get("rule_selection") == "FIRST_MATCH_WINS",
        "evaluation_policy.rule_selection must be FIRST_MATCH_WINS",
    )
    _require(
        evaluation_policy.get("matrix_match") == "EXACTLY_ONE",
        "evaluation_policy.matrix_match must be EXACTLY_ONE",
    )
    input_contract = readiness_matrix.get("input_contract")
    _require(
        isinstance(input_contract, Mapping),
        "readiness input_contract must be an object",
    )
    fields = input_contract.get("fields")
    _require(
        isinstance(fields, Mapping)
        and fields.get("input_status")
        == {"type": "ENUM", "namespace": "input_status"}
        and fields.get("mandatory_criteria_not_assessed")
        == {"type": "NON_NEGATIVE_INTEGER"}
        and fields.get("user_declared_approvals_not_required")
        == {"type": "BOOLEAN"},
        "readiness scalar input fields are incomplete",
    )
    approval_field = fields.get("approvals")
    _require(
        isinstance(approval_field, Mapping)
        and approval_field.get("type") == "ARRAY"
        and approval_field.get("item_required_fields")
        == ["id", "subject", "owner", "confirmed", "basis"]
        and approval_field.get("id_pattern") == APPROVAL_ID_PATTERN.pattern
        and approval_field.get("non_empty_text_fields")
        == ["subject", "owner", "basis"]
        and approval_field.get("confirmed_type") == "BOOLEAN"
        and approval_field.get("unique_by") == "id",
        "readiness approval registry contract is incomplete",
    )
    _require(
        input_contract.get("derived_fields")
        == {
            "mandatory_approvals_total": "COUNT(approvals)",
            "mandatory_approvals_confirmed": (
                "COUNT(approvals WHERE confirmed = true)"
            ),
        },
        "readiness derived approval fields are incomplete",
    )
    _require(
        input_contract.get("invariants")
        == [
            "NOT_REQUIRED_REQUIRES_EMPTY_APPROVALS",
            "CONFIRMED_REQUIRES_NON_EMPTY_APPROVALS",
            "COUNTERS_EQUAL_DERIVED_FIELDS",
        ],
        "readiness input invariants are incomplete",
    )
    content_codes = set(_namespace_values(state_model, "content_status"))
    approval_codes = set(_namespace_values(state_model, "approval_status"))
    readiness_codes = set(
        _namespace_values(state_model, "editorial_readiness")
    )
    matrix = _matrix_values(readiness_matrix)

    actual_pairs: set[tuple[str, str]] = set()
    for content_status, approvals in matrix.items():
        _require(
            content_status in content_codes,
            f"matrix has unknown content_status: {content_status}",
        )
        _require(
            isinstance(approvals, Mapping),
            f"matrix.{content_status} must be an object",
        )
        for approval_status, readiness in approvals.items():
            _require(
                approval_status in approval_codes,
                f"matrix has unknown approval_status: {approval_status}",
            )
            _require(
                readiness in readiness_codes,
                f"matrix has unknown editorial_readiness: {readiness}",
            )
            actual_pairs.add((content_status, approval_status))
            expected = expected_editorial_readiness(
                content_status,
                approval_status,
            )
            _require(
                readiness == expected,
                "matrix mismatch for "
                f"{content_status} x {approval_status}: "
                f"expected {expected}, got {readiness}",
            )

    expected_pairs = {
        (content_status, approval_status)
        for content_status in content_codes
        for approval_status in approval_codes
    }
    missing = sorted(expected_pairs - actual_pairs)
    extra = sorted(actual_pairs - expected_pairs)
    _require(
        not missing and not extra,
        f"matrix does not cover all combinations; missing={missing}, "
        f"extra={extra}",
    )

    priority_rules = readiness_matrix.get("priority_rules")
    _require(
        isinstance(priority_rules, Mapping),
        "priority_rules must be an object",
    )
    content_rules = priority_rules.get("content_status")
    approval_rules = priority_rules.get("approval_status")
    _require(
        isinstance(content_rules, list),
        "content_status_precedence must be a list",
    )
    _require(
        isinstance(approval_rules, list),
        "approval_status_precedence must be a list",
    )
    for actual_rules, expected_rules, location in (
        (
            content_rules,
            EXPECTED_CONTENT_RULES,
            "priority_rules.content_status",
        ),
        (
            approval_rules,
            EXPECTED_APPROVAL_RULES,
            "priority_rules.approval_status",
        ),
    ):
        _require(
            len(actual_rules) == len(expected_rules),
            f"{location} has the wrong number of rules",
        )
        for index, (actual, expected) in enumerate(
            zip(actual_rules, expected_rules)
        ):
            _require(
                isinstance(actual, Mapping),
                f"{location}[{index}] must be an object",
            )
            for key in ("id", "priority", "result", "condition"):
                _require(
                    actual.get(key) == expected[key],
                    f"{location}[{index}].{key} does not match the "
                    "canonical decision rule",
                )


def validate_safe_fix_machine(
    state_machine: Mapping[str, Any],
    state_model: Mapping[str, Any],
) -> None:
    """Validate the executable contract for preview-first safe fixes."""

    _require(
        state_machine.get("schema_version") == "2.0",
        "safe-fix-state-machine.schema_version must be 2.0",
    )
    _require(
        state_machine.get("skill_release") == "1.2.0"
        and state_machine.get("cli_wire_schema_version") == "1.2.0",
        "safe-fix release and CLI wire versions are incomplete",
    )
    _require(
        state_machine.get("initial_status") == "PROPOSED",
        "safe-fix initial_status must be PROPOSED",
    )
    transitions = state_machine.get("transitions")
    _require(
        isinstance(transitions, Mapping),
        "safe-fix transitions must be an object",
    )
    for source, expected_targets in EXPECTED_TRANSITIONS.items():
        targets = transitions.get(source)
        _require(
            isinstance(targets, list),
            f"safe-fix transition source is missing: {source}",
        )
        _require(
            set(targets) == expected_targets,
            f"safe-fix transitions from {source} must be "
            f"{sorted(expected_targets)}",
        )
        for target in targets:
            validate_known_code(
                state_model,
                "fix_status",
                target,
                f"transitions.{source}",
            )
    _require(
        "APPLIED" not in transitions.get("PROPOSED", []),
        "PROPOSED -> APPLIED must be forbidden",
    )

    terminal_statuses = state_machine.get("terminal_statuses")
    _require(
        isinstance(terminal_statuses, list)
        and set(terminal_statuses) == EXPECTED_TERMINAL_FIX_STATUSES,
        "safe-fix terminal_statuses are incomplete",
    )
    for status in terminal_statuses:
        _require(
            not transitions.get(status),
            f"terminal safe-fix status {status} must not have transitions",
        )

    preconditions = state_machine.get("preconditions")
    _require(
        isinstance(preconditions, Mapping),
        "safe-fix preconditions must be an object keyed by transition",
    )
    apply_preconditions = preconditions.get("APPROVED->APPLIED")
    _require(
        isinstance(apply_preconditions, list)
        and all(isinstance(item, Mapping) for item in apply_preconditions)
        and [item.get("id") for item in apply_preconditions]
        == [f"APPLY-{number:02d}" for number in range(1, 12)],
        "safe-fix apply preconditions must contain APPLY-01 through APPLY-11",
    )
    for transition, required_ids in {
        "PROPOSED->PREVIEWED": ["PREVIEW-01", "PREVIEW-02"],
        "PREVIEWED->APPROVED": [
            "APPROVE-01",
            "APPROVE-02",
            "APPROVE-03",
        ],
        "PREVIEWED->REJECTED": ["REJECT-01"],
        "APPROVED->STALE": ["STALE-01", "STALE-02"],
        "APPROVED->CONFLICT": ["CONFLICT-01", "CONFLICT-02"],
        "APPROVED->SKIPPED": ["SKIP-01"],
    }.items():
        items = preconditions.get(transition)
        _require(
            isinstance(items, list)
            and all(isinstance(item, Mapping) for item in items)
            and [item.get("id") for item in items] == required_ids,
            f"safe-fix preconditions for {transition} are incomplete",
        )
    for transition, items in preconditions.items():
        for index, item in enumerate(items):
            _require(
                isinstance(item, Mapping),
                f"preconditions.{transition}[{index}] must be an object",
            )
            _require_text(
                item.get("label_ru"),
                f"preconditions.{transition}[{index}].label_ru",
            )
            _require_text(
                item.get("description_ru"),
                f"preconditions.{transition}[{index}].description_ru",
            )

    session_policy = state_machine.get("runtime_session_policy")
    _require(
        isinstance(session_policy, Mapping)
        and session_policy.get("required_for_two_turn_apply") is True
        and session_policy.get("skill_workflow_mode") == "SESSION_ONLY"
        and session_policy.get("stateless_cli_mode")
        == "LEGACY_LIBRARY_NOT_ALLOWED_FOR_SKILL_APPLY"
        and session_policy.get("shell_exit_cleanup_forbidden") is True
        and session_policy.get("approval_requires_active_session") is True
        and session_policy.get("approval_requires_stored_render_preview") is True
        and session_policy.get("approval_confirmation_scope")
        == "RENDERED_SELECTED_FIX_IDS_ONLY"
        and session_policy.get("session_ttl_seconds") == 86_400
        and session_policy.get("lost_session_id")
        == "INVALIDATE_CONFIRMATION_AND_REPEAT_PREVIEW"
        and session_policy.get("lost_or_expired_session")
        == "DELETE_SESSION_INVALIDATE_CONFIRMATION_AND_REPEAT_PREVIEW"
        and session_policy.get("session_apply_scope")
        == "ALL_APPROVED_RECEIPTS_NO_SUBSET"
        and session_policy.get("terminal_apply_replay")
        == "RETURN_STORED_RESULT_IDEMPOTENTLY"
        and session_policy.get("workflow")
        == [
            "SESSION_INIT",
            "SNAPSHOT",
            "LOCATE_PROTECTION_TARGETS",
            "PROTECT",
            "LOCATE_FIX_TARGETS",
            "PREVIEW",
            "RENDER_PREVIEW",
            "WAIT_FOR_USER",
            "SESSION_STATUS",
            "APPROVE",
            "APPLY",
            "SESSION_CLEANUP",
            "FULL_REVIEW",
        ],
        "safe-fix runtime session policy is incomplete",
    )
    session_storage = (
        session_policy.get("storage")
        if isinstance(session_policy, Mapping)
        else None
    )
    _require(
        isinstance(session_storage, Mapping)
        and session_storage.get("directory_mode") == "0700"
        and session_storage.get("scope")
        == "DEDICATED_USER_ONLY_TEMP_ROOT"
        and session_storage.get("posix_parent") == "CANONICAL_SYSTEM_TMP"
        and session_storage.get("trust_tmpdir_environment") is False,
        "safe-fix runtime session storage policy is incomplete",
    )

    render_policy = state_machine.get("render_preview_policy")
    _require(
        isinstance(render_policy, Mapping)
        and render_policy.get("command") == "render-preview"
        and render_policy.get("output_format") == "ASCII_ESCAPED_JSON_V1"
        and render_policy.get("raw_untrusted_markdown_forbidden") is True
        and render_policy.get("readable_representation")
        == "DISPLAY_ESCAPED"
        and render_policy.get("authoritative_representation")
        == "ASCII_ESCAPED"
        and render_policy.get("flagged_unicode_categories")
        == [
            "BIDI_CONTROL",
            "ZERO_WIDTH",
            "NBSP",
            "COMBINING",
            "CONTROL",
        ],
        "safe-fix render-preview policy is incomplete",
    )
    _require(
        render_policy.get("required_card_fields")
        == [
            "fix_id",
            "finding_id",
            "safety_class",
            "eligibility",
            "location",
            "before",
            "after",
            "preview_payload_digest",
            "changed_code_points",
        ],
        "safe-fix render-preview card fields are incomplete",
    )
    _require(
        render_policy.get("location_fields")
        == [
            "candidate_id",
            "locate_binding_digest",
            "paragraph_lead",
            "context_before",
            "exact",
            "context_after",
        ]
        and render_policy.get("safe_fragment_fields")
        == [
            "display_escaped",
            "ascii_escaped",
            "code_point_length",
            "flagged_code_points",
        ],
        "safe-fix render-preview nested fields are incomplete",
    )

    limits = state_machine.get("quantitative_limits")
    _require(
        isinstance(limits, Mapping)
        and limits.get("error_code") == "LIMIT_EXCEEDED"
        and limits.get("max_json_bytes") == 5 * 1024 * 1024
        and limits.get("max_source_code_points") == 250_000
        and limits.get("max_paragraphs") == 10_000
        and limits.get("max_before_code_points") == 20_000
        and limits.get("max_after_code_points") == 20_000
        and limits.get("max_fixes") == 200
        and limits.get("max_findings") == 1_000
        and limits.get("max_receipts") == 200
        and limits.get("max_protected_spans") == 2_000
        and limits.get("max_locate_matches") == 500
        and limits.get("max_result_code_points") == 250_000
        and limits.get("max_render_work_code_points") == 100_000
        and limits.get("max_diff_matrix_cells") == 50_000
        and limits.get("enforcement")
        == "STREAMING_BEFORE_OUTPUT_WITH_PRE_MATERIALIZATION_WORK_CAP",
        "safe-fix quantitative limits are incomplete",
    )
    expansion = limits.get("after_expansion")
    _require(
        isinstance(expansion, Mapping)
        and expansion.get("ratio") == 4
        and expansion.get("allowance_code_points") == 2_048,
        "safe-fix after expansion policy is incomplete",
    )

    wire = state_machine.get("cli_wire_contract")
    _require(
        isinstance(wire, Mapping)
        and wire.get("schema_version") == "1.2.0"
        and wire.get("versioned_independently_from_artifact_schema") is True
        and wire.get("strict_json") is True
        and wire.get("additional_properties_default") is False
        and wire.get("commands")
        == [
            "session-init",
            "session-status",
            "session-cleanup",
            "snapshot",
            "locate",
            "protect",
            "preview",
            "render-preview",
            "approve",
            "apply",
        ],
        "safe-fix CLI wire contract is incomplete",
    )

    fingerprint = state_machine.get("source_fingerprint")
    _require(
        isinstance(fingerprint, Mapping),
        "safe-fix source_fingerprint is missing",
    )
    expected_fingerprint = {
        "algorithm": "sha-256",
        "encoding": "utf-8",
        "line_endings": "lf",
        "whitespace_normalization": "none",
    }
    for key, expected in expected_fingerprint.items():
        actual = fingerprint.get(key)
        _require(
            isinstance(actual, str) and actual.lower() == expected,
            f"source_fingerprint.{key} must be {expected!r}",
        )
    input_basis = fingerprint.get("input_basis")
    _require(
        isinstance(input_basis, Mapping),
        "source fingerprint input basis must be an object",
    )
    expected_input_basis = {
        "TEXT": ("USER_TEXT", []),
        "DOCX": ("EXTRACTED_TEXT", []),
        "URL": (
            "EXTRACTED_AUTHOR_TEXT",
            [
                "NAVIGATION",
                "FOOTER",
                "RECOMMENDATIONS",
                "GLOBAL_PROMO_BLOCKS",
            ],
        ),
    }
    for input_type, (content, excluded_regions) in expected_input_basis.items():
        basis = input_basis.get(input_type)
        _require(
            isinstance(basis, Mapping)
            and basis.get("content") == content
            and basis.get("excluded_regions") == excluded_regions,
            f"{input_type} fingerprint basis is incomplete",
        )
    _require(
        fingerprint.get("unicode_normalization") == "NONE"
        and fingerprint.get("trimming") == "NONE",
        "source fingerprint must not normalize Unicode or trim text",
    )

    locator = state_machine.get("locator_contract")
    _require(
        isinstance(locator, Mapping),
        "safe-fix locator_contract is missing",
    )
    _require(
        str(locator.get("type", "")).lower() == "paragraph"
        and locator.get("index_base") == 1,
        "safe-fix paragraph locator must be 1-based",
    )
    _require(
        locator.get("format") == "OBJECT_FROM_LOCATE",
        "safe-fix locator format is incompatible",
    )
    forms = locator.get("supported_forms")
    object_form = forms.get("object") if isinstance(forms, Mapping) else None
    _require(
        isinstance(object_form, Mapping)
        and set(forms) == {"object"}
        and object_form.get("required_fields")
        == ["paragraph", "exact", "occurrence"]
        and object_form.get("optional_fields") == []
        and object_form.get("paragraph_index_base") == 1
        and object_form.get("occurrence_index_base") == 1
        and object_form.get("matching") == "EXACT",
        "safe-fix object locator contract is incomplete",
    )
    _require(
        locator.get("zero_matches_result") == "STALE"
        and locator.get("missing_occurrence_result") == "REJECT"
        and locator.get("explicit_occurrence_result")
        == "SELECT_DECLARED_EXACT_MATCH",
        "safe-fix locator result policy is incomplete",
    )
    _require(
        locator.get("candidate_generation") == "CLI_LOCATE_ONLY"
        and locator.get("candidate_fields")
        == [
            "candidate_id",
            "locator",
            "context_before",
            "exact",
            "context_after",
            "binding_digest",
        ]
        and locator.get("display_context_code_points") == 48
        and locator.get("preview_recomputes_display_context") is True
        and locator.get("fix_binding_fields")
        == ["locate_candidate_id", "locate_binding_digest"]
        and locator.get("binding_digest_fields")
        == [
            "source_version",
            "candidate_id",
            "locator",
            "context_before",
            "context_after",
        ]
        and locator.get("preview_requires_exact_candidate_binding") is True,
        "safe-fix locate candidate contract is incomplete",
    )
    protected_policy = state_machine.get("protected_span_policy")
    _require(
        isinstance(protected_policy, Mapping)
        and protected_policy.get("caller_annotation_required") is True
        and protected_policy.get("canonical_command") == "protect"
        and protected_policy.get("manual_offset_calculation_forbidden") is True
        and protected_policy.get("protection_reviewed_required_before_preview")
        is True
        and protected_policy.get("protection_reviewed_field")
        == "source_snapshot.protection_reviewed"
        and protected_policy.get("explicit_kinds")
        == [
            "BRAND",
            "COMPANY",
            "PARTICIPANT",
            "DIRECT_QUOTE",
            "CONFIRMED_QUANTITY",
            "CODE_OR_IDENTIFIER",
        ]
        and protected_policy.get("automatic_kinds")
        == [
            "URL",
            "DIRECT_QUOTE",
            "POTENTIAL_ENTITY",
            "CODE_OR_IDENTIFIER",
        ]
        and protected_policy.get("normalized_kinds")
        == {"CONFIRMED_QUANTITY": "PRESERVE_NORMALIZED_VALUE"}
        and protected_policy.get("coordinate_space") == "CANONICAL_LF_TEXT"
        and protected_policy.get("index_unit") == "UNICODE_CODE_POINT",
        "safe-fix protected span policy is incomplete",
    )
    protect_contract = protected_policy.get("protect_input_contract")
    _require(
        isinstance(protect_contract, Mapping)
        and protect_contract.get("required_fields") == ["annotations"]
        and protect_contract.get("session_mode_required_fields")
        == ["runtime_session_id"]
        and protect_contract.get("session_mode_optional_fields")
        == ["source_snapshot"]
        and protect_contract.get("stateless_required_fields")
        == ["source_snapshot"]
        and protect_contract.get("stateless_protection_provenance")
        == "CALLER_ASSERTED_NOT_SESSION_BOUND"
        and protect_contract.get("empty_annotations_meaning")
        == "EXPLICITLY_REVIEWED_NO_ADDITIONAL_SPANS"
        and protect_contract.get("annotation_required_fields")
        == [
            "locator",
            "locate_candidate_id",
            "locate_binding_digest",
            "kind",
        ]
        and protect_contract.get("binding") == "EXACT_LOCATE_CANDIDATE"
        and protect_contract.get("output")
        == "CANONICAL_SNAPSHOT_WITH_PROTECTION_REVIEWED_TRUE",
        "safe-fix protect input contract is incomplete",
    )
    overlap_policy = protected_policy.get("overlap_policy")
    _require(
        isinstance(overlap_policy, Mapping)
        and overlap_policy.get("partial_overlap") == "REJECT"
        and overlap_policy.get("fully_contained")
        == "PRESERVE_EXACT_TEXT_ORDER"
        and overlap_policy.get("manifest_locked_after_preview") is True,
        "safe-fix protected overlap policy is incomplete",
    )
    receipt_policy = state_machine.get("preview_receipt_policy")
    _require(
        isinstance(receipt_policy, Mapping)
        and receipt_policy.get("hash_algorithm") == "SHA-256"
        and receipt_policy.get("approval_input") == "PREVIEW_RECEIPT_ONLY"
        and receipt_policy.get("session_approval_input")
        == "STORED_PREVIEW_AND_RENDER_RECEIPTS"
        and receipt_policy.get("session_confirmed_ids_scope")
        == "RENDERED_SELECTED_FIX_IDS_ONLY"
        and receipt_policy.get("approval_confirmation")
        == "EXPLICIT_FIX_ID_LIST"
        and receipt_policy.get("application_input")
        == "APPROVED_PREVIEW_RECEIPT_ONLY"
        and receipt_policy.get("session_application_input")
        == "STORED_APPROVED_RECEIPT"
        and receipt_policy.get("protected_manifest_reuse")
        == "EXACT_DIGEST_MATCH"
        and receipt_policy.get("display_context_source")
        == "CLI_RESOLVED_SPAN"
        and receipt_policy.get("display_context_receipt_binding")
        == "EXACT_DIGEST_MATCH"
        and receipt_policy.get("display_context_fields")
        == [
            "candidate_id",
            "paragraph_lead",
            "context_before",
            "exact",
            "context_after",
        ],
        "safe-fix preview receipt policy is incomplete",
    )
    claim_span_contract = state_machine.get("finding_claim_span_contract")
    _require(
        isinstance(claim_span_contract, Mapping)
        and claim_span_contract.get("required_for_all_removals") is True
        and claim_span_contract.get("required_for_removed_quantity") is True
        and claim_span_contract.get("required_for_removed_date_or_period")
        is True
        and claim_span_contract.get("field") == "finding.claim_span"
        and claim_span_contract.get("support_field")
        == "finding.claim_support"
        and claim_span_contract.get("scopes") == ["CLAIM", "SUBCLAIM"],
        "safe-fix claim-span contract is incomplete",
    )
    complete_claim = claim_span_contract.get("complete_claim")
    subclaim = claim_span_contract.get("subclaim")
    _require(
        isinstance(complete_claim, Mapping)
        and complete_claim.get("allowed_support")
        == ["NOT_SUPPORTED_IN_PACKAGE"]
        and complete_claim.get("fix_span_equals_claim_span") is True
        and complete_claim.get("complete_paragraph_required") is True
        and complete_claim.get("after_exactly_empty") is True
        and isinstance(subclaim, Mapping)
        and subclaim.get("allowed_support")
        == [
            "PARTIALLY_SUPPORTED_IN_PACKAGE",
            "NOT_SUPPORTED_IN_PACKAGE",
        ]
        and subclaim.get("exact_contiguous_deletion") is True
        and subclaim.get("other_content_changes")
        == "BOUNDARY_CLEANUP_ONLY"
        and subclaim.get("boundary_cleanup_allowlist")
        == [
            "HORIZONTAL_WHITESPACE_AT_JOIN",
            "SPACE_BEFORE_EXISTING_PUNCTUATION",
        ]
        and subclaim.get("semantic_confirmation_required") is True,
        "safe-fix claim support contract is incomplete",
    )
    content_guard = state_machine.get("content_guard")
    _require(
        isinstance(content_guard, Mapping)
        and content_guard.get("quantity_equivalence")
        == "NORMALIZED_VALUE_AND_UNIT"
        and content_guard.get("date_period_equivalence")
        == "NORMALIZED_VALUE"
        and content_guard.get("paragraph_boundary_policy")
        == "PRESERVE_NEWLINE_RUN_STRUCTURE"
        and content_guard.get("language_unambiguous_policy")
        == "NO_LEXICAL_ADDITION_AND_MAX_EDIT_DISTANCE_2"
        and content_guard.get("typography_only_policy") == "ALLOWLIST_ONLY"
        and content_guard.get("typography_only_allowlist")
        == ["EXISTING_HORIZONTAL_WHITESPACE_RUN_NORMALIZATION"]
        and content_guard.get("typography_whitespace_boundary_change")
        == "REJECT"
        and content_guard.get("typography_punctuation_change") == "REJECT"
        and content_guard.get("unknown_semantic_change")
        == "REQUIRE_EXPLICIT_PREVIEW_AND_DECLARED_SUPPORT",
        "safe-fix content guard is incomplete",
    )

    fix_card = state_machine.get("fix_card_contract")
    _require(
        isinstance(fix_card, Mapping),
        "safe-fix fix_card_contract is missing",
    )
    required_fields = fix_card.get("required_fields")
    _require(
        required_fields
        == [
            "id",
            "finding_id",
            "source_version",
            "locator",
            "locate_candidate_id",
            "locate_binding_digest",
            "before",
            "after",
            "safety_class",
            "eligibility",
            "status",
        ],
        "safe-fix required card fields are incomplete",
    )
    _require(
        fix_card.get("additional_properties") is False,
        "safe-fix card must reject additional properties",
    )
    field_rules = fix_card.get("field_rules")
    _require(
        isinstance(field_rules, Mapping),
        "safe-fix field_rules are missing",
    )
    for field in required_fields:
        _require(
            isinstance(field_rules.get(field), Mapping),
            f"safe-fix field rule is missing: {field}",
        )
    for field, sample in (("id", "FIX-01"), ("finding_id", "F-01")):
        pattern = field_rules[field].get("pattern")
        _require_text(pattern, f"field_rules.{field}.pattern")
        _require(
            re.fullmatch(pattern, sample) is not None,
            f"field_rules.{field}.pattern rejects canonical padded IDs",
        )


def determine_content_status(
    findings: Sequence[Mapping[str, Any]],
    *,
    input_status: str,
    mandatory_criteria_not_assessed: int,
) -> str:
    open_findings = [
        finding
        for finding in findings
        if finding.get("resolution") == "OPEN"
    ]
    if any(finding.get("severity") == "BLOCKER" for finding in open_findings):
        return "REVISION_REQUIRED"
    if any(
        finding.get("severity") == "IMPORTANT" for finding in open_findings
    ):
        return "REVISION_REQUIRED"
    if input_status == "BLOCKED" and mandatory_criteria_not_assessed > 0:
        return "BLOCKED_BY_INPUT"
    if any(
        finding.get("severity") == "SUGGESTION" for finding in open_findings
    ) or any(
        finding.get("resolution") == "ACCEPTED_EXCEPTION"
        for finding in findings
    ):
        return "READY_WITH_NOTES"
    return "READY"


def determine_approval_status(
    gates: Sequence[Mapping[str, Any]],
    *,
    user_declared_approvals_not_required: bool,
    approvals: Sequence[Mapping[str, Any]],
) -> str:
    if any(
        gate.get("status") == "OPEN" and gate.get("blocks_readiness") is True
        for gate in gates
    ):
        return "DECISION_REQUIRED"
    if user_declared_approvals_not_required:
        return "NOT_REQUIRED"
    if approvals and all(approval.get("confirmed") is True for approval in approvals):
        return "CONFIRMED"
    return "NOT_PROVIDED"


def matrix_readiness(
    readiness_matrix: Mapping[str, Any],
    content_status: str,
    approval_status: str,
) -> str:
    matrix = _matrix_values(readiness_matrix)
    try:
        return matrix[content_status][approval_status]
    except KeyError as error:
        raise ArtifactValidationError(
            "matrix does not cover "
            f"{content_status} x {approval_status}"
        ) from error


def _collect_ids(
    records: Any,
    kind: str,
) -> set[str]:
    _require(isinstance(records, list), f"{kind} must be a list")
    ids: list[str] = []
    for index, record in enumerate(records):
        _require(
            isinstance(record, Mapping),
            f"{kind}[{index}] must be an object",
        )
        record_id = record.get("id")
        _require_text(record_id, f"{kind}[{index}].id")
        pattern = ID_PATTERNS.get(kind)
        _require(
            pattern is not None and pattern.fullmatch(record_id) is not None,
            f"{kind}[{index}].id has an invalid format: {record_id}",
        )
        ids.append(record_id)
    duplicates = sorted({record_id for record_id in ids if ids.count(record_id) > 1})
    singular = {
        "claims": "claim",
        "sources": "source",
        "findings": "finding",
        "gates": "gate",
        "safe_fixes": "safe fix",
    }[kind]
    _require(not duplicates, f"duplicate {singular} ID: {duplicates}")
    return set(ids)


def _require_references(
    references: Any,
    known: set[str],
    kind: str,
    location: str,
) -> None:
    _require(isinstance(references, list), f"{location} must be a list")
    for reference in references:
        _require(
            reference in known,
            f"{location}: unknown {kind} ID: {reference}",
        )


def _known_rule_ids() -> set[str]:
    rule_ids: set[str] = set()
    for path in (
        ROOT / "references" / "evidence-rules.md",
        ROOT / "references" / "publication-rules.md",
        ROOT / "references" / "language-rules.md",
    ):
        text = path.read_text(encoding="utf-8")
        rule_ids.update(
            re.findall(r"\b(?:CASE|PUB|TOV|LANG|TRUST)-\d+\b", text)
        )
    return rule_ids


def _decimal(value: Any, location: str) -> Decimal:
    try:
        return Decimal(str(value))
    except Exception as error:
        raise ArtifactValidationError(
            f"{location} must be numeric: {value!r}"
        ) from error


def validate_audit_fixture(
    audit: Mapping[str, Any],
    state_model: Mapping[str, Any],
    readiness_matrix: Mapping[str, Any],
) -> None:
    """Validate an internal structured fixture, not a required user artifact."""

    _require(
        audit.get("schema_version") == "1.1",
        "audit.schema_version must be 1.1",
    )
    for legacy_field in (
        "critical_input_unavailable",
        "mandatory_criterion_unassessed",
    ):
        _require(
            legacy_field not in audit,
            f"audit.{legacy_field} is obsolete; use input_status and "
            "mandatory_criteria_not_assessed",
        )
    input_status = audit.get("input_status")
    validate_known_code(
        state_model,
        "input_status",
        input_status,
        "audit.input_status",
    )
    mandatory_criteria_not_assessed = audit.get(
        "mandatory_criteria_not_assessed"
    )
    _require(
        isinstance(mandatory_criteria_not_assessed, int)
        and not isinstance(mandatory_criteria_not_assessed, bool)
        and mandatory_criteria_not_assessed >= 0,
        "audit.mandatory_criteria_not_assessed must be a non-negative "
        "integer",
    )
    validate_known_code(
        state_model,
        "material_type",
        audit.get("material_type"),
        "audit.material_type",
    )

    claims = audit.get("claims")
    sources = audit.get("sources")
    findings = audit.get("findings")
    gates = audit.get("gates")
    safe_fixes = audit.get("safe_fixes")
    claim_ids = _collect_ids(claims, "claims")
    source_ids = _collect_ids(sources, "sources")
    finding_ids = _collect_ids(findings, "findings")
    gate_ids = _collect_ids(gates, "gates")
    safe_fix_ids = _collect_ids(safe_fixes, "safe_fixes")

    for index, claim in enumerate(claims):
        validate_known_code(
            state_model,
            "claim_type",
            claim.get("type"),
            f"claims[{index}].type",
        )
        validate_known_code(
            state_model,
            "claim_support",
            claim.get("support"),
            f"claims[{index}].support",
        )
        validate_known_code(
            state_model,
            "conflict_type",
            claim.get("conflict_type"),
            f"claims[{index}].conflict_type",
        )
        _require_references(
            claim.get("source_ids"),
            source_ids,
            "source",
            f"claims[{index}].source_ids",
        )

    for index, source in enumerate(sources):
        validate_known_code(
            state_model,
            "source_type",
            source.get("type"),
            f"sources[{index}].type",
        )
        validate_known_code(
            state_model,
            "source_access",
            source.get("access"),
            f"sources[{index}].access",
        )
        _require_references(
            source.get("claim_ids"),
            claim_ids,
            "claim",
            f"sources[{index}].claim_ids",
        )

    claims_by_id = {claim["id"]: claim for claim in claims}
    sources_by_id = {source["id"]: source for source in sources}
    for claim in claims:
        for source_id in claim.get("source_ids", []):
            _require(
                claim["id"] in sources_by_id[source_id].get("claim_ids", []),
                f"{claim['id']} is not linked back from {source_id}",
            )
    for source in sources:
        for claim_id in source.get("claim_ids", []):
            _require(
                source["id"] in claims_by_id[claim_id].get("source_ids", []),
                f"{source['id']} is not linked back from {claim_id}",
            )

    findings_by_id = {finding["id"]: finding for finding in findings}
    gates_by_id = {gate["id"]: gate for gate in gates}
    safe_fixes_by_id = {safe_fix["id"]: safe_fix for safe_fix in safe_fixes}
    known_rule_ids = _known_rule_ids()
    for index, finding in enumerate(findings):
        location = f"findings[{index}]"
        for field in ("location", "fragment", "problem", "risk", "action"):
            _require_text(
                finding.get(field),
                f"{location}.{field}",
            )
        rule_ids = finding.get("rule_ids")
        _require(
            isinstance(rule_ids, list) and bool(rule_ids),
            f"{location}.rule_ids must be a non-empty list",
        )
        for rule_id in rule_ids:
            _require(
                isinstance(rule_id, str)
                and RULE_ID_PATTERN.fullmatch(rule_id) is not None,
                f"{location}.rule_ids has an invalid rule ID: {rule_id}",
            )
            _require(
                rule_id in known_rule_ids,
                f"{location}.rule_ids references unknown rule: {rule_id}",
            )
        duplicate_rule_ids = sorted(
            {
                rule_id
                for rule_id in rule_ids
                if rule_ids.count(rule_id) > 1
            }
        )
        _require(
            not duplicate_rule_ids,
            f"{location}.rule_ids has duplicate rule IDs: "
            f"{duplicate_rule_ids}",
        )
        validate_known_code(
            state_model,
            "finding_category",
            finding.get("category"),
            f"{location}.category",
        )
        validate_known_code(
            state_model,
            "finding_severity",
            finding.get("severity"),
            f"{location}.severity",
        )
        validate_known_code(
            state_model,
            "finding_resolution",
            finding.get("resolution"),
            f"{location}.resolution",
        )
        validate_known_code(
            state_model,
            "owner_type",
            finding.get("owner"),
            f"{location}.owner",
        )
        validate_known_code(
            state_model,
            "confidence_level",
            finding.get("confidence"),
            f"{location}.confidence",
        )
        _require_references(
            finding.get("claim_ids"),
            claim_ids,
            "claim",
            f"{location}.claim_ids",
        )
        _require_references(
            finding.get("source_ids"),
            source_ids,
            "source",
            f"{location}.source_ids",
        )
        _require_references(
            finding.get("gate_ids"),
            gate_ids,
            "gate",
            f"{location}.gate_ids",
        )
        _require_references(
            finding.get("safe_fix_ids"),
            safe_fix_ids,
            "safe fix",
            f"{location}.safe_fix_ids",
        )
        requires_decision = finding.get("requires_human_decision")
        _require(
            isinstance(requires_decision, bool),
            f"{location}.requires_human_decision must be boolean",
        )
        _require(
            requires_decision == bool(finding.get("gate_ids")),
            f"{location}: requires_human_decision must match gate_ids",
        )
        if "exception_allowed_by_rule" in finding:
            _require(
                isinstance(finding.get("exception_allowed_by_rule"), bool),
                f"{location}.exception_allowed_by_rule must be boolean",
            )

    for index, gate in enumerate(gates):
        location = f"gates[{index}]"
        _require_text(gate.get("question"), f"{location}.question")
        _require_text(
            gate.get("required_confirmation"),
            f"{location}.required_confirmation",
        )
        validate_known_code(
            state_model,
            "owner_type",
            gate.get("owner"),
            f"{location}.owner",
        )
        validate_known_code(
            state_model,
            "gate_status",
            gate.get("status"),
            f"{location}.status",
        )
        _require(
            isinstance(gate.get("blocks_readiness"), bool),
            f"{location}.blocks_readiness must be boolean",
        )
        _require_references(
            gate.get("related_findings"),
            finding_ids,
            "finding",
            f"{location}.related_findings",
        )
        for finding_id in gate.get("related_findings"):
            _require(
                gate["id"] in findings_by_id[finding_id].get("gate_ids", []),
                f"{location} is not linked back from {finding_id}",
            )
        if gate.get("status") == "RESOLVED":
            _require_text(
                gate.get("resolution_note"),
                f"{location}.resolution_note",
            )
        elif gate.get("status") == "OPEN":
            _require(
                "resolution_note" in gate
                and gate.get("resolution_note") is None,
                f"{location}: OPEN gate requires resolution_note=null",
            )

    for finding in findings:
        for gate_id in finding.get("gate_ids", []):
            _require(
                finding["id"] in gates_by_id[gate_id].get(
                    "related_findings",
                    [],
                ),
                f"{finding['id']} is not linked back from {gate_id}",
            )
        for safe_fix_id in finding.get("safe_fix_ids", []):
            _require(
                safe_fixes_by_id[safe_fix_id].get("finding_id")
                == finding["id"],
                f"{finding['id']} and {safe_fix_id} do not link back",
            )
        if finding.get("resolution") == "ACCEPTED_EXCEPTION":
            _require(
                finding.get("severity") != "BLOCKER",
                f"{finding['id']}: blockers cannot be accepted as exceptions",
            )
            _require(
                finding.get("exception_allowed_by_rule") is True,
                f"{finding['id']}: accepted exception is not allowed by rule",
            )
            _require(
                bool(finding.get("rule_ids"))
                and set(finding.get("rule_ids", [])).issubset(
                    EXCEPTION_ALLOWED_RULE_IDS
                ),
                f"{finding['id']}: every linked rule must permit an "
                "exception",
            )
            related_gate_ids = finding.get("gate_ids", [])
            _require(
                bool(related_gate_ids),
                f"{finding['id']}: accepted exception requires a resolved gate",
            )
            _require(
                all(
                    gates_by_id[gate_id].get("status") == "RESOLVED"
                    for gate_id in related_gate_ids
                ),
                f"{finding['id']}: accepted exception has an open gate",
            )
            for gate_id in related_gate_ids:
                gate = gates_by_id[gate_id]
                _require(
                    gate.get("owner") == "EDITOR",
                    f"{finding['id']}: accepted exception gate owner must "
                    "be EDITOR",
                )
                for field in (
                    "question",
                    "required_confirmation",
                    "resolution_note",
                ):
                    _require_text(
                        gate.get(field),
                        f"{finding['id']}: accepted exception gate "
                        f"{field}",
                    )

    for index, safe_fix in enumerate(safe_fixes):
        location = f"safe_fixes[{index}]"
        _require(
            safe_fix.get("finding_id") in finding_ids,
            f"{location}: unknown finding ID: {safe_fix.get('finding_id')}",
        )
        _require(
            safe_fix["id"]
            in findings_by_id[safe_fix["finding_id"]].get(
                "safe_fix_ids",
                [],
            ),
            f"{location} is not linked back from {safe_fix['finding_id']}",
        )
        source_version = safe_fix.get("source_version")
        _require(
            isinstance(source_version, str)
            and re.fullmatch(r"sha256:[0-9a-f]{64}", source_version)
            is not None,
            f"{location}.source_version is invalid",
        )
        locator = safe_fix.get("locator")
        locator_is_object = (
            isinstance(locator, Mapping)
            and isinstance(locator.get("paragraph"), int)
            and not isinstance(locator.get("paragraph"), bool)
            and locator.get("paragraph") >= 1
            and isinstance(locator.get("exact"), str)
            and bool(locator.get("exact"))
            and isinstance(locator.get("occurrence"), int)
            and not isinstance(locator.get("occurrence"), bool)
            and locator.get("occurrence") >= 1
            and set(locator) == {"paragraph", "exact", "occurrence"}
        )
        _require(
            locator_is_object,
            f"{location}.locator is invalid",
        )
        _require(
            isinstance(safe_fix.get("locate_candidate_id"), str)
            and re.fullmatch(
                r"LOC-(?=[0-9]*[1-9])[0-9]+",
                safe_fix["locate_candidate_id"],
            )
            is not None,
            f"{location}.locate_candidate_id is invalid",
        )
        _require(
            isinstance(safe_fix.get("locate_binding_digest"), str)
            and re.fullmatch(
                r"sha256:[0-9a-f]{64}",
                safe_fix["locate_binding_digest"],
            )
            is not None,
            f"{location}.locate_binding_digest is invalid",
        )
        _require_text(safe_fix.get("before"), f"{location}.before")
        _require(
            isinstance(safe_fix.get("after"), str),
            f"{location}.after must be a string",
        )
        _require(
            safe_fix.get("before") != safe_fix.get("after"),
            f"{location}.after must change the source fragment",
        )
        _require(
            locator.get("exact") == safe_fix.get("before"),
            f"{location}.locator.exact must equal before",
        )
        validate_known_code(
            state_model,
            "fix_safety_class",
            safe_fix.get("safety_class"),
            f"{location}.safety_class",
        )
        validate_known_code(
            state_model,
            "fix_eligibility",
            safe_fix.get("eligibility"),
            f"{location}.eligibility",
        )
        validate_known_code(
            state_model,
            "fix_status",
            safe_fix.get("status"),
            f"{location}.status",
        )

    expected_content = determine_content_status(
        findings,
        input_status=input_status,
        mandatory_criteria_not_assessed=mandatory_criteria_not_assessed,
    )
    user_declared_approvals_not_required = audit.get(
        "user_declared_approvals_not_required"
    )
    _require(
        isinstance(user_declared_approvals_not_required, bool),
        "audit.user_declared_approvals_not_required must be boolean",
    )
    approvals = audit.get("approvals")
    _require(isinstance(approvals, list), "audit.approvals must be a list")
    approval_ids: list[str] = []
    for index, approval in enumerate(approvals):
        location = f"approvals[{index}]"
        _require(isinstance(approval, Mapping), f"{location} must be an object")
        approval_id = approval.get("id")
        _require_text(approval_id, f"{location}.id")
        _require(
            APPROVAL_ID_PATTERN.fullmatch(approval_id) is not None,
            f"{location}.id has an invalid format: {approval_id}",
        )
        approval_ids.append(approval_id)
        for field in ("subject", "owner", "basis"):
            _require_text(
                approval.get(field),
                f"{location}.{field}",
            )
        _require(
            isinstance(approval.get("confirmed"), bool),
            f"{location}.confirmed must be boolean",
        )
    duplicate_approval_ids = sorted(
        {
            approval_id
            for approval_id in approval_ids
            if approval_ids.count(approval_id) > 1
        }
    )
    _require(
        not duplicate_approval_ids,
        f"duplicate approval ID: {duplicate_approval_ids}",
    )
    mandatory_approvals_total = audit.get("mandatory_approvals_total")
    mandatory_approvals_confirmed = audit.get(
        "mandatory_approvals_confirmed"
    )
    for field, value in (
        ("mandatory_approvals_total", mandatory_approvals_total),
        ("mandatory_approvals_confirmed", mandatory_approvals_confirmed),
    ):
        _require(
            isinstance(value, int) and not isinstance(value, bool) and value >= 0,
            f"audit.{field} must be a non-negative integer",
        )
    _require(
        mandatory_approvals_confirmed <= mandatory_approvals_total,
        "mandatory_approvals_confirmed cannot exceed total",
    )
    _require(
        mandatory_approvals_total == len(approvals),
        "mandatory_approvals_total must equal approval card count",
    )
    confirmed_approval_count = sum(
        approval.get("confirmed") is True for approval in approvals
    )
    _require(
        mandatory_approvals_confirmed == confirmed_approval_count,
        "mandatory_approvals_confirmed must equal confirmed approval "
        "card count",
    )
    _require(
        not user_declared_approvals_not_required
        or (
            not approvals
            and mandatory_approvals_total == 0
            and mandatory_approvals_confirmed == 0
        ),
        "user_declared_approvals_not_required contradicts a non-empty "
        "approval registry",
    )
    expected_approval = determine_approval_status(
        gates,
        user_declared_approvals_not_required=(
            user_declared_approvals_not_required
        ),
        approvals=approvals,
    )
    expected_readiness = matrix_readiness(
        readiness_matrix,
        expected_content,
        expected_approval,
    )
    summary = audit.get("summary")
    _require(isinstance(summary, Mapping), "audit.summary is missing")
    _require(
        summary.get("content_status") == expected_content,
        "summary.content_status mismatch: "
        f"expected {expected_content}, got {summary.get('content_status')}",
    )
    _require(
        summary.get("approval_status") == expected_approval,
        "summary.approval_status mismatch: "
        f"expected {expected_approval}, got {summary.get('approval_status')}",
    )
    _require(
        summary.get("editorial_readiness") == expected_readiness,
        "summary.editorial_readiness mismatch: "
        f"expected {expected_readiness}, "
        f"got {summary.get('editorial_readiness')}",
    )

    counts = summary.get("counts")
    _require(isinstance(counts, Mapping), "summary.counts is missing")
    open_findings = [
        finding
        for finding in findings
        if finding.get("resolution") == "OPEN"
    ]
    expected_counts = {
        "blockers": sum(
            finding.get("severity") == "BLOCKER"
            for finding in open_findings
        ),
        "important": sum(
            finding.get("severity") == "IMPORTANT"
            for finding in open_findings
        ),
        "suggestions": sum(
            finding.get("severity") == "SUGGESTION"
            for finding in open_findings
        ),
        "open_gates": sum(gate.get("status") == "OPEN" for gate in gates),
        "safe_fixes": sum(
            safe_fix.get("eligibility") == "SAFE"
            and safe_fix.get("status") in ACTIVE_SAFE_FIX_STATUSES
            and findings_by_id[safe_fix.get("finding_id")].get("resolution")
            == "OPEN"
            for safe_fix in safe_fixes
        ),
    }
    _require(
        dict(counts) == expected_counts,
        f"summary.counts mismatch: expected {expected_counts}, got {counts}",
    )

    score = audit.get("score")
    _require(isinstance(score, Mapping), "audit.score is missing")
    validate_known_code(
        state_model,
        "score_status",
        score.get("status"),
        "score.status",
    )
    categories = score.get("categories")
    _require(isinstance(categories, list), "score.categories must be a list")
    actual_weights: dict[str, Decimal] = {}
    for index, row in enumerate(categories):
        _require(
            isinstance(row, Mapping),
            f"score.categories[{index}] must be an object",
        )
        category_id = row.get("id")
        _require_text(category_id, f"score.categories[{index}].id")
        _require(
            category_id not in actual_weights,
            f"duplicate score category: {category_id}",
        )
        row_awarded = _decimal(
            row.get("awarded"),
            f"score.categories[{index}].awarded",
        )
        row_maximum = _decimal(
            row.get("maximum"),
            f"score.categories[{index}].maximum",
        )
        _require(
            Decimal("0") <= row_awarded <= row_maximum,
            f"score.categories[{index}] must satisfy "
            "0 <= awarded <= maximum",
        )
        actual_weights[category_id] = row_maximum
    _require(
        actual_weights == EXPECTED_SCORE_CATEGORIES,
        "score categories must preserve weights 40 + 20 + 15 + 10 + 15",
    )
    awarded = sum(
        (_decimal(row.get("awarded"), "score.categories.awarded")
         for row in categories),
        Decimal("0"),
    )
    maximum = sum(
        (_decimal(row.get("maximum"), "score.categories.maximum")
         for row in categories),
        Decimal("0"),
    )
    _require(
        _decimal(score.get("total"), "score.total") == awarded,
        f"score.total must equal category sum {awarded}",
    )
    _require(
        _decimal(score.get("maximum"), "score.maximum") == maximum,
        f"score.maximum must equal category maximum sum {maximum}",
    )
    _require(maximum == Decimal("100"), "score.maximum must equal 100")


def _markdown_numbered_sections(text: str) -> list[str]:
    return re.findall(r"(?m)^## (\d+)\. ", text)


def validate_report_structure(text: str, location: str) -> None:
    numbered = _markdown_numbered_sections(text)
    _require(
        numbered == [str(number) for number in range(1, 11)],
        f"{location} must have exactly ten numbered sections",
    )
    short_index = text.find("## Краткое решение")
    first_section_index = text.find("## 1. ")
    _require(
        0 <= short_index < first_section_index,
        f"{location} must start with a short decision before section 1",
    )
    final_indexes = [
        index
        for heading in (
            "## Предлагаю внести правки",
            "## Предлагаю следующий шаг",
        )
        if (index := text.find(heading)) >= 0
    ]
    _require(final_indexes, f"{location} must contain a final action block")
    section_ten_index = text.find("## 10. ")
    _require(
        all(index > section_ten_index for index in final_indexes),
        f"{location} final action block must follow section 10",
    )
    _require(
        "### Реестр источников" in text,
        f"{location} must contain the source registry",
    )
    _require(
        "### Реестр обязательных согласований" in text,
        f"{location} must contain the approval registry",
    )


def validate_no_raw_user_enums(
    text: str,
    state_model: Mapping[str, Any],
    location: str,
) -> None:
    public_namespaces = {
        "input_status",
        "material_type",
        "claim_support",
        "conflict_type",
        "finding_severity",
        "finding_resolution",
        "gate_status",
        "owner_type",
        "content_status",
        "approval_status",
        "editorial_readiness",
        "criterion_state",
        "score_status",
        "check_status",
        "source_type",
        "language_issue_type",
        "foreign_word_class",
        "context_impact",
        "fix_status",
        "fix_eligibility",
        "fix_safety_class",
        "finding_category",
        "confidence_level",
        "claim_type",
        "source_access",
    }
    codes = sorted(
        {
            code
            for namespace in public_namespaces
            for code in _namespace_values(state_model, namespace)
        },
        key=len,
        reverse=True,
    )
    pattern = re.compile(r"\b(?:" + "|".join(map(re.escape, codes)) + r")\b")
    match = pattern.search(text)
    _require(
        match is None,
        f"{location} exposes raw user-facing enum {match.group(0)!r}"
        if match
        else "",
    )
    legacy_match = re.search(
        r"\b(?:HUMAN_GATE|SUPPORTED|PARTIALLY_SUPPORTED|UNSUPPORTED|"
        r"UNCONFIRMED|OWNER_DECISION_REQUIRED)\b",
        text,
    )
    _require(
        legacy_match is None,
        f"{location} exposes legacy enum {legacy_match.group(0)!r}"
        if legacy_match
        else "",
    )


def _parse_decimal_ru(value: str) -> Decimal:
    return Decimal(value.replace(",", "."))


def validate_control_example(text: str) -> None:
    validate_report_structure(text, "control example")
    _require(
        "### Расчёт по подкритериям" in text,
        "control example must contain reproducible subcriterion scoring",
    )
    detail = text.split("### Расчёт по подкритериям", 1)[1].split(
        "## 4. ",
        1,
    )[0]
    points: list[Decimal] = []
    for line in detail.splitlines():
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) != 6 or not re.fullmatch(r"\d+(?:,\d+)?", cells[4]):
            continue
        points.append(_parse_decimal_ru(cells[4]))
    _require(
        len(points) == 29,
        f"control example must score 29 subcriteria, got {len(points)}",
    )
    _require(
        sum(points, Decimal("0")) == Decimal("59.5"),
        "control example detailed score must equal 59.5",
    )
    _require(
        "59,5" in text and "60" in text and "округ" in text.lower(),
        "control example must explicitly reconcile 59.5 with rounded 60",
    )

    counter_patterns = {
        "blockers": r"(?mi)^-\s*блокеров:\s*(\d+);",
        "important": r"(?mi)^-\s*важных замечаний:\s*(\d+);",
        "suggestions": r"(?mi)^-\s*рекомендаций:\s*(\d+);",
        "open_gates": (
            r"(?mi)^-\s*открытых вопросов ответственным:\s*(\d+);"
        ),
        "safe_fixes": (
            r"(?mi)^-\s*правок, доступных для "
            r"CLI-предпросмотра:\s*(\d+)\.?"
        ),
    }
    short_counts: dict[str, int] = {}
    for key, pattern in counter_patterns.items():
        match = re.search(pattern, text)
        _require(match is not None, f"control example lacks {key} counter")
        short_counts[key] = int(match.group(1))

    finding_section = text.split("## 6. ", 1)[1].split("## 7. ", 1)[0]
    finding_matches = list(
        re.finditer(r"(?m)^####\s+(F-\d+)\b", finding_section)
    )
    finding_cards: list[str] = []
    for index, match in enumerate(finding_matches):
        end = (
            finding_matches[index + 1].start()
            if index + 1 < len(finding_matches)
            else len(finding_section)
        )
        finding_cards.append(finding_section[match.start() : end])
    gate_rows = [
        line
        for line in text.splitlines()
        if re.match(r"^\|\s*GATE-\d+\s*\|", line)
    ]
    deterministic_fix_section = text.split(
        "### Правки, которые можно внести после подтверждения",
        1,
    )[1].split(
        "### Редакторские предложения, требующие проверки смысла или данных",
        1,
    )[0]
    deterministic_fix_rows = [
        line
        for line in deterministic_fix_section.splitlines()
        if re.match(r"^\|\s*FIX-\d+\s*\|", line)
    ]
    full_counts = {
        "blockers": sum(
            "Серьёзность: Блокер." in card
            and "Состояние исправления: Открыто." in card
            for card in finding_cards
        ),
        "important": sum(
            "Серьёзность: Важное замечание." in card
            and "Состояние исправления: Открыто." in card
            for card in finding_cards
        ),
        "suggestions": sum(
            "Серьёзность: Рекомендация." in card
            and "Состояние исправления: Открыто." in card
            for card in finding_cards
        ),
        "open_gates": sum("Открыт" in row for row in gate_rows),
        "safe_fixes": len(deterministic_fix_rows),
    }
    _require(
        short_counts == full_counts,
        "control example counters disagree with full report: "
        f"short={short_counts}, full={full_counts}",
    )


def validate_platform_markers() -> None:
    roots = [
        ROOT / "README.md",
        ROOT / "SKILL.md",
        ROOT / "agents",
        ROOT / "references",
        ROOT / "templates",
        ROOT / "examples",
        ROOT / "evals",
    ]
    offenders: list[str] = []
    for root in roots:
        paths: Iterable[Path]
        if root.is_file():
            paths = [root]
        elif root.exists():
            paths = (
                path
                for path in root.rglob("*")
                if path.is_file()
                and path.suffix.lower() in {".md", ".json", ".yaml", ".yml"}
            )
        else:
            continue
        for path in paths:
            text = path.read_text(encoding="utf-8")
            if any(pattern.search(text) for pattern in PROHIBITED_PLATFORM_PATTERNS):
                offenders.append(str(path.relative_to(ROOT)))
    _require(
        not offenders,
        f"public files contain a prohibited platform marker: {offenders}",
    )


def validate_exception_policy() -> None:
    text = (
        ROOT / "references" / "publication-rules.md"
    ).read_text(encoding="utf-8")
    match = re.search(
        r"`exception_allowed_rule_ids:\s*\[([^\]]*)\]`",
        text,
    )
    _require(
        match is not None,
        "publication rules must declare exception_allowed_rule_ids",
    )
    rule_ids = {
        item.strip()
        for item in match.group(1).split(",")
        if item.strip()
    }
    _require(
        rule_ids == EXCEPTION_ALLOWED_RULE_IDS,
        "publication exception allowlist is inconsistent",
    )
    _require(
        re.search(
            r"Ни один блокер нельзя принять как\s+исключение",
            text,
        )
        is not None,
        "publication rules must forbid blocker exceptions",
    )


def _resolve_path(document: Any, path: str) -> tuple[Any, str | int]:
    parts = path.split(".")
    current = document
    for raw_part in parts[:-1]:
        part: str | int = int(raw_part) if raw_part.isdigit() else raw_part
        current = current[part]
    last = parts[-1]
    return current, int(last) if last.isdigit() else last


def apply_operations(document: Any, operations: Sequence[Mapping[str, Any]]) -> Any:
    mutated = copy.deepcopy(document)
    for operation in operations:
        op = operation.get("op")
        path = operation.get("path")
        _require_text(path, "negative operation path")
        parent, key = _resolve_path(mutated, path)
        if op == "set":
            parent[key] = copy.deepcopy(operation.get("value"))
        elif op == "append":
            target = parent[key]
            _require(
                isinstance(target, list),
                f"append target must be a list: {path}",
            )
            target.append(copy.deepcopy(operation.get("value")))
        elif op == "duplicate":
            value = copy.deepcopy(parent[key])
            _require(
                isinstance(parent, list),
                f"duplicate target must be a list item: {path}",
            )
            parent.append(value)
        elif op == "delete":
            del parent[key]
        else:
            raise ArtifactValidationError(f"unknown negative operation: {op}")
    return mutated


def validate_negative_case(
    case: Mapping[str, Any],
    *,
    state_model: Mapping[str, Any],
    readiness_matrix: Mapping[str, Any],
) -> None:
    target = case.get("target")
    if target == "audit":
        base = load_json(VALID_AUDIT_PATH)
        mutated = apply_operations(base, case.get("operations", []))
        validate_audit_fixture(mutated, state_model, readiness_matrix)
        return
    if target == "readiness_matrix":
        mutated = apply_operations(
            readiness_matrix,
            case.get("operations", []),
        )
        validate_readiness_matrix(mutated, state_model)
        return
    raise ArtifactValidationError(f"unknown negative target: {target}")


def validate_negative_catalog(
    cases: Sequence[Mapping[str, Any]],
    *,
    state_model: Mapping[str, Any],
    readiness_matrix: Mapping[str, Any],
) -> None:
    case_ids = [case.get("id") for case in cases]
    _require(
        len(case_ids) == len(set(case_ids)),
        "negative fixture IDs must be unique",
    )
    for case in cases:
        expected_error = case.get("expected_error")
        _require_text(expected_error, f"negative case {case.get('id')}")
        try:
            validate_negative_case(
                case,
                state_model=state_model,
                readiness_matrix=readiness_matrix,
            )
        except ArtifactValidationError as error:
            _require(
                expected_error in str(error),
                f"negative case {case.get('id')} raised unexpected error: "
                f"{error}",
            )
        else:
            raise ArtifactValidationError(
                f"negative case {case.get('id')} was accepted"
            )


def _negative_safe_fix_inputs(
    case: Mapping[str, Any],
) -> tuple[
    str,
    Mapping[str, object],
    tuple[safe_fix_runtime.SafeFix, ...],
]:
    fixture = load_json(SAFE_FIX_CASES_PATH)
    _require(
        isinstance(fixture, Mapping),
        "safe-fix-cases.json must contain an object",
    )
    source_text = fixture.get("source_text")
    findings = fixture.get("findings")
    records = fixture.get("fixes")
    _require_text(source_text, "safe-fix fixture source_text")
    _require(
        isinstance(findings, Mapping),
        "safe-fix fixture findings must contain an object",
    )
    runtime_findings = copy.deepcopy(dict(findings))
    finding_overrides = case.get("finding_overrides", {})
    _require(
        isinstance(finding_overrides, Mapping),
        f"safe-fix negative case {case.get('id')}.finding_overrides "
        "must be an object",
    )
    for finding_id, resolution in finding_overrides.items():
        valid_resolution = (
            isinstance(resolution, str) and bool(resolution)
        ) or (
            isinstance(resolution, Mapping)
            and isinstance(resolution.get("resolution"), str)
            and bool(resolution.get("resolution"))
        )
        _require(
            isinstance(finding_id, str)
            and bool(finding_id)
            and valid_resolution,
            f"safe-fix negative case {case.get('id')} has an invalid "
            "finding override",
        )
        runtime_findings[finding_id] = copy.deepcopy(resolution)
    _require(
        isinstance(records, list),
        "safe-fix fixture fixes must contain a list",
    )
    try:
        fixes = safe_fix_runtime.parse_fixes(records)
    except safe_fix_runtime.ValidationError as error:
        raise ArtifactValidationError(
            f"safe-fix fixture is invalid: {error}"
        ) from error

    fix_ids = case.get("fix_ids")
    _require(
        isinstance(fix_ids, list)
        and bool(fix_ids)
        and all(isinstance(fix_id, str) and fix_id for fix_id in fix_ids),
        f"safe-fix negative case {case.get('id')}.fix_ids must be a "
        "non-empty string list",
    )
    _require(
        len(fix_ids) == len(set(fix_ids)),
        f"safe-fix negative case {case.get('id')} has duplicate fix IDs",
    )
    fixes_by_id = {fix.id: fix for fix in fixes}
    unknown_ids = sorted(set(fix_ids) - set(fixes_by_id))
    _require(
        not unknown_ids,
        f"safe-fix negative case {case.get('id')} references unknown "
        f"fix IDs: {unknown_ids}",
    )
    return (
        source_text,
        runtime_findings,
        tuple(fixes_by_id[fix_id] for fix_id in fix_ids),
    )


def execute_negative_safe_fix_case(case: Mapping[str, Any]) -> None:
    """Run one deliberately invalid safe-fix flow and report its rejection."""

    _require(
        isinstance(case, Mapping),
        "safe-fix negative case must be an object",
    )
    case_id = case.get("id")
    scenario = case.get("scenario")
    _require_text(case_id, "safe-fix negative case id")
    _require(
        scenario in REQUIRED_NEGATIVE_SAFE_FIX_SCENARIOS,
        f"safe-fix negative case {case_id} has unknown scenario: {scenario}",
    )
    source_text, findings, fixes = _negative_safe_fix_inputs(case)
    source = safe_fix_runtime.SourceMaterial.from_text(source_text)
    machine = safe_fix_runtime.load_state_machine(SAFE_FIX_MACHINE_PATH)
    prefix = f"safe-fix negative case {case_id}"

    if scenario == "APPLY_WITHOUT_PREVIEW":
        try:
            safe_fix_runtime.apply_fixes(
                source,
                fixes,
                findings,
                machine,
                protected_spans=[],
            )
        except safe_fix_runtime.ValidationError as error:
            raise ArtifactValidationError(f"{prefix}: {error}") from error
        raise ArtifactValidationError(f"{prefix} was accepted")

    try:
        if scenario == "STALE_SOURCE":
            _require(
                len(fixes) == 1,
                f"{prefix} must select exactly one fix",
            )
            source_suffix = case.get("source_suffix")
            _require(
                isinstance(source_suffix, str) and bool(source_suffix),
                f"{prefix}.source_suffix must be a non-empty string",
            )
            previews = safe_fix_runtime.preview_fixes(
                source,
                fixes,
                findings,
                machine,
                protected_spans=[],
            )
            approvals = safe_fix_runtime.approve_fixes(
                previews,
                machine,
                [receipt.fix.id for receipt in previews],
                semantic_confirmed_fix_ids=[
                    receipt.fix.id
                    for receipt in previews
                    if receipt.fix.safety_class
                    in SEMANTIC_CONFIRMATION_SAFETY_CLASSES
                ],
            )
            result = safe_fix_runtime.apply_fixes(
                safe_fix_runtime.SourceMaterial.from_text(
                    source_text + source_suffix
                ),
                approvals,
                findings,
                machine,
                protected_spans=[],
            )
        else:
            _require(
                len(fixes) >= 2,
                f"{prefix} must select at least two fixes",
            )
            approved_receipts: list[safe_fix_runtime.ResolvedFix] = []
            for fix in fixes:
                previews = safe_fix_runtime.preview_fixes(
                    source,
                    [fix],
                    findings,
                    machine,
                    protected_spans=[],
                )
                approved_receipts.extend(
                    safe_fix_runtime.approve_fixes(
                        previews,
                        machine,
                        [preview.fix.id for preview in previews],
                        semantic_confirmed_fix_ids=[
                            preview.fix.id
                            for preview in previews
                            if preview.fix.safety_class
                            in SEMANTIC_CONFIRMATION_SAFETY_CLASSES
                        ],
                    )
                )
            approvals = tuple(approved_receipts)
            result = safe_fix_runtime.apply_fixes(
                source,
                approvals,
                findings,
                machine,
                protected_spans=[],
            )
    except safe_fix_runtime.ValidationError as error:
        raise ArtifactValidationError(f"{prefix}: {error}") from error

    expected_status = case.get("expected_terminal_status")
    _require_text(expected_status, f"{prefix}.expected_terminal_status")
    actual_statuses = [outcome.fix.status for outcome in result.outcomes]
    if actual_statuses and all(
        status == expected_status for status in actual_statuses
    ):
        raise ArtifactValidationError(
            f"{prefix}: terminal status {expected_status}"
        )
    raise ArtifactValidationError(
        f"{prefix} expected terminal status {expected_status}, "
        f"got {actual_statuses}"
    )


def validate_negative_safe_fix_catalog(
    cases: Sequence[Mapping[str, Any]],
) -> None:
    _require(
        isinstance(cases, list),
        "negative-safe-fix-cases.json must contain a list",
    )
    case_ids = [case.get("id") for case in cases]
    _require(
        all(isinstance(case_id, str) and case_id for case_id in case_ids),
        "safe-fix negative fixture IDs must be non-empty strings",
    )
    _require(
        len(case_ids) == len(set(case_ids)),
        "safe-fix negative fixture IDs must be unique",
    )
    scenarios = [case.get("scenario") for case in cases]
    _require(
        len(scenarios) == len(set(scenarios)),
        "safe-fix negative scenarios must be unique",
    )
    _require(
        set(scenarios) == REQUIRED_NEGATIVE_SAFE_FIX_SCENARIOS,
        "safe-fix negative catalog must cover apply without preview, "
        "stale source and overlapping fixes exactly once",
    )
    for case in cases:
        expected_error = case.get("expected_error")
        _require_text(
            expected_error,
            f"safe-fix negative case {case.get('id')}.expected_error",
        )
        try:
            execute_negative_safe_fix_case(case)
        except ArtifactValidationError as error:
            _require(
                expected_error in str(error),
                f"safe-fix negative case {case.get('id')} raised "
                f"unexpected error: {error}",
            )
        else:
            raise ArtifactValidationError(
                f"safe-fix negative case {case.get('id')} was accepted"
            )


def validate_repository() -> None:
    state_model = load_json(STATE_MODEL_PATH)
    readiness_matrix = load_json(READINESS_MATRIX_PATH)
    safe_fix_machine = load_json(SAFE_FIX_MACHINE_PATH)
    validate_state_model(state_model)
    validate_readiness_matrix(readiness_matrix, state_model)
    validate_safe_fix_machine(safe_fix_machine, state_model)

    template = REPORT_TEMPLATE_PATH.read_text(encoding="utf-8")
    example = CONTROL_EXAMPLE_PATH.read_text(encoding="utf-8")
    validate_report_structure(template, "report template")
    validate_no_raw_user_enums(template, state_model, "report template")
    validate_control_example(example)
    validate_no_raw_user_enums(example, state_model, "control example")
    validate_platform_markers()
    validate_exception_policy()

    valid_audit = load_json(VALID_AUDIT_PATH)
    validate_audit_fixture(valid_audit, state_model, readiness_matrix)
    negative_cases = load_json(NEGATIVE_CASES_PATH)
    _require(
        isinstance(negative_cases, list),
        "negative-artifact-cases.json must contain a list",
    )
    validate_negative_catalog(
        negative_cases,
        state_model=state_model,
        readiness_matrix=readiness_matrix,
    )
    negative_safe_fix_cases = load_json(NEGATIVE_SAFE_FIX_CASES_PATH)
    validate_negative_safe_fix_catalog(negative_safe_fix_cases)


def _parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    negative_group = parser.add_mutually_exclusive_group()
    negative_group.add_argument(
        "--negative-case",
        help=(
            "Expand and validate one deliberately invalid fixture. "
            "A correct rejection exits with status 1."
        ),
    )
    negative_group.add_argument(
        "--negative-safe-fix-case",
        help=(
            "Execute one deliberately invalid safe-fix flow. "
            "A correct rejection exits with status 1."
        ),
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv if argv is not None else sys.argv[1:])
    try:
        state_model = load_json(STATE_MODEL_PATH)
        readiness_matrix = load_json(READINESS_MATRIX_PATH)
        if args.negative_case:
            cases = load_json(NEGATIVE_CASES_PATH)
            case = next(
                (
                    item
                    for item in cases
                    if item.get("id") == args.negative_case
                ),
                None,
            )
            _require(
                case is not None,
                f"unknown negative case: {args.negative_case}",
            )
            validate_negative_case(
                case,
                state_model=state_model,
                readiness_matrix=readiness_matrix,
            )
        elif args.negative_safe_fix_case:
            cases = load_json(NEGATIVE_SAFE_FIX_CASES_PATH)
            _require(
                isinstance(cases, list),
                "negative-safe-fix-cases.json must contain a list",
            )
            case = next(
                (
                    item
                    for item in cases
                    if item.get("id") == args.negative_safe_fix_case
                ),
                None,
            )
            _require(
                case is not None,
                "unknown negative safe-fix case: "
                f"{args.negative_safe_fix_case}",
            )
            execute_negative_safe_fix_case(case)
        else:
            validate_repository()
    except ArtifactValidationError as error:
        print(f"validation failed: {error}", file=sys.stderr)
        return 1
    print("repository artifacts are valid")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
