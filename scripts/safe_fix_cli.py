#!/usr/bin/env python3
"""JSON runtime for deterministic safe-fix preview and application."""

from __future__ import annotations

import argparse
import difflib
import inspect
import json
import math
import re
import sys
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import MISSING, asdict, fields, replace
from pathlib import Path

from safe_fix_engine import (
    ApplyResult,
    DisplayContext,
    LimitExceededError,
    LocationCandidate,
    MAX_DIFF_MATRIX_CELLS,
    MAX_FINDINGS,
    MAX_FIXES,
    MAX_JSON_BYTES,
    MAX_PROTECTED_SPANS,
    MAX_RECEIPTS,
    MAX_RENDER_WORK_CODE_POINTS,
    ParagraphLocator,
    ProtectedSpan,
    ResolvedClaimSpan,
    ResolvedFix,
    SafeFix,
    SourceMaterial,
    ValidationError,
    apply_fixes,
    approve_fixes,
    calculate_source_version,
    load_state_machine,
    locate_candidates,
    paragraph_spans,
    parse_fixes,
    preview_fixes,
)
from safe_fix_session import (
    RuntimeSessionError,
    RuntimeSessionStore,
    SessionArtifactError,
)


SCHEMA_VERSION = "1.2.0"
SKILL_RELEASE = "1.2.0"
SUPPORTED_INPUT_TYPE = "TEXT"
SUPPORTED_EXTRACTION_BASIS = "USER_TEXT"
INDEX_UNIT = "UNICODE_CODE_POINT"
RUNTIME_SESSION_ID_FIELD = "runtime_session_id"
RENDER_FORMAT = "ASCII_ESCAPED_JSON_V1"

EXPLICIT_PROTECTION_KINDS = frozenset(
    {
        "BRAND",
        "COMPANY",
        "PARTICIPANT",
        "DIRECT_QUOTE",
        "CONFIRMED_QUANTITY",
        "CODE_OR_IDENTIFIER",
    }
)

_BIDI_CONTROL_CODE_POINTS = frozenset(
    {
        0x061C,
        0x200E,
        0x200F,
        *range(0x202A, 0x202F),
        *range(0x2066, 0x206A),
    }
)
_ZERO_WIDTH_CODE_POINTS = frozenset(
    {0x180E, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF}
)
_NBSP_CODE_POINTS = frozenset({0x00A0, 0x202F})


class CliError(ValueError):
    """A user-facing CLI contract error."""

    code = "INVALID_INPUT"


class InvalidJsonError(CliError):
    """Raised when the input is not one valid JSON object."""

    code = "INVALID_JSON"


class UnsupportedInputTypeError(CliError):
    """Raised when no canonical source extractor exists for an input type."""

    code = "UNSUPPORTED_INPUT_TYPE"


def _canonicalize_text(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _paragraphs(text: str) -> list[dict[str, object]]:
    """Return the engine-compatible paragraph blocks for canonical LF text."""
    return [
        {
            "id": f"paragraph-{index}",
            "start": start,
            "end": end,
            "text": text[start:end],
        }
        for index, (start, end) in enumerate(paragraph_spans(text), start=1)
    ]


def _require_object(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise CliError(f"{label} must be a JSON object")
    return value


def _require_fields(
    record: Mapping[str, object],
    *,
    allowed: set[str],
    required: set[str],
    label: str,
) -> None:
    unknown = set(record) - allowed
    missing = required - set(record)
    if unknown:
        joined = ", ".join(sorted(unknown))
        raise CliError(f"{label} has unknown fields: {joined}")
    if missing:
        joined = ", ".join(sorted(missing))
        raise CliError(f"{label} is missing required fields: {joined}")


def _require_string(record: Mapping[str, object], key: str) -> str:
    value = record.get(key)
    if not isinstance(value, str):
        raise CliError(f"{key} must be a string")
    return value


def _string_list(
    value: object,
    label: str,
    *,
    required: bool = False,
) -> list[str] | None:
    if value is None and not required:
        return None
    if not isinstance(value, list) or any(
        not isinstance(item, str) for item in value
    ):
        raise CliError(f"{label} must be an array of strings")
    if len(value) > MAX_RECEIPTS:
        raise LimitExceededError(
            label,
            MAX_RECEIPTS,
            len(value),
            "fix_ids",
        )
    if len(value) != len(set(value)):
        raise CliError(f"{label} must not contain duplicates")
    return list(value)


def _runtime_session_id(payload: Mapping[str, object]) -> str | None:
    value = payload.get(RUNTIME_SESSION_ID_FIELD)
    if value is None:
        return None
    if not isinstance(value, str):
        raise CliError("runtime_session_id must be a string")
    return value


def _session_store() -> RuntimeSessionStore:
    return RuntimeSessionStore(SCHEMA_VERSION)


def _parse_protected_spans(
    value: object,
    text: str,
) -> tuple[ProtectedSpan, ...]:
    if not isinstance(value, list):
        raise CliError("protected_spans must be an array")
    if len(value) > MAX_PROTECTED_SPANS:
        raise LimitExceededError(
            "protected_spans",
            MAX_PROTECTED_SPANS,
            len(value),
            "spans",
        )

    spans: list[ProtectedSpan] = []
    for index, raw_span in enumerate(value):
        span = _require_object(raw_span, f"protected_spans[{index}]")
        if set(span) != {"start", "end", "kind"}:
            raise CliError(
                f"protected_spans[{index}] must contain only start, end and kind"
            )
        start = span["start"]
        end = span["end"]
        kind = span["kind"]
        if (
            isinstance(start, bool)
            or isinstance(end, bool)
            or not isinstance(start, int)
            or not isinstance(end, int)
        ):
            raise CliError(
                f"protected_spans[{index}] bounds must be integers"
            )
        if start < 0 or end <= start or end > len(text):
            raise CliError(f"protected_spans[{index}] is outside the text")
        if not isinstance(kind, str) or not kind.strip():
            raise CliError(
                f"protected_spans[{index}].kind must be a non-empty string"
            )
        spans.append(ProtectedSpan(start=start, end=end, kind=kind))

    unique = {(span.start, span.end, span.kind): span for span in spans}
    return tuple(unique[key] for key in sorted(unique))


def _snapshot(
    text: str,
    protected_spans: Sequence[ProtectedSpan],
    *,
    protection_reviewed: bool,
) -> dict[str, object]:
    source = SourceMaterial.from_text(text)
    return {
        "schema_version": SCHEMA_VERSION,
        "input_type": source.input_type,
        "extraction_basis": source.extraction_basis,
        "index_unit": INDEX_UNIT,
        "source_version": calculate_source_version(source),
        "text": text,
        "paragraphs": _paragraphs(text),
        "protected_spans": [asdict(span) for span in protected_spans],
        "protection_reviewed": protection_reviewed,
    }


def _source_from_snapshot(
    value: object,
) -> tuple[SourceMaterial, tuple[ProtectedSpan, ...], dict[str, object]]:
    record = _require_object(value, "source_snapshot")
    snapshot_fields = {
        "schema_version",
        "input_type",
        "extraction_basis",
        "index_unit",
        "source_version",
        "text",
        "paragraphs",
        "protected_spans",
        "protection_reviewed",
    }
    _require_fields(
        record,
        allowed=snapshot_fields,
        required=snapshot_fields,
        label="source_snapshot",
    )
    schema_version = _require_string(record, "schema_version")
    if schema_version != SCHEMA_VERSION:
        raise CliError(
            f"source_snapshot.schema_version must be {SCHEMA_VERSION}"
        )

    input_type = _require_string(record, "input_type")
    if input_type != SUPPORTED_INPUT_TYPE:
        raise UnsupportedInputTypeError(
            f"{input_type} is unsupported in v{SCHEMA_VERSION}; "
            "only TEXT has a canonical extractor"
        )
    extraction_basis = _require_string(record, "extraction_basis")
    if extraction_basis != SUPPORTED_EXTRACTION_BASIS:
        raise CliError(
            "TEXT source_snapshot.extraction_basis must be USER_TEXT"
        )
    if _require_string(record, "index_unit") != INDEX_UNIT:
        raise CliError(f"source_snapshot.index_unit must be {INDEX_UNIT}")

    text = _require_string(record, "text")
    if "\r" in text:
        raise CliError("source_snapshot.text must use LF line endings")
    protected_spans = _parse_protected_spans(
        record.get("protected_spans"),
        text,
    )
    protection_reviewed = record.get("protection_reviewed")
    if not isinstance(protection_reviewed, bool):
        raise CliError(
            "source_snapshot.protection_reviewed must be a boolean"
        )
    expected = _snapshot(
        text,
        protected_spans,
        protection_reviewed=protection_reviewed,
    )
    for key, expected_value in expected.items():
        if record.get(key) != expected_value:
            raise CliError(f"source_snapshot.{key} is not canonical")

    return SourceMaterial.from_text(text), protected_spans, expected


def _require_protection_reviewed(snapshot: Mapping[str, object]) -> None:
    if snapshot.get("protection_reviewed") is not True:
        raise CliError(
            "source_snapshot protection review is incomplete; run protect "
            "and obtain a new preview"
        )


def _parse_protection_annotations(
    value: object,
) -> tuple[tuple[ParagraphLocator, str, str, str], ...]:
    if not isinstance(value, list):
        raise CliError("annotations must be an array")
    if len(value) > MAX_PROTECTED_SPANS:
        raise LimitExceededError(
            "protect.annotations",
            MAX_PROTECTED_SPANS,
            len(value),
            "annotations",
        )

    annotations: list[tuple[ParagraphLocator, str, str, str]] = []
    expected_fields = {
        "locator",
        "locate_candidate_id",
        "locate_binding_digest",
        "kind",
    }
    for index, raw_annotation in enumerate(value):
        label = f"annotations[{index}]"
        annotation = _require_object(raw_annotation, label)
        _require_fields(
            annotation,
            allowed=expected_fields,
            required=expected_fields,
            label=label,
        )
        locator_record = _require_object(
            annotation.get("locator"),
            f"{label}.locator",
        )
        _reject_unknown_fields(
            locator_record,
            ParagraphLocator,
            f"{label}.locator",
        )
        locator = ParagraphLocator.from_mapping(locator_record)
        candidate_id = _require_string(annotation, "locate_candidate_id")
        binding_digest = _require_string(
            annotation,
            "locate_binding_digest",
        )
        kind = _require_string(annotation, "kind")
        if kind not in EXPLICIT_PROTECTION_KINDS:
            allowed_kinds = ", ".join(sorted(EXPLICIT_PROTECTION_KINDS))
            raise CliError(
                f"{label}.kind must be one of: {allowed_kinds}"
            )
        annotations.append(
            (locator, candidate_id, binding_digest, kind)
        )
    return tuple(annotations)


def _protection_span_from_candidate(
    source: SourceMaterial,
    locator: ParagraphLocator,
    candidate_id: str,
    binding_digest: str,
    kind: str,
    candidate_cache: dict[str, tuple[LocationCandidate, ...]],
) -> ProtectedSpan:
    candidates = candidate_cache.get(locator.exact)
    if candidates is None:
        candidates = tuple(locate_candidates(source, locator.exact))
        candidate_cache[locator.exact] = candidates

    matching = [
        candidate
        for candidate in candidates
        if candidate.candidate_id == candidate_id
    ]
    if len(matching) != 1:
        raise CliError(
            "protect annotation must reuse one candidate produced by locate"
        )
    candidate = matching[0]
    if (
        candidate.locator != locator
        or candidate.binding_digest != binding_digest
    ):
        raise CliError("protect locate candidate binding does not match")

    paragraphs = paragraph_spans(source.text)
    paragraph_start, paragraph_end = paragraphs[locator.paragraph - 1]
    paragraph_text = source.text[paragraph_start:paragraph_end]
    search_start = 0
    relative_start = -1
    for _ in range(locator.occurrence):
        relative_start = paragraph_text.find(locator.exact, search_start)
        if relative_start < 0:
            raise CliError("protect locator no longer resolves")
        search_start = relative_start + 1
    start = paragraph_start + relative_start
    return ProtectedSpan(
        start=start,
        end=start + len(locator.exact),
        kind=kind,
    )


def _parse_findings(value: object) -> dict[str, object]:
    findings = _require_object(value, "findings")
    if len(findings) > MAX_FINDINGS:
        raise LimitExceededError(
            "findings",
            MAX_FINDINGS,
            len(findings),
            "findings",
        )
    if any(not isinstance(key, str) for key in findings):
        raise CliError("findings keys must be strings")
    for finding_id, finding in findings.items():
        if not isinstance(finding, Mapping):
            continue
        claim_span = finding.get("claim_span")
        if claim_span is None:
            continue
        span_record = _require_object(
            claim_span,
            f"findings.{finding_id}.claim_span",
        )
        unknown_span_fields = set(span_record) - {"scope", "locator"}
        if unknown_span_fields:
            joined = ", ".join(sorted(unknown_span_fields))
            raise CliError(
                f"findings.{finding_id}.claim_span has unknown fields: "
                f"{joined}"
            )
        locator = _require_object(
            span_record.get("locator"),
            f"findings.{finding_id}.claim_span.locator",
        )
        _reject_unknown_fields(
            locator,
            ParagraphLocator,
            f"findings.{finding_id}.claim_span.locator",
        )
    return dict(findings)


def _reject_unknown_fields(
    record: Mapping[str, object],
    dataclass_type: type[object],
    label: str,
) -> None:
    known = {field.name for field in fields(dataclass_type)}
    unknown = set(record) - known
    if unknown:
        joined = ", ".join(sorted(unknown))
        raise CliError(f"{label} has unknown fields: {joined}")


def _validate_fix_record(record: Mapping[str, object], label: str) -> None:
    _reject_unknown_fields(record, SafeFix, label)
    locator = record.get("locator")
    if not isinstance(locator, Mapping):
        raise CliError(f"{label}.locator must be an object from locate")
    _reject_unknown_fields(locator, ParagraphLocator, f"{label}.locator")


def _parse_fix_records(value: object) -> tuple[SafeFix, ...]:
    if not isinstance(value, list):
        raise CliError("fixes must be an array")
    if len(value) > MAX_FIXES:
        raise LimitExceededError(
            "fixes",
            MAX_FIXES,
            len(value),
            "fixes",
        )
    records = [
        _require_object(item, f"fixes[{index}]")
        for index, item in enumerate(value)
    ]
    for index, record in enumerate(records):
        _validate_fix_record(record, f"fixes[{index}]")
    return parse_fixes(records)


def _claim_span_from_mapping(value: object) -> ResolvedClaimSpan | None:
    if value is None:
        return None
    record = _require_object(value, "receipt.claim_span")
    _reject_unknown_fields(record, ResolvedClaimSpan, "receipt.claim_span")
    scope = record.get("scope")
    start = record.get("start")
    end = record.get("end")
    text_digest = record.get("text_digest")
    if not isinstance(scope, str) or not scope:
        raise CliError("receipt.claim_span.scope must be a non-empty string")
    if (
        isinstance(start, bool)
        or isinstance(end, bool)
        or not isinstance(start, int)
        or not isinstance(end, int)
    ):
        raise CliError("receipt.claim_span bounds must be integers")
    if not isinstance(text_digest, str):
        raise CliError("receipt.claim_span.text_digest must be a string")
    try:
        return ResolvedClaimSpan(**dict(record))
    except TypeError as exc:
        raise CliError(f"invalid receipt.claim_span: {exc}") from exc


def _display_context_from_mapping(value: object) -> DisplayContext | None:
    if value is None:
        return None
    record = _require_object(value, "receipt.display_context")
    _reject_unknown_fields(record, DisplayContext, "receipt.display_context")
    for field_name in (
        "candidate_id",
        "paragraph_lead",
        "context_before",
        "exact",
        "context_after",
    ):
        if not isinstance(record.get(field_name), str):
            raise CliError(
                f"receipt.display_context.{field_name} must be a string"
            )
    try:
        return DisplayContext(**dict(record))
    except TypeError as exc:
        raise CliError(f"invalid receipt.display_context: {exc}") from exc


def _receipt_from_mapping(value: object, label: str) -> ResolvedFix:
    record = _require_object(value, label)
    receipt_fields = tuple(fields(ResolvedFix))
    _reject_unknown_fields(record, ResolvedFix, label)

    kwargs: dict[str, object] = {}
    for field in receipt_fields:
        if field.name not in record:
            if field.default is MISSING and field.default_factory is MISSING:
                raise CliError(f"{label}.{field.name} is required")
            continue
        raw_value = record[field.name]
        if field.name == "fix":
            fix_record = _require_object(raw_value, f"{label}.fix")
            _validate_fix_record(fix_record, f"{label}.fix")
            kwargs[field.name] = SafeFix.from_mapping(fix_record)
        elif field.name == "claim_span":
            kwargs[field.name] = _claim_span_from_mapping(raw_value)
        elif field.name == "display_context":
            kwargs[field.name] = _display_context_from_mapping(raw_value)
        else:
            kwargs[field.name] = raw_value

    start = kwargs.get("start")
    end = kwargs.get("end")
    if (
        isinstance(start, bool)
        or isinstance(end, bool)
        or not isinstance(start, int)
        or not isinstance(end, int)
    ):
        raise CliError(f"{label} bounds must be integers")
    for digest_field in (
        "payload_digest",
        "protected_manifest_digest",
        "source_contract_digest",
    ):
        if not isinstance(kwargs.get(digest_field), str):
            raise CliError(f"{label}.{digest_field} must be a string")
    if not isinstance(kwargs.get("semantic_confirmed"), bool):
        raise CliError(f"{label}.semantic_confirmed must be a boolean")

    try:
        return ResolvedFix(**kwargs)
    except TypeError as exc:
        raise CliError(f"invalid {label}: {exc}") from exc


def _parse_receipts(value: object, label: str) -> tuple[ResolvedFix, ...]:
    if not isinstance(value, list):
        raise CliError(f"{label} must be an array")
    if len(value) > MAX_RECEIPTS:
        raise LimitExceededError(
            label,
            MAX_RECEIPTS,
            len(value),
            "receipts",
        )
    return tuple(
        _receipt_from_mapping(item, f"{label}[{index}]")
        for index, item in enumerate(value)
    )


def _unicode_flags(character: str) -> list[str]:
    code_point = ord(character)
    category = unicodedata.category(character)
    flags: list[str] = []
    if code_point in _BIDI_CONTROL_CODE_POINTS:
        flags.append("BIDI_CONTROL")
    if code_point in _ZERO_WIDTH_CODE_POINTS:
        flags.append("ZERO_WIDTH")
    if code_point in _NBSP_CODE_POINTS:
        flags.append("NBSP")
    if category in {"Cc", "Cf"}:
        flags.append("CONTROL")
    if unicodedata.combining(character) or category.startswith("M"):
        flags.append("COMBINING")
    return flags


def _escaped_code_point(character: str) -> str:
    code_point = ord(character)
    if code_point <= 0xFFFF:
        return f"\\u{code_point:04X}"
    return f"\\U{code_point:08X}"


def _display_escaped(value: str) -> str:
    """Keep Russian/ASCII words readable and escape every structural glyph."""
    rendered: list[str] = []
    for character in value:
        code_point = ord(character)
        is_ascii_alphanumeric = (
            "0" <= character <= "9"
            or "A" <= character <= "Z"
            or "a" <= character <= "z"
        )
        is_cyrillic_letter = (
            unicodedata.category(character).startswith("L")
            and (
                0x0400 <= code_point <= 0x052F
                or 0x2DE0 <= code_point <= 0x2DFF
                or 0xA640 <= code_point <= 0xA69F
            )
        )
        if is_ascii_alphanumeric or is_cyrillic_letter:
            rendered.append(character)
        else:
            rendered.append(_escaped_code_point(character))
    return "".join(rendered)


def _code_point_record(character: str, index: int) -> dict[str, object]:
    code_point = ord(character)
    return {
        "index": index,
        "code_point": f"U+{code_point:04X}",
        "name": unicodedata.name(character, "UNNAMED"),
        "flags": _unicode_flags(character),
    }


def _safe_fragment(value: str) -> dict[str, object]:
    return {
        "display_escaped": _display_escaped(value),
        "ascii_escaped": "".join(
            _escaped_code_point(character) for character in value
        ),
        "code_point_length": len(value),
        "flagged_code_points": [
            _code_point_record(character, index)
            for index, character in enumerate(value)
            if _unicode_flags(character)
        ],
    }


def _changed_code_points(
    before: str,
    after: str,
) -> list[dict[str, object]]:
    prefix = 0
    shared_length = min(len(before), len(after))
    while prefix < shared_length and before[prefix] == after[prefix]:
        prefix += 1

    suffix = 0
    remaining_before = len(before) - prefix
    remaining_after = len(after) - prefix
    while (
        suffix < remaining_before
        and suffix < remaining_after
        and before[len(before) - suffix - 1]
        == after[len(after) - suffix - 1]
    ):
        suffix += 1

    before_end = len(before) - suffix
    after_end = len(after) - suffix
    before_middle = before[prefix:before_end]
    after_middle = after[prefix:after_end]
    if not before_middle and not after_middle:
        return []

    # SequenceMatcher has quadratic worst cases.  Keep its useful fine-grained
    # output only for a small, explicitly bounded middle region; larger edits
    # are represented as one exact replacement range.
    if len(before_middle) * len(after_middle) > MAX_DIFF_MATRIX_CELLS:
        operation = (
            "INSERT"
            if not before_middle
            else "DELETE"
            if not after_middle
            else "REPLACE"
        )
        return [
            {
                "operation": operation,
                "before_range": [prefix, before_end],
                "after_range": [prefix, after_end],
                "before_code_points": [
                    _code_point_record(before[index], index)
                    for index in range(prefix, before_end)
                ],
                "after_code_points": [
                    _code_point_record(after[index], index)
                    for index in range(prefix, after_end)
                ],
            }
        ]

    matcher = difflib.SequenceMatcher(
        a=before_middle,
        b=after_middle,
        autojunk=False,
    )
    changes: list[dict[str, object]] = []
    for operation, before_start, before_end, after_start, after_end in (
        matcher.get_opcodes()
    ):
        if operation == "equal":
            continue
        absolute_before_start = prefix + before_start
        absolute_before_end = prefix + before_end
        absolute_after_start = prefix + after_start
        absolute_after_end = prefix + after_end
        changes.append(
            {
                "operation": operation.upper(),
                "before_range": [absolute_before_start, absolute_before_end],
                "after_range": [absolute_after_start, absolute_after_end],
                "before_code_points": [
                    _code_point_record(before[index], index)
                    for index in range(
                        absolute_before_start,
                        absolute_before_end,
                    )
                ],
                "after_code_points": [
                    _code_point_record(after[index], index)
                    for index in range(
                        absolute_after_start,
                        absolute_after_end,
                    )
                ],
            }
        )
    return changes


def _render_work_size(receipts: Sequence[ResolvedFix]) -> int:
    total = 0
    for receipt in receipts:
        context = receipt.display_context
        if context is None:
            raise CliError(
                f"{receipt.fix.id} preview display context is missing"
            )
        total += sum(
            len(value)
            for value in (
                receipt.fix.before,
                receipt.fix.after,
                context.paragraph_lead,
                context.context_before,
                context.exact,
                context.context_after,
            )
        )
        if total > MAX_RENDER_WORK_CODE_POINTS:
            raise LimitExceededError(
                "render-preview.work_code_points",
                MAX_RENDER_WORK_CODE_POINTS,
                total,
                "code_points",
            )
    return total


def _safe_preview_card(receipt: ResolvedFix) -> dict[str, object]:
    context = receipt.display_context
    if context is None:
        raise CliError(
            f"{receipt.fix.id} preview display context is missing"
        )
    return {
        "fix_id": receipt.fix.id,
        "finding_id": receipt.fix.finding_id,
        "safety_class": receipt.fix.safety_class,
        "eligibility": receipt.fix.eligibility,
        "location": {
            "candidate_id": context.candidate_id,
            "locate_binding_digest": receipt.fix.locate_binding_digest,
            "paragraph_lead": _safe_fragment(context.paragraph_lead),
            "context_before": _safe_fragment(context.context_before),
            "exact": _safe_fragment(context.exact),
            "context_after": _safe_fragment(context.context_after),
        },
        "before": _safe_fragment(receipt.fix.before),
        "after": _safe_fragment(receipt.fix.after),
        "preview_payload_digest": receipt.payload_digest,
        "changed_code_points": _changed_code_points(
            receipt.fix.before,
            receipt.fix.after,
        ),
    }


def _select_preview_receipts(
    previews: Sequence[ResolvedFix],
    selected_fix_ids: Sequence[str],
) -> tuple[ResolvedFix, ...]:
    indexed: dict[str, ResolvedFix] = {}
    for preview in previews:
        fix_id = preview.fix.id
        if fix_id in indexed:
            raise CliError(f"duplicate preview FIX ID: {fix_id}")
        indexed[fix_id] = preview
    selected: list[ResolvedFix] = []
    for fix_id in selected_fix_ids:
        try:
            selected.append(indexed[fix_id])
        except KeyError as exc:
            raise CliError(f"unknown selected FIX ID: {fix_id}") from exc
    return tuple(selected)


def _validate_preview_receipts_against_source(
    source: SourceMaterial,
    protected_spans: Sequence[ProtectedSpan],
    findings: Mapping[str, object],
    previews: Sequence[ResolvedFix],
) -> None:
    proposed_fixes = tuple(
        replace(preview.fix, status="PROPOSED") for preview in previews
    )
    regenerated = preview_fixes(
        source,
        proposed_fixes,
        findings,
        load_state_machine(),
        protected_spans=protected_spans,
    )
    if [asdict(item) for item in regenerated] != [
        asdict(item) for item in previews
    ]:
        raise CliError("preview receipts do not match the canonical source")


def _command_session_init(payload: Mapping[str, object]) -> dict[str, object]:
    _require_fields(
        payload,
        allowed=set(),
        required=set(),
        label="session-init input",
    )
    return _session_store().init()


def _command_session_status(payload: Mapping[str, object]) -> dict[str, object]:
    _require_fields(
        payload,
        allowed={RUNTIME_SESSION_ID_FIELD},
        required={RUNTIME_SESSION_ID_FIELD},
        label="session-status input",
    )
    session_id = _require_string(payload, RUNTIME_SESSION_ID_FIELD)
    return _session_store().status(session_id)


def _command_session_cleanup(payload: Mapping[str, object]) -> dict[str, object]:
    _require_fields(
        payload,
        allowed={RUNTIME_SESSION_ID_FIELD},
        required={RUNTIME_SESSION_ID_FIELD},
        label="session-cleanup input",
    )
    session_id = _require_string(payload, RUNTIME_SESSION_ID_FIELD)
    return _session_store().cleanup(session_id)


def _command_snapshot(payload: Mapping[str, object]) -> dict[str, object]:
    _require_fields(
        payload,
        allowed={
            "input_type",
            "text",
            "extraction_basis",
            RUNTIME_SESSION_ID_FIELD,
        },
        required={"input_type", "text"},
        label="snapshot input",
    )
    session_id = _runtime_session_id(payload)
    store = _session_store() if session_id is not None else None
    if store is not None:
        store.require_status(session_id, "ACTIVE")
    input_type = _require_string(payload, "input_type")
    if input_type != SUPPORTED_INPUT_TYPE:
        raise UnsupportedInputTypeError(
            f"{input_type} is unsupported in v{SCHEMA_VERSION}; "
            "only TEXT has a canonical extractor"
        )
    extraction_basis = payload.get("extraction_basis")
    if (
        extraction_basis is not None
        and extraction_basis != SUPPORTED_EXTRACTION_BASIS
    ):
        raise CliError("TEXT extraction_basis must be USER_TEXT")

    raw_text = _require_string(payload, "text")
    text = _canonicalize_text(raw_text)
    result = _snapshot(
        text,
        (),
        protection_reviewed=False,
    )
    if store is not None:
        store.record_artifact(
            session_id,
            "source_snapshot",
            result,
            expected_status="ACTIVE",
            next_status="ACTIVE",
        )
    return result


def _command_protect(payload: Mapping[str, object]) -> dict[str, object]:
    allowed_fields = {
        "source_snapshot",
        "annotations",
        RUNTIME_SESSION_ID_FIELD,
    }
    _require_fields(
        payload,
        allowed=allowed_fields,
        required={"annotations"},
        label="protect input",
    )
    session_id = _runtime_session_id(payload)
    store = _session_store() if session_id is not None else None
    if store is not None:
        store.require_status(session_id, "ACTIVE")
        bound_snapshot = store.read_artifact(
            session_id,
            "source_snapshot",
        )
        supplied_snapshot = payload.get("source_snapshot")
        if supplied_snapshot is not None and supplied_snapshot != bound_snapshot:
            raise SessionArtifactError(
                "protect source does not match the session-bound snapshot"
            )
        effective_snapshot = bound_snapshot
    else:
        if "source_snapshot" not in payload:
            raise CliError(
                "protect input is missing required field: source_snapshot"
            )
        effective_snapshot = payload.get("source_snapshot")

    source, existing_spans, _ = _source_from_snapshot(effective_snapshot)
    annotations = _parse_protection_annotations(payload.get("annotations"))
    candidate_cache: dict[str, tuple[LocationCandidate, ...]] = {}
    added_spans = tuple(
        _protection_span_from_candidate(
            source,
            locator,
            candidate_id,
            binding_digest,
            kind,
            candidate_cache,
        )
        for locator, candidate_id, binding_digest, kind in annotations
    )
    unique = {
        (span.start, span.end, span.kind): span
        for span in (*existing_spans, *added_spans)
    }
    if len(unique) > MAX_PROTECTED_SPANS:
        raise LimitExceededError(
            "protected_spans",
            MAX_PROTECTED_SPANS,
            len(unique),
            "spans",
        )
    protected_spans = tuple(unique[key] for key in sorted(unique))
    result = _snapshot(
        source.text,
        protected_spans,
        protection_reviewed=True,
    )
    if store is not None:
        store.record_artifact(
            session_id,
            "source_snapshot",
            result,
            expected_status="ACTIVE",
            next_status="ACTIVE",
        )
    return result


def _command_locate(payload: Mapping[str, object]) -> dict[str, object]:
    _require_fields(
        payload,
        allowed={
            "source_snapshot",
            "before",
            RUNTIME_SESSION_ID_FIELD,
        },
        required={"source_snapshot", "before"},
        label="locate input",
    )
    session_id = _runtime_session_id(payload)
    store = _session_store() if session_id is not None else None
    if store is not None:
        store.require_status(session_id, "ACTIVE")
    source, _, snapshot = _source_from_snapshot(
        payload.get("source_snapshot")
    )
    if store is not None:
        bound_snapshot = store.read_artifact(
            session_id,
            "source_snapshot",
        )
        if snapshot != bound_snapshot:
            raise SessionArtifactError(
                "locate source does not match the session-bound snapshot"
            )
    before = _require_string(payload, "before")
    if not before:
        raise CliError("before must be a non-empty string")
    if "\r" in before:
        raise CliError("before must use LF line endings")
    source_version = _require_string(snapshot, "source_version")

    matches = [asdict(candidate) for candidate in locate_candidates(source, before)]

    result: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "source_version": source_version,
        "before": before,
        "matches": matches,
    }
    if session_id is not None:
        result[RUNTIME_SESSION_ID_FIELD] = session_id
        assert store is not None
        store.record_artifact(
            session_id,
            "locate_result",
            result,
            expected_status="ACTIVE",
            next_status="ACTIVE",
        )
    return result


def _command_preview(payload: Mapping[str, object]) -> dict[str, object]:
    _require_fields(
        payload,
        allowed={
            "source_snapshot",
            "fixes",
            "findings",
            "requested_fix_ids",
            RUNTIME_SESSION_ID_FIELD,
        },
        required={"source_snapshot", "fixes", "findings"},
        label="preview input",
    )
    session_id = _runtime_session_id(payload)
    store = _session_store() if session_id is not None else None
    if store is not None:
        store.require_status(session_id, "ACTIVE")
    source, protected_spans, snapshot = _source_from_snapshot(
        payload.get("source_snapshot")
    )
    _require_protection_reviewed(snapshot)
    if store is not None:
        bound_snapshot = store.read_artifact(
            session_id,
            "source_snapshot",
        )
        if snapshot != bound_snapshot:
            raise SessionArtifactError(
                "preview source does not match the session-bound snapshot"
            )
    fixes = _parse_fix_records(payload.get("fixes"))
    findings = _parse_findings(payload.get("findings"))
    requested_fix_ids = _string_list(
        payload.get("requested_fix_ids"),
        "requested_fix_ids",
    )
    previews = preview_fixes(
        source,
        fixes,
        findings,
        load_state_machine(),
        requested_fix_ids,
        protected_spans=protected_spans,
    )
    result: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "source_snapshot": snapshot,
        "findings": findings,
        "previews": [asdict(preview) for preview in previews],
    }
    if session_id is not None:
        result[RUNTIME_SESSION_ID_FIELD] = session_id
        assert store is not None
        store.record_artifact(
            session_id,
            "preview_result",
            result,
            expected_status="ACTIVE",
            next_status="WAITING_CONFIRMATION",
        )
    return result


def _command_render_preview(payload: Mapping[str, object]) -> dict[str, object]:
    allowed_fields = {
        "schema_version",
        "source_snapshot",
        "findings",
        "previews",
        "selected_fix_ids",
        RUNTIME_SESSION_ID_FIELD,
    }
    _require_fields(
        payload,
        allowed=allowed_fields,
        required={"selected_fix_ids"},
        label="render-preview input",
    )
    session_id = _runtime_session_id(payload)
    store = _session_store() if session_id is not None else None
    effective_preview: dict[str, object]
    if store is not None:
        store.require_status(session_id, "WAITING_CONFIRMATION")
        stored_preview = store.read_artifact(session_id, "preview_result")
        supplied_preview = {
            key: value
            for key, value in payload.items()
            if key != "selected_fix_ids"
        }
        if supplied_preview != {RUNTIME_SESSION_ID_FIELD: session_id}:
            if supplied_preview != stored_preview:
                raise SessionArtifactError(
                    "render-preview input does not match the session-bound preview"
                )
        effective_preview = stored_preview
    else:
        _require_fields(
            payload,
            allowed=allowed_fields - {RUNTIME_SESSION_ID_FIELD},
            required={
                "schema_version",
                "source_snapshot",
                "findings",
                "previews",
                "selected_fix_ids",
            },
            label="render-preview input",
        )
        effective_preview = {
            key: value
            for key, value in payload.items()
            if key != "selected_fix_ids"
        }

    if _require_string(effective_preview, "schema_version") != SCHEMA_VERSION:
        raise CliError(f"schema_version must be {SCHEMA_VERSION}")
    selected_fix_ids = _string_list(
        payload.get("selected_fix_ids"),
        "selected_fix_ids",
        required=True,
    )
    assert selected_fix_ids is not None
    if not selected_fix_ids:
        raise CliError("selected_fix_ids must not be empty")

    source, protected_spans, snapshot = _source_from_snapshot(
        effective_preview.get("source_snapshot")
    )
    _require_protection_reviewed(snapshot)
    findings = _parse_findings(effective_preview.get("findings"))
    previews = _parse_receipts(
        effective_preview.get("previews"),
        "previews",
    )
    selected = _select_preview_receipts(previews, selected_fix_ids)
    _validate_preview_receipts_against_source(
        source,
        protected_spans,
        findings,
        selected,
    )
    _render_work_size(selected)

    result: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "render_format": RENDER_FORMAT,
        "selected_fix_ids": list(selected_fix_ids),
        "cards": [_safe_preview_card(preview) for preview in selected],
    }
    if session_id is not None:
        result[RUNTIME_SESSION_ID_FIELD] = session_id
        assert store is not None
        store.record_artifact(
            session_id,
            "render_preview_result",
            result,
            expected_status="WAITING_CONFIRMATION",
            next_status="WAITING_CONFIRMATION",
        )
    return result


def _command_approve(payload: Mapping[str, object]) -> dict[str, object]:
    allowed_fields = {
        "schema_version",
        "source_snapshot",
        "findings",
        "previews",
        "confirmed_fix_ids",
        "semantic_confirmed_fix_ids",
        RUNTIME_SESSION_ID_FIELD,
    }
    _require_fields(
        payload,
        allowed=allowed_fields,
        required={"confirmed_fix_ids"},
        label="approve input",
    )
    session_id = _runtime_session_id(payload)
    store = _session_store() if session_id is not None else None
    effective_payload: dict[str, object]
    if store is not None:
        store.require_status(session_id, "WAITING_CONFIRMATION")
        stored_preview = store.read_artifact(session_id, "preview_result")
        supplied_preview = {
            key: value
            for key, value in payload.items()
            if key
            not in {"confirmed_fix_ids", "semantic_confirmed_fix_ids"}
        }
        if supplied_preview != {RUNTIME_SESSION_ID_FIELD: session_id}:
            if supplied_preview != stored_preview:
                raise SessionArtifactError(
                    "approve input does not match the session-bound preview"
                )
        effective_payload = {
            **stored_preview,
            "confirmed_fix_ids": payload["confirmed_fix_ids"],
            "semantic_confirmed_fix_ids": payload.get(
                "semantic_confirmed_fix_ids",
                [],
            ),
        }
    else:
        _require_fields(
            payload,
            allowed=allowed_fields - {RUNTIME_SESSION_ID_FIELD},
            required={
                "schema_version",
                "source_snapshot",
                "findings",
                "previews",
                "confirmed_fix_ids",
            },
            label="approve input",
        )
        effective_payload = dict(payload)

    if _require_string(effective_payload, "schema_version") != SCHEMA_VERSION:
        raise CliError(f"schema_version must be {SCHEMA_VERSION}")
    _, _, snapshot = _source_from_snapshot(
        effective_payload.get("source_snapshot")
    )
    _require_protection_reviewed(snapshot)
    findings = _parse_findings(effective_payload.get("findings"))
    previews = _parse_receipts(effective_payload.get("previews"), "previews")
    confirmed_fix_ids = _string_list(
        effective_payload.get("confirmed_fix_ids"),
        "confirmed_fix_ids",
        required=True,
    )
    semantic_confirmed_fix_ids = _string_list(
        effective_payload.get("semantic_confirmed_fix_ids", []),
        "semantic_confirmed_fix_ids",
        required=True,
    )
    assert confirmed_fix_ids is not None
    assert semantic_confirmed_fix_ids is not None
    if store is not None:
        rendered_preview = store.read_artifact(
            session_id,
            "render_preview_result",
        )
        rendered_fix_ids = _string_list(
            rendered_preview.get("selected_fix_ids"),
            "render-preview.selected_fix_ids",
            required=True,
        )
        assert rendered_fix_ids is not None
        unrendered_fix_ids = sorted(
            set(confirmed_fix_ids) - set(rendered_fix_ids)
        )
        if unrendered_fix_ids:
            raise SessionArtifactError(
                "cannot approve FIX IDs that were not shown by render-preview: "
                + ", ".join(unrendered_fix_ids)
            )

    approve_parameters = inspect.signature(approve_fixes).parameters
    approve_kwargs: dict[str, object] = {
        "confirmed_fix_ids": confirmed_fix_ids,
    }
    if "semantic_confirmed_fix_ids" in approve_parameters:
        approve_kwargs["semantic_confirmed_fix_ids"] = (
            semantic_confirmed_fix_ids
        )
    elif semantic_confirmed_fix_ids:
        raise CliError(
            "semantic_confirmed_fix_ids are unsupported by this engine version"
        )

    approvals = approve_fixes(
        previews,
        load_state_machine(),
        **approve_kwargs,
    )
    canonical_confirmed_ids = [approval.fix.id for approval in approvals]
    canonical_semantic_ids = [
        approval.fix.id
        for approval in approvals
        if approval.semantic_confirmed
    ]
    result: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "source_snapshot": snapshot,
        "findings": findings,
        "confirmed_fix_ids": canonical_confirmed_ids,
        "semantic_confirmed_fix_ids": canonical_semantic_ids,
        "approvals": [asdict(approval) for approval in approvals],
    }
    if session_id is not None:
        result[RUNTIME_SESSION_ID_FIELD] = session_id
        assert store is not None
        store.record_artifact(
            session_id,
            "approval_result",
            result,
            expected_status="WAITING_CONFIRMATION",
            next_status="APPROVED",
        )
    return result


def _command_apply(payload: Mapping[str, object]) -> dict[str, object]:
    allowed_fields = {
        "schema_version",
        "source_snapshot",
        "findings",
        "confirmed_fix_ids",
        "semantic_confirmed_fix_ids",
        "approvals",
        "requested_fix_ids",
        RUNTIME_SESSION_ID_FIELD,
    }
    _require_fields(
        payload,
        allowed=allowed_fields,
        required=set(),
        label="apply input",
    )
    session_id = _runtime_session_id(payload)
    store = _session_store() if session_id is not None else None
    effective_payload: dict[str, object]
    if store is not None:
        if "requested_fix_ids" in payload:
            raise CliError(
                "session apply does not accept requested_fix_ids; it must "
                "process every approved receipt"
            )
        session_status = store.status(session_id)
        if session_status["status"] == "TERMINAL":
            # Applying is idempotent after the result has been persisted.  This
            # lets a caller recover the exact result if stdout/file delivery
            # failed after the state transition.
            if set(payload) != {RUNTIME_SESSION_ID_FIELD}:
                raise CliError(
                    "terminal session apply accepts only runtime_session_id"
                )
            return store.read_artifact(session_id, "apply_result")
        store.require_status(session_id, "APPROVED")
        stored_approval = store.read_artifact(session_id, "approval_result")
        supplied_approval = dict(payload)
        if supplied_approval != {RUNTIME_SESSION_ID_FIELD: session_id}:
            if supplied_approval != stored_approval:
                raise SessionArtifactError(
                    "apply input does not match the session-bound approval"
                )
        effective_payload = dict(stored_approval)
    else:
        _require_fields(
            payload,
            allowed=allowed_fields - {RUNTIME_SESSION_ID_FIELD},
            required={
                "schema_version",
                "source_snapshot",
                "findings",
                "confirmed_fix_ids",
                "semantic_confirmed_fix_ids",
                "approvals",
            },
            label="apply input",
        )
        effective_payload = dict(payload)

    if _require_string(effective_payload, "schema_version") != SCHEMA_VERSION:
        raise CliError(f"schema_version must be {SCHEMA_VERSION}")
    source, protected_spans, snapshot = _source_from_snapshot(
        effective_payload.get("source_snapshot")
    )
    _require_protection_reviewed(snapshot)
    findings = _parse_findings(effective_payload.get("findings"))
    approvals = _parse_receipts(
        effective_payload.get("approvals"),
        "approvals",
    )
    confirmed_fix_ids = _string_list(
        effective_payload.get("confirmed_fix_ids"),
        "confirmed_fix_ids",
        required=True,
    )
    semantic_confirmed_fix_ids = _string_list(
        effective_payload.get("semantic_confirmed_fix_ids"),
        "semantic_confirmed_fix_ids",
        required=True,
    )
    if not confirmed_fix_ids:
        raise CliError("confirmed_fix_ids must not be empty")
    approval_ids = [receipt.fix.id for receipt in approvals]
    semantic_approval_ids = [
        receipt.fix.id for receipt in approvals if receipt.semantic_confirmed
    ]
    if confirmed_fix_ids != approval_ids:
        raise CliError(
            "confirmed_fix_ids must exactly match the approved receipt order"
        )
    if semantic_confirmed_fix_ids != semantic_approval_ids:
        raise CliError(
            "semantic_confirmed_fix_ids must exactly match semantic approvals"
        )
    requested_fix_ids = _string_list(
        effective_payload.get("requested_fix_ids"),
        "requested_fix_ids",
    )
    result = apply_fixes(
        source,
        approvals,
        findings,
        load_state_machine(),
        requested_fix_ids,
        protected_spans=protected_spans,
    )
    mapped_result = _apply_result_mapping(result)
    if session_id is not None:
        mapped_result[RUNTIME_SESSION_ID_FIELD] = session_id
        assert store is not None
        store.record_artifact(
            session_id,
            "apply_result",
            mapped_result,
            expected_status="APPROVED",
            next_status="TERMINAL",
        )
    return mapped_result


def _apply_result_mapping(result: ApplyResult) -> dict[str, object]:
    return {
        "schema_version": SCHEMA_VERSION,
        "input_type": SUPPORTED_INPUT_TYPE,
        "extraction_basis": SUPPORTED_EXTRACTION_BASIS,
        "index_unit": INDEX_UNIT,
        "source_version": result.source_version,
        "text": result.text,
        "paragraphs": _paragraphs(result.text),
        "outcomes": [asdict(outcome) for outcome in result.outcomes],
    }


COMMANDS = {
    "session-init": _command_session_init,
    "session-status": _command_session_status,
    "session-cleanup": _command_session_cleanup,
    "snapshot": _command_snapshot,
    "locate": _command_locate,
    "protect": _command_protect,
    "preview": _command_preview,
    "render-preview": _command_render_preview,
    "approve": _command_approve,
    "apply": _command_apply,
}


def _read_json(path: str) -> Mapping[str, object]:
    try:
        if path == "-":
            input_buffer = getattr(sys.stdin, "buffer", None)
            if input_buffer is None:
                raw = sys.stdin.read(MAX_JSON_BYTES + 1)
                encoded = raw.encode("utf-8")
            else:
                encoded = input_buffer.read(MAX_JSON_BYTES + 1)
        else:
            with Path(path).open("rb") as handle:
                encoded = handle.read(MAX_JSON_BYTES + 1)
    except OSError as exc:
        raise CliError(f"cannot read input {path!r}: {exc}") from exc
    except UnicodeError as exc:
        raise InvalidJsonError("input is not valid UTF-8") from exc

    if len(encoded) > MAX_JSON_BYTES:
        raise LimitExceededError(
            "input.json_bytes",
            MAX_JSON_BYTES,
            len(encoded),
            "bytes",
        )
    try:
        raw = encoded.decode("utf-8")
    except UnicodeError as exc:
        raise InvalidJsonError("input is not valid UTF-8") from exc

    def reject_constant(value: str) -> object:
        raise InvalidJsonError(f"non-finite JSON number is forbidden: {value}")

    def parse_finite_float(value: str) -> float:
        parsed = float(value)
        if not math.isfinite(parsed):
            raise InvalidJsonError(
                f"non-finite JSON number is forbidden: {value}"
            )
        return parsed

    def reject_duplicate_keys(
        pairs: list[tuple[str, object]],
    ) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise InvalidJsonError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    try:
        value = json.loads(
            raw,
            parse_constant=reject_constant,
            parse_float=parse_finite_float,
            object_pairs_hook=reject_duplicate_keys,
        )
    except json.JSONDecodeError as exc:
        raise InvalidJsonError(
            f"invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc
    except RecursionError as exc:
        raise InvalidJsonError("JSON nesting is too deep") from exc
    try:
        _reject_surrogate_strings(value)
    except RecursionError as exc:
        raise InvalidJsonError("JSON nesting is too deep") from exc
    return _require_object(value, "input")


def _reject_surrogate_strings(value: object, path: str = "input") -> None:
    if isinstance(value, str):
        if any("\ud800" <= character <= "\udfff" for character in value):
            raise InvalidJsonError(
                f"Unicode surrogate code point is forbidden at {path}"
            )
        return
    if isinstance(value, Mapping):
        for index, (key, item) in enumerate(value.items()):
            _reject_surrogate_strings(key, f"{path}.key[{index}]")
            _reject_surrogate_strings(item, f"{path}.value[{index}]")
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _reject_surrogate_strings(item, f"{path}[{index}]")


def _bounded_json_bytes(
    value: object,
    *,
    field: str,
    indent: int | None,
) -> bytes:
    encoder = json.JSONEncoder(
        allow_nan=False,
        ensure_ascii=False,
        indent=indent,
        sort_keys=True,
    )
    chunks: list[bytes] = []
    encoded_size = 0
    try:
        for chunk in encoder.iterencode(value):
            encoded_chunk = chunk.encode("utf-8")
            encoded_size += len(encoded_chunk)
            if encoded_size + 1 > MAX_JSON_BYTES:
                raise LimitExceededError(
                    field,
                    MAX_JSON_BYTES,
                    encoded_size + 1,
                    "bytes",
                )
            chunks.append(encoded_chunk)
    except LimitExceededError:
        raise
    except (UnicodeError, ValueError) as exc:
        raise CliError("output is not strict UTF-8 JSON") from exc
    chunks.append(b"\n")
    return b"".join(chunks)


def _write_json(value: Mapping[str, object], path: str) -> None:
    encoded = _bounded_json_bytes(
        value,
        field="output.json_bytes",
        indent=2,
    )
    try:
        if path == "-":
            binary_stream = getattr(sys.stdout, "buffer", None)
            if binary_stream is None:
                sys.stdout.write(encoded.decode("utf-8"))
            else:
                binary_stream.write(encoded)
        else:
            with Path(path).open("wb") as handle:
                handle.write(encoded)
    except OSError as exc:
        raise CliError(f"cannot write output {path!r}: {exc}") from exc


def _write_utf8_stream(stream: object, value: str) -> None:
    encoded = value.encode("utf-8")
    binary_stream = getattr(stream, "buffer", None)
    if binary_stream is None:
        stream.write(value)
    else:
        binary_stream.write(encoded)


def _error_code(exc: Exception) -> str:
    code = getattr(exc, "code", None)
    if isinstance(code, str):
        return code
    name = type(exc).__name__
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).upper()


def _write_error(exc: Exception) -> None:
    error: dict[str, object] = {
        "code": _error_code(exc),
        "message": str(exc),
    }
    if isinstance(exc, LimitExceededError):
        error.update(exc.to_dict())
    payload = {
        "schema_version": SCHEMA_VERSION,
        "error": error,
    }
    _write_utf8_stream(
        sys.stderr,
        json.dumps(payload, ensure_ascii=True, sort_keys=True) + "\n",
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            f"Run the safe-fix JSON workflow for skill {SKILL_RELEASE} "
            f"(wire schema {SCHEMA_VERSION})"
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    for command in COMMANDS:
        command_parser = subparsers.add_parser(command)
        command_parser.add_argument(
            "--input",
            default="-",
            metavar="PATH",
            help="read JSON from PATH (default: stdin)",
        )
        command_parser.add_argument(
            "--output",
            default="-",
            metavar="PATH",
            help="write JSON to PATH (default: stdout)",
        )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        payload = _read_json(args.input)
        output = COMMANDS[args.command](payload)
        _write_json(output, args.output)
    except (CliError, RuntimeSessionError, ValidationError) as exc:
        _write_error(exc)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
