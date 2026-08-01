#!/usr/bin/env python3
"""JSON runtime for deterministic safe-fix preview and application."""

from __future__ import annotations

import argparse
import inspect
import json
import math
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import MISSING, asdict, fields
from pathlib import Path

from safe_fix_engine import (
    ApplyResult,
    DisplayContext,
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


SCHEMA_VERSION = "1.1.2"
SUPPORTED_INPUT_TYPE = "TEXT"
SUPPORTED_EXTRACTION_BASIS = "USER_TEXT"
INDEX_UNIT = "UNICODE_CODE_POINT"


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
    if len(value) != len(set(value)):
        raise CliError(f"{label} must not contain duplicates")
    return list(value)


def _parse_protected_spans(
    value: object,
    text: str,
) -> tuple[ProtectedSpan, ...]:
    if not isinstance(value, list):
        raise CliError("protected_spans must be an array")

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
    expected = _snapshot(text, protected_spans)
    for key, expected_value in expected.items():
        if record.get(key) != expected_value:
            raise CliError(f"source_snapshot.{key} is not canonical")

    return SourceMaterial.from_text(text), protected_spans, expected


def _parse_findings(value: object) -> dict[str, object]:
    findings = _require_object(value, "findings")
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
    return tuple(
        _receipt_from_mapping(item, f"{label}[{index}]")
        for index, item in enumerate(value)
    )


def _command_snapshot(payload: Mapping[str, object]) -> dict[str, object]:
    _require_fields(
        payload,
        allowed={
            "input_type",
            "text",
            "extraction_basis",
            "protected_spans",
        },
        required={"input_type", "text"},
        label="snapshot input",
    )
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
    raw_protected_spans = payload.get("protected_spans", [])
    if "\r" in raw_text and raw_protected_spans:
        raise CliError(
            "protected_spans must target canonical LF text; "
            "create the snapshot before supplying offsets"
        )
    text = _canonicalize_text(raw_text)
    protected_spans = _parse_protected_spans(
        raw_protected_spans,
        text,
    )
    return _snapshot(text, protected_spans)


def _command_locate(payload: Mapping[str, object]) -> dict[str, object]:
    _require_fields(
        payload,
        allowed={"source_snapshot", "before"},
        required={"source_snapshot", "before"},
        label="locate input",
    )
    source, _, snapshot = _source_from_snapshot(
        payload.get("source_snapshot")
    )
    before = _require_string(payload, "before")
    if not before:
        raise CliError("before must be a non-empty string")
    if "\r" in before:
        raise CliError("before must use LF line endings")
    source_version = _require_string(snapshot, "source_version")

    matches = [asdict(candidate) for candidate in locate_candidates(source, before)]

    return {
        "schema_version": SCHEMA_VERSION,
        "source_version": source_version,
        "before": before,
        "matches": matches,
    }


def _command_preview(payload: Mapping[str, object]) -> dict[str, object]:
    _require_fields(
        payload,
        allowed={
            "source_snapshot",
            "fixes",
            "findings",
            "requested_fix_ids",
        },
        required={"source_snapshot", "fixes", "findings"},
        label="preview input",
    )
    source, protected_spans, snapshot = _source_from_snapshot(
        payload.get("source_snapshot")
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
    return {
        "schema_version": SCHEMA_VERSION,
        "source_snapshot": snapshot,
        "findings": findings,
        "previews": [asdict(preview) for preview in previews],
    }


def _command_approve(payload: Mapping[str, object]) -> dict[str, object]:
    _require_fields(
        payload,
        allowed={
            "schema_version",
            "source_snapshot",
            "findings",
            "previews",
            "confirmed_fix_ids",
            "semantic_confirmed_fix_ids",
        },
        required={
            "schema_version",
            "source_snapshot",
            "findings",
            "previews",
            "confirmed_fix_ids",
        },
        label="approve input",
    )
    if _require_string(payload, "schema_version") != SCHEMA_VERSION:
        raise CliError(f"schema_version must be {SCHEMA_VERSION}")
    _, _, snapshot = _source_from_snapshot(payload.get("source_snapshot"))
    findings = _parse_findings(payload.get("findings"))
    previews = _parse_receipts(payload.get("previews"), "previews")
    confirmed_fix_ids = _string_list(
        payload.get("confirmed_fix_ids"),
        "confirmed_fix_ids",
        required=True,
    )
    semantic_confirmed_fix_ids = _string_list(
        payload.get("semantic_confirmed_fix_ids", []),
        "semantic_confirmed_fix_ids",
        required=True,
    )
    assert confirmed_fix_ids is not None
    assert semantic_confirmed_fix_ids is not None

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
    return {
        "schema_version": SCHEMA_VERSION,
        "source_snapshot": snapshot,
        "findings": findings,
        "confirmed_fix_ids": canonical_confirmed_ids,
        "semantic_confirmed_fix_ids": canonical_semantic_ids,
        "approvals": [asdict(approval) for approval in approvals],
    }


def _command_apply(payload: Mapping[str, object]) -> dict[str, object]:
    _require_fields(
        payload,
        allowed={
            "schema_version",
            "source_snapshot",
            "findings",
            "confirmed_fix_ids",
            "semantic_confirmed_fix_ids",
            "approvals",
            "requested_fix_ids",
        },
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
    if _require_string(payload, "schema_version") != SCHEMA_VERSION:
        raise CliError(f"schema_version must be {SCHEMA_VERSION}")
    source, protected_spans, _ = _source_from_snapshot(
        payload.get("source_snapshot")
    )
    findings = _parse_findings(payload.get("findings"))
    approvals = _parse_receipts(payload.get("approvals"), "approvals")
    confirmed_fix_ids = _string_list(
        payload.get("confirmed_fix_ids"),
        "confirmed_fix_ids",
        required=True,
    )
    semantic_confirmed_fix_ids = _string_list(
        payload.get("semantic_confirmed_fix_ids"),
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
        payload.get("requested_fix_ids"),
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
    return _apply_result_mapping(result)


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
    "snapshot": _command_snapshot,
    "locate": _command_locate,
    "preview": _command_preview,
    "approve": _command_approve,
    "apply": _command_apply,
}


def _read_json(path: str) -> Mapping[str, object]:
    try:
        if path == "-":
            input_buffer = getattr(sys.stdin, "buffer", None)
            if input_buffer is None:
                raw = sys.stdin.read()
            else:
                raw = input_buffer.read().decode("utf-8")
        else:
            with Path(path).open("r", encoding="utf-8", newline="") as handle:
                raw = handle.read()
    except OSError as exc:
        raise CliError(f"cannot read input {path!r}: {exc}") from exc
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


def _write_json(value: Mapping[str, object], path: str) -> None:
    try:
        rendered = json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        ) + "\n"
        rendered.encode("utf-8")
    except (UnicodeError, ValueError) as exc:
        raise CliError("output is not strict UTF-8 JSON") from exc
    try:
        if path == "-":
            _write_utf8_stream(sys.stdout, rendered)
        else:
            with Path(path).open("w", encoding="utf-8", newline="\n") as handle:
                handle.write(rendered)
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
    if isinstance(exc, CliError):
        return exc.code
    name = type(exc).__name__
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).upper()


def _write_error(exc: Exception) -> None:
    payload = {
        "schema_version": SCHEMA_VERSION,
        "error": {
            "code": _error_code(exc),
            "message": str(exc),
        },
    }
    _write_utf8_stream(
        sys.stderr,
        json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n",
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the v1.1.2 safe-fix JSON workflow",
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
    except (CliError, ValidationError) as exc:
        _write_error(exc)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
