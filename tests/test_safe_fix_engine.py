import json
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from safe_fix_engine import (  # noqa: E402
    DEFAULT_STATE_MACHINE_PATH,
    FixConflictError,
    InvalidTransitionError,
    LimitExceededError,
    MAX_AFTER_CODE_POINTS,
    MAX_AFTER_EXPANSION_ALLOWANCE_CODE_POINTS,
    MAX_BEFORE_CODE_POINTS,
    MAX_DIFF_MATRIX_CELLS,
    MAX_FIXES,
    MAX_JSON_BYTES,
    MAX_LOCATE_MATCHES,
    MAX_PROTECTED_SPANS,
    MAX_RECEIPTS,
    MAX_RENDER_WORK_CODE_POINTS,
    MAX_RESULT_CODE_POINTS,
    MAX_SOURCE_CODE_POINTS,
    ProtectedFragmentError,
    ProtectedSpan,
    SourceMaterial,
    SourceFormatError,
    StaleFixError,
    UnknownFindingError,
    UnknownFixError,
    UnsafeContentChangeError,
    ValidationError,
    _edit_distance,
    _line_token_membership_changed,
    apply_fixes,
    approve_fixes,
    calculate_source_version,
    load_state_machine,
    locate_candidates,
    paragraph_spans,
    parse_fixes,
    preview_fixes,
    transition_fix,
)


FIXTURES = ROOT / "tests" / "fixtures"
CASES_FIXTURE = FIXTURES / "safe-fix-cases.json"


class SafeFixEngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.machine = load_state_machine(DEFAULT_STATE_MACHINE_PATH)
        cls.cases = json.loads(CASES_FIXTURE.read_text(encoding="utf-8"))
        cls.source = cls.cases["source_text"]
        cls.findings = dict(cls.cases["findings"])
        for finding_id in ("F-01", "F-02"):
            cls.findings[finding_id] = {
                **cls.findings[finding_id],
                "supported_replacement": (
                    "Результат формируется за две минуты."
                ),
            }
        cls.fixes = parse_fixes(cls.cases["fixes"])
        cls.by_id = {fix.id: fix for fix in cls.fixes}

    def preview(self, *args, **kwargs):
        kwargs.setdefault("protected_spans", [])
        positional = list(args)
        if positional and isinstance(positional[0], str):
            positional[0] = SourceMaterial.from_text(positional[0])
        return preview_fixes(*positional, **kwargs)

    def apply(self, *args, **kwargs):
        kwargs.setdefault("protected_spans", [])
        positional = list(args)
        if positional and isinstance(positional[0], str):
            positional[0] = SourceMaterial.from_text(positional[0])
        return apply_fixes(*positional, **kwargs)

    def approve(self, previews):
        semantic_classes = {
            "LANGUAGE_UNAMBIGUOUS",
            "ADD_EXISTING_ATTRIBUTION",
            "WEAKEN_TO_SUPPORTED",
            "REMOVE_UNSUPPORTED_PART",
        }
        return approve_fixes(
            previews,
            self.machine,
            [preview.fix.id for preview in previews],
            semantic_confirmed_fix_ids=[
                preview.fix.id
                for preview in previews
                if preview.fix.safety_class in semantic_classes
            ],
        )

    def test_paragraph_contract_uses_only_empty_lf_lines(self):
        text = "A\u2028\nB\u0085C\n\nD"

        self.assertEqual(
            paragraph_spans(text),
            ((0, 6), (8, 9)),
        )

    def test_parse_fixes_rejects_unknown_card_fields(self):
        record = dict(self.cases["fixes"][0])
        record["future_field"] = True

        with self.assertRaisesRegex(ValidationError, "future_field"):
            parse_fixes([record])

    def make_fix(
        self,
        source,
        before,
        after,
        *,
        safety_class="LANGUAGE_UNAMBIGUOUS",
        paragraph=1,
    ):
        source_material = SourceMaterial.from_text(source)
        candidates = locate_candidates(source_material, before)
        selected = next(
            candidate
            for candidate in candidates
            if candidate.locator.paragraph == paragraph
            and candidate.locator.occurrence == 1
        )
        return parse_fixes(
            [
                {
                    "id": "FIX-99",
                    "finding_id": "F-99",
                    "source_version": calculate_source_version(
                        source_material
                    ),
                    "locator": {
                        "paragraph": selected.locator.paragraph,
                        "exact": selected.locator.exact,
                        "occurrence": selected.locator.occurrence,
                    },
                    "locate_candidate_id": selected.candidate_id,
                    "locate_binding_digest": selected.binding_digest,
                    "before": before,
                    "after": after,
                    "safety_class": safety_class,
                    "eligibility": (
                        "NEEDS_DECISION"
                        if safety_class
                        in {
                            "LANGUAGE_UNAMBIGUOUS",
                            "ADD_EXISTING_ATTRIBUTION",
                            "WEAKEN_TO_SUPPORTED",
                            "REMOVE_UNSUPPORTED_PART",
                        }
                        else "SAFE"
                    ),
                    "status": "PROPOSED",
                }
            ]
        )[0]

    def claim_finding(
        self,
        exact,
        *,
        scope="CLAIM",
        paragraph=1,
        occurrence=1,
        resolution="OPEN",
        claim_support="NOT_SUPPORTED_IN_PACKAGE",
    ):
        return {
            "resolution": resolution,
            "claim_support": claim_support,
            "claim_span": {
                "scope": scope,
                "locator": {
                    "paragraph": paragraph,
                    "exact": exact,
                    "occurrence": occurrence,
                },
            },
        }

    def test_state_machine_contract_loads(self):
        self.assertEqual(self.machine.schema_version, "2.0")
        self.assertEqual(self.machine.skill_release, "1.2.0")
        self.assertEqual(self.machine.cli_wire_schema_version, "1.2.0")
        self.assertEqual(self.machine.initial_status, "PROPOSED")
        self.assertEqual(
            self.machine.terminal_statuses,
            {"APPLIED", "REJECTED", "STALE", "CONFLICT", "SKIPPED"},
        )

    def test_incompatible_state_machine_is_rejected(self):
        data = json.loads(DEFAULT_STATE_MACHINE_PATH.read_text(encoding="utf-8"))
        data["transitions"]["PROPOSED"].append("APPLIED")
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "invalid-machine.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(ValidationError):
                load_state_machine(path)

    def test_state_machine_quantitative_limits_match_engine(self):
        data = json.loads(
            DEFAULT_STATE_MACHINE_PATH.read_text(encoding="utf-8")
        )
        self.assertEqual(
            data["quantitative_limits"]["max_json_bytes"],
            MAX_JSON_BYTES,
        )
        self.assertEqual(
            data["quantitative_limits"]["max_render_work_code_points"],
            MAX_RENDER_WORK_CODE_POINTS,
        )
        self.assertEqual(
            data["quantitative_limits"]["max_diff_matrix_cells"],
            MAX_DIFF_MATRIX_CELLS,
        )
        data["quantitative_limits"]["max_locate_matches"] += 1
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "invalid-limits-machine.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaisesRegex(
                ValidationError,
                "quantitative_limits",
            ):
                load_state_machine(path)

    def test_source_version_is_exact_utf8_lf_sha256(self):
        self.assertEqual(
            calculate_source_version(SourceMaterial.from_text(self.source)),
            self.cases["source_version"],
        )
        self.assertNotEqual(
            calculate_source_version(
                SourceMaterial.from_text(self.source + "\n")
            ),
            self.cases["source_version"],
        )
        self.assertNotEqual(
            calculate_source_version(
                SourceMaterial.from_text(
                    self.source.replace("Контекст", "Контекст ")
                )
            ),
            self.cases["source_version"],
        )
        self.assertEqual(
            calculate_source_version(
                SourceMaterial.from_text(
                    self.source.replace("\n", "\r\n")
                )
            ),
            self.cases["source_version"],
        )
        self.assertEqual(
            calculate_source_version(
                SourceMaterial.from_text(
                    self.source.replace("\n", "\r")
                )
            ),
            self.cases["source_version"],
        )

    def test_source_input_basis_must_be_explicit(self):
        with self.assertRaises(SourceFormatError):
            calculate_source_version(self.source)

        malformed_url = SourceMaterial(
            text=self.source,
            input_type="URL",
            extraction_basis="FULL_HTML_PAGE",
            excluded_regions=(),
        )
        with self.assertRaises(SourceFormatError):
            calculate_source_version(malformed_url)

        url_material = SourceMaterial.from_url_author_text(self.source)
        self.assertEqual(
            calculate_source_version(url_material),
            self.cases["source_version"],
        )

    def test_limit_error_has_stable_structured_payload(self):
        error = LimitExceededError(
            "locate.matches",
            MAX_LOCATE_MATCHES,
            MAX_LOCATE_MATCHES + 1,
            "matches",
        )

        self.assertIsInstance(error, ValidationError)
        self.assertEqual(error.code, "LIMIT_EXCEEDED")
        self.assertEqual(error.field, "locate.matches")
        self.assertEqual(error.limit, MAX_LOCATE_MATCHES)
        self.assertEqual(error.actual, MAX_LOCATE_MATCHES + 1)
        self.assertEqual(error.unit, "matches")
        self.assertEqual(
            error.to_dict(),
            {
                "code": "LIMIT_EXCEEDED",
                "field": "locate.matches",
                "limit": MAX_LOCATE_MATCHES,
                "actual": MAX_LOCATE_MATCHES + 1,
                "unit": "matches",
            },
        )

    def test_source_limit_uses_canonical_code_points(self):
        with self.assertRaises(LimitExceededError) as raised:
            calculate_source_version(
                SourceMaterial.from_text(
                    "а" * (MAX_SOURCE_CODE_POINTS + 1)
                )
            )

        self.assertEqual(raised.exception.field, "source.text")
        self.assertEqual(raised.exception.limit, MAX_SOURCE_CODE_POINTS)
        self.assertEqual(
            raised.exception.actual,
            MAX_SOURCE_CODE_POINTS + 1,
        )
        self.assertEqual(raised.exception.unit, "code_points")

    def test_locate_match_limit_fails_at_first_excess_match(self):
        material = SourceMaterial.from_text("a" * MAX_LOCATE_MATCHES)
        self.assertEqual(
            len(locate_candidates(material, "a")),
            MAX_LOCATE_MATCHES,
        )

        with self.assertRaises(LimitExceededError) as raised:
            locate_candidates(
                SourceMaterial.from_text(
                    "a" * (MAX_LOCATE_MATCHES + 1)
                ),
                "a",
            )

        self.assertEqual(raised.exception.field, "locate.matches")
        self.assertEqual(raised.exception.limit, MAX_LOCATE_MATCHES)
        self.assertEqual(raised.exception.actual, MAX_LOCATE_MATCHES + 1)

    def test_locate_before_limit_is_enforced_before_search(self):
        with self.assertRaises(LimitExceededError) as raised:
            locate_candidates(
                SourceMaterial.from_text("короткий текст"),
                "a" * (MAX_BEFORE_CODE_POINTS + 1),
            )

        self.assertEqual(raised.exception.field, "locate.before")
        self.assertEqual(raised.exception.limit, MAX_BEFORE_CODE_POINTS)

    def test_fix_text_and_expansion_limits_are_enforced(self):
        record = dict(self.cases["fixes"][0])

        oversized_before = "a" * (MAX_BEFORE_CODE_POINTS + 1)
        record["before"] = oversized_before
        record["after"] = ""
        record["locator"] = {
            **record["locator"],
            "exact": oversized_before,
        }
        with self.assertRaises(LimitExceededError) as raised:
            parse_fixes([record])
        self.assertEqual(raised.exception.field, "fix.before")

        max_before = "a" * MAX_BEFORE_CODE_POINTS
        oversized_after = "b" * (MAX_AFTER_CODE_POINTS + 1)
        record["before"] = max_before
        record["after"] = oversized_after
        record["locator"] = {
            **record["locator"],
            "exact": max_before,
        }
        with self.assertRaises(LimitExceededError) as raised:
            parse_fixes([record])
        self.assertEqual(raised.exception.field, "fix.after")

        record["before"] = "a"
        record["after"] = "b" * (
            MAX_AFTER_EXPANSION_ALLOWANCE_CODE_POINTS + 2
        )
        record["locator"] = {
            **record["locator"],
            "exact": "a",
        }
        with self.assertRaises(LimitExceededError) as raised:
            parse_fixes([record])
        self.assertEqual(raised.exception.field, "fix.after.expansion")
        self.assertEqual(
            raised.exception.limit,
            MAX_AFTER_EXPANSION_ALLOWANCE_CODE_POINTS + 1,
        )

    def test_parse_fixes_stops_at_first_record_over_limit(self):
        consumed = 0

        def records():
            nonlocal consumed
            while True:
                consumed += 1
                yield self.cases["fixes"][0]

        with self.assertRaises(LimitExceededError) as raised:
            parse_fixes(records())

        self.assertEqual(raised.exception.field, "fixes")
        self.assertEqual(raised.exception.limit, MAX_FIXES)
        self.assertEqual(raised.exception.actual, MAX_FIXES + 1)
        self.assertEqual(consumed, MAX_FIXES + 1)

    def test_receipt_limit_is_checked_before_indexing(self):
        preview = self.preview(
            self.source,
            self.fixes,
            self.findings,
            self.machine,
            ["FIX-01"],
        )[0]
        too_many = tuple(preview for _ in range(MAX_RECEIPTS + 1))

        with self.assertRaises(LimitExceededError) as raised:
            approve_fixes(
                too_many,
                self.machine,
                ["FIX-01"],
                semantic_confirmed_fix_ids=["FIX-01"],
            )

        self.assertEqual(raised.exception.field, "receipts")
        self.assertEqual(raised.exception.actual, MAX_RECEIPTS + 1)

    def test_protected_span_limit_is_checked_before_scanning(self):
        span = ProtectedSpan(0, 1, "TEST")
        with self.assertRaises(LimitExceededError) as raised:
            self.preview(
                self.source,
                self.fixes,
                self.findings,
                self.machine,
                ["FIX-01"],
                protected_spans=[span] * (MAX_PROTECTED_SPANS + 1),
            )

        self.assertEqual(raised.exception.field, "protected_spans")
        self.assertEqual(raised.exception.actual, MAX_PROTECTED_SPANS + 1)

    def test_automatic_protected_span_limit_is_bounded(self):
        source = "intro.\n\n" + " ".join(
            f"ENTITY{index}" for index in range(MAX_PROTECTED_SPANS + 1)
        )
        fix = self.make_fix(source, "intro", "intrp")

        with self.assertRaises(LimitExceededError) as raised:
            self.preview(
                source,
                [fix],
                {"F-99": "OPEN"},
                self.machine,
            )

        self.assertEqual(raised.exception.field, "protected_spans.total")
        self.assertEqual(raised.exception.actual, MAX_PROTECTED_SPANS + 1)

    def test_apply_checks_projected_result_length_before_mutation(self):
        previews = self.preview(
            self.source,
            self.fixes,
            self.findings,
            self.machine,
            ["FIX-01"],
        )
        approved = self.approve(previews)
        projected_length = (
            len(self.source)
            + len(approved[0].fix.after)
            - len(approved[0].fix.before)
        )

        with patch(
            "safe_fix_engine.MAX_RESULT_CODE_POINTS",
            projected_length - 1,
        ):
            with self.assertRaises(LimitExceededError) as raised:
                self.apply(
                    self.source,
                    approved,
                    self.findings,
                    self.machine,
                )

        self.assertEqual(raised.exception.field, "apply.result")
        self.assertEqual(raised.exception.limit, projected_length - 1)
        self.assertEqual(raised.exception.actual, projected_length)
        self.assertEqual(MAX_RESULT_CODE_POINTS, MAX_SOURCE_CODE_POINTS)

    def test_banded_edit_distance_preserves_threshold_semantics(self):
        cases = [
            ("", "", 2, 0),
            ("", "abc", 2, 3),
            ("abc", "axc", 2, 1),
            ("abc", "abcd", 2, 1),
            ("kitten", "sitting", 3, 3),
            ("kitten", "sitting", 2, 3),
            ("abc", "xyz", 2, 3),
        ]
        for left, right, limit, expected in cases:
            with self.subTest(left=left, right=right, limit=limit):
                self.assertEqual(
                    _edit_distance(left, right, limit=limit),
                    expected,
                )

    def test_banded_edit_distance_handles_20k_near_equal_text(self):
        left = "токен" * 4_000
        right = left[:-1] + "ь"

        self.assertEqual(_edit_distance(left, right, limit=2), 1)
        self.assertEqual(
            _edit_distance(left, "друго" * 4_000, limit=2),
            3,
        )

    def test_linear_line_membership_preserves_multiline_edits(self):
        self.assertFalse(
            _line_token_membership_changed(
                "первый элемент\nвторой элемент",
                "первая элемент\nвторой элемент",
            )
        )
        self.assertFalse(
            _line_token_membership_changed(
                "результат подтверждён\nконтекст сохранён",
                "по отчёту результат подтверждён\nконтекст сохранён",
            )
        )
        self.assertTrue(
            _line_token_membership_changed(
                "результат подтверждён\nконтекст сохранён",
                "результат\nподтверждён контекст сохранён",
            )
        )

    def test_linear_line_membership_handles_5k_repeated_tokens(self):
        first_line = " ".join(["а"] * 2_500)
        second_line = " ".join(["а"] * 2_500)
        before = f"{first_line}\n{second_line}"
        after = (
            f"{' '.join(['а'] * 2_499)}\n"
            f"{' '.join(['а'] * 2_501)}"
        )

        self.assertFalse(_line_token_membership_changed(before, before))
        self.assertTrue(_line_token_membership_changed(before, after))

    def test_source_input_basis_cannot_change_after_preview(self):
        preview = self.preview(
            self.source,
            self.fixes,
            self.findings,
            self.machine,
            ["FIX-01"],
        )
        approved = self.approve(preview)
        with self.assertRaises(SourceFormatError):
            apply_fixes(
                SourceMaterial.from_docx_text(self.source),
                approved,
                self.findings,
                self.machine,
                protected_spans=[],
            )

    def test_protected_spans_must_be_explicit(self):
        with self.assertRaisesRegex(
            ValidationError,
            "protected_spans must be supplied",
        ):
            preview_fixes(
                SourceMaterial.from_text(self.source),
                self.fixes,
                self.findings,
                self.machine,
                ["FIX-01"],
            )

    def test_preview_uses_paragraph_and_occurrence(self):
        previews = self.preview(
            self.source,
            self.fixes,
            self.findings,
            self.machine,
            ["FIX-02"],
        )
        self.assertEqual(len(previews), 1)
        self.assertEqual(previews[0].fix.status, "PREVIEWED")
        self.assertEqual(
            self.source[previews[0].start : previews[0].end],
            "Время сократилось до двух минут.",
        )
        first_position = self.source.index("Время сократилось до двух минут.")
        self.assertGreater(previews[0].start, first_position)

    def test_preview_rejects_stale_source(self):
        with self.assertRaises(StaleFixError):
            self.preview(
                self.source + "\n",
                self.fixes,
                self.findings,
                self.machine,
                ["FIX-01"],
            )

    def test_preview_rejects_locator_not_bound_to_locate_candidate(self):
        fix = replace(
            self.by_id["FIX-04"],
            locator=replace(self.by_id["FIX-04"].locator, occurrence=None),
        )
        with self.assertRaisesRegex(StaleFixError, "locate candidate"):
            self.preview(
                self.source,
                [fix],
                self.findings,
                self.machine,
            )

    def test_preview_detects_overlapping_fixes(self):
        with self.assertRaises(FixConflictError):
            self.preview(
                self.source,
                self.fixes,
                self.findings,
                self.machine,
                ["FIX-05", "FIX-06"],
            )

    def test_preview_does_not_change_protected_fragment(self):
        fix = self.by_id["FIX-01"]
        start = self.source.index(fix.before)
        protected = ProtectedSpan(
            start=start,
            end=start + len(fix.before),
            kind="прямая цитата",
        )
        with self.assertRaises((ProtectedFragmentError, UnsafeContentChangeError)):
            self.preview(
                self.source,
                self.fixes,
                self.findings,
                self.machine,
                ["FIX-01"],
                protected_spans=[protected],
            )

    def test_preview_rejects_new_numeric_value(self):
        unsafe = replace(
            self.by_id["FIX-03"],
            after=" на 40%",
        )
        with self.assertRaises(UnsafeContentChangeError):
            self.preview(
                self.source,
                [unsafe],
                self.findings,
                self.machine,
            )

    def test_preview_rejects_url_absent_from_source(self):
        unsafe = replace(
            self.by_id["FIX-01"],
            after="Подробнее: https://example.com/new-source",
        )
        with self.assertRaises(UnsafeContentChangeError):
            self.preview(
                self.source,
                [unsafe],
                self.findings,
                self.machine,
            )

    def test_existing_url_is_automatically_protected(self):
        source = "Подробнее: https://trusted.example/path"
        before = "https://trusted.example/path"
        fix = self.make_fix(
            source,
            before,
            "",
            safety_class="REMOVE_UNSUPPORTED_CLAIM",
        )
        with self.assertRaises(ProtectedFragmentError):
            self.preview(
                source,
                [fix],
                {"F-99": "OPEN"},
                self.machine,
            )

    def test_new_url_requires_exact_source_match(self):
        source = "Подробнее https://trusted.example.evil/path"
        before = "Подробнее"
        fix = self.make_fix(
            source,
            before,
            "Подробнее: https://trusted.example",
            safety_class="ADD_EXISTING_ATTRIBUTION",
        )
        with self.assertRaises(UnsafeContentChangeError):
            self.preview(
                source,
                [fix],
                {"F-99": "OPEN"},
                self.machine,
            )

    def test_quantitative_changes_are_not_safe(self):
        cases = [
            (
                "Выручка 10 млн, затраты 20 млн",
                "Выручка 20 млн, затраты 10 млн",
                "LANGUAGE_UNAMBIGUOUS",
            ),
            (
                "Показатель −10 млн",
                "Показатель 10 млн",
                "LANGUAGE_UNAMBIGUOUS",
            ),
            (
                "Масса 10 кг",
                "Масса 10 тонн",
                "LANGUAGE_UNAMBIGUOUS",
            ),
            (
                "Срок — две минуты",
                "Срок — три минуты",
                "LANGUAGE_UNAMBIGUOUS",
            ),
            (
                "Выручка выросла на 40%",
                "Выручка выросла",
                "REMOVE_UNSUPPORTED_PART",
            ),
        ]
        for before, after, safety_class in cases:
            with self.subTest(before=before, after=after):
                fix = self.make_fix(
                    before,
                    before,
                    after,
                    safety_class=safety_class,
                )
                with self.assertRaises(UnsafeContentChangeError):
                    self.preview(
                        before,
                        [fix],
                        {"F-99": "OPEN"},
                        self.machine,
                    )

    def test_complete_unsupported_numeric_claim_can_be_removed(self):
        source = "Выручка выросла на 40%."
        fix = self.make_fix(
            source,
            source,
            "",
            safety_class="REMOVE_UNSUPPORTED_CLAIM",
        )
        previews = self.preview(
            source,
            [fix],
            {"F-99": self.claim_finding(source)},
            self.machine,
        )
        self.assertEqual(previews[0].fix.status, "PREVIEWED")

    def test_complete_unsupported_claim_without_atoms_can_be_removed(self):
        source = "Сервис временно недоступен."
        fix = self.make_fix(
            source,
            source,
            "",
            safety_class="REMOVE_UNSUPPORTED_CLAIM",
        )
        previews = self.preview(
            source,
            [fix],
            {"F-99": self.claim_finding(source)},
            self.machine,
        )
        self.assertEqual(previews[0].fix.status, "PREVIEWED")
        self.assertIsNotNone(previews[0].claim_span)

    def test_deterministic_claim_removal_requires_complete_paragraph(self):
        source = "Сервис не работает. Остальной контекст сохраняется."
        for before in ("не ", "Сервис не работает."):
            with self.subTest(before=before):
                fix = self.make_fix(
                    source,
                    before,
                    "",
                    safety_class="REMOVE_UNSUPPORTED_CLAIM",
                )
                finding = self.claim_finding(before)
                with self.assertRaisesRegex(
                    UnsafeContentChangeError,
                    "complete paragraph",
                ):
                    self.preview(
                        source,
                        [fix],
                        {"F-99": finding},
                        self.machine,
                    )

    def test_every_claim_removal_requires_claim_span(self):
        cases = [
            (
                "Сервис временно недоступен.",
                "",
                "REMOVE_UNSUPPORTED_CLAIM",
                "NOT_SUPPORTED_IN_PACKAGE",
            ),
            (
                "Сервис работает в пилоте.",
                "Сервис работает.",
                "REMOVE_UNSUPPORTED_PART",
                "PARTIALLY_SUPPORTED_IN_PACKAGE",
            ),
        ]
        for source, after, safety_class, claim_support in cases:
            with self.subTest(safety_class=safety_class):
                fix = self.make_fix(
                    source,
                    source,
                    after,
                    safety_class=safety_class,
                )
                with self.assertRaisesRegex(
                    UnsafeContentChangeError,
                    "claim_span",
                ):
                    self.preview(
                        source,
                        [fix],
                        {
                            "F-99": {
                                "resolution": "OPEN",
                                "claim_support": claim_support,
                            }
                        },
                        self.machine,
                    )

    def test_typography_rejects_removing_a_whitespace_boundary(self):
        source = "Рост составил 40 %."
        fix = self.make_fix(
            source,
            "40 %",
            "40%",
            safety_class="TYPOGRAPHY_ONLY",
        )
        with self.assertRaises(UnsafeContentChangeError):
            self.preview(
                source,
                [fix],
                {"F-99": "OPEN"},
                self.machine,
            )

    def test_typography_allowlist_accepts_only_spacing_changes(self):
        cases = [
            ("Сервис  работает.", "Сервис работает."),
            ("Сервис\u00a0работает.", "Сервис работает."),
            ("Сервис\tработает.", "Сервис работает."),
        ]
        for source, after in cases:
            with self.subTest(source=source):
                fix = self.make_fix(
                    source,
                    source,
                    after,
                    safety_class="TYPOGRAPHY_ONLY",
                )
                previews = self.preview(
                    source,
                    [fix],
                    {"F-99": "OPEN"},
                    self.machine,
                )
                self.assertEqual(previews[0].fix.status, "PREVIEWED")

    def test_typography_allowlist_rejects_punctuation_semantic_changes(self):
        cases = [
            (
                "Казнить, нельзя помиловать.",
                "Казнить нельзя, помиловать.",
            ),
            ("Результат: подтверждён.", "Результат подтверждён."),
            ("Первое; второе.", "Первое, второе."),
            ("Результат (подтверждён).", "Результат подтверждён."),
            ("Результат подтверждён.", "Результат подтверждён!"),
            ("Рост составил 40 %.", "Рост составил 40%."),
            ("Баланс – 20 рублей.", "Баланс –20 рублей."),
            ("Баланс – 20 рублей.", "Баланс -20 рублей."),
            ("У нас одна команда.", "У нас первая команда."),
            ("Это один вариант.", "Это первый вариант."),
        ]
        for source, after in cases:
            with self.subTest(after=after):
                fix = self.make_fix(
                    source,
                    source,
                    after,
                    safety_class="TYPOGRAPHY_ONLY",
                )
                with self.assertRaisesRegex(
                    UnsafeContentChangeError,
                    "horizontal-whitespace boundary|non-whitespace",
                ):
                    self.preview(
                        source,
                        [fix],
                        {"F-99": "OPEN"},
                        self.machine,
                    )

    def test_compound_numbers_dates_units_and_signs_cannot_change(self):
        cases = [
            ("Срок — двадцать пять минут", "Срок — тридцать пять минут"),
            ("Длина — 10 м", "Длина — 10 км"),
            ("Запуск — 1 мая", "Запуск — 1 июня"),
            ("Результат — –10 млн", "Результат — 10 млн"),
            ("Порог <10%.", "Порог >10%."),
            ("Сумма 10 тыс. ₽.", "Сумма 10 тыс. $."),
            ("Задержка 10 мс.", "Задержка 10 с."),
            ("Период — I полугодие.", "Период — V полугодие."),
        ]
        for before, after in cases:
            with self.subTest(before=before):
                fix = self.make_fix(before, before, after)
                with self.assertRaises(UnsafeContentChangeError):
                    self.preview(
                        before,
                        [fix],
                        {"F-99": "OPEN"},
                        self.machine,
                    )

    def test_numeric_fragment_cannot_pose_as_complete_claim(self):
        source = "Выручка выросла на 40%."
        fix = self.make_fix(
            source,
            "40%",
            "",
            safety_class="REMOVE_UNSUPPORTED_CLAIM",
        )
        with self.assertRaises(UnsafeContentChangeError):
            self.preview(
                source,
                [fix],
                {"F-99": self.claim_finding(source)},
                self.machine,
            )

    def test_arbitrary_fragment_cannot_pose_as_complete_claim(self):
        source = "Сервис стабильно работает."
        fix = self.make_fix(
            source,
            "стабильно ",
            "",
            safety_class="REMOVE_UNSUPPORTED_CLAIM",
        )
        with self.assertRaisesRegex(
            UnsafeContentChangeError,
            "complete claim span",
        ):
            self.preview(
                source,
                [fix],
                {"F-99": self.claim_finding(source)},
                self.machine,
            )

    def test_claim_removal_rejects_punctuation_only_span(self):
        for safety_class, scope in (
            ("REMOVE_UNSUPPORTED_CLAIM", "CLAIM"),
            ("REMOVE_UNSUPPORTED_PART", "SUBCLAIM"),
        ):
            with self.subTest(safety_class=safety_class):
                source = "Сервис, работает."
                fix = self.make_fix(
                    source,
                    ",",
                    "",
                    safety_class=safety_class,
                )
                finding = self.claim_finding(",", scope=scope)
                if safety_class == "REMOVE_UNSUPPORTED_PART":
                    finding["claim_support"] = (
                        "PARTIALLY_SUPPORTED_IN_PACKAGE"
                    )
                with self.assertRaisesRegex(
                    UnsafeContentChangeError,
                    "no claim content",
                ):
                    self.preview(
                        source,
                        [fix],
                        {"F-99": finding},
                        self.machine,
                    )

    def test_sensitive_subclaim_deletions_require_semantic_review(self):
        cases = [
            ("Сервис не работает", "Сервис работает", "не "),
            (
                "Результат не гарантирован",
                "Результат гарантирован",
                "не ",
            ),
            ("Рост только в пилоте", "Рост в пилоте", "только "),
            ("Не более 20%", "20%", "Не более "),
            (
                "Результат есть, но ограничен",
                "Результат есть, ограничен",
                "но ",
            ),
            ("Сервис иногда работает", "Сервис работает", "иногда "),
            ("Сервис частично работает", "Сервис работает", "частично "),
            ("Сервис обычно работает", "Сервис работает", "обычно "),
            (
                "Сервис предположительно работает",
                "Сервис работает",
                "предположительно ",
            ),
            ("Сервис возможно работает", "Сервис работает", "возможно "),
            (
                "Сервис потенциально работает",
                "Сервис работает",
                "потенциально ",
            ),
            ("Сервис редко работает", "Сервис работает", "редко "),
            ("Сервис временно работает", "Сервис работает", "временно "),
        ]
        for source, after, claim_exact in cases:
            with self.subTest(source=source):
                fix = self.make_fix(
                    source,
                    source,
                    after,
                    safety_class="REMOVE_UNSUPPORTED_PART",
                )
                finding = self.claim_finding(
                    claim_exact,
                    scope="SUBCLAIM",
                    claim_support="PARTIALLY_SUPPORTED_IN_PACKAGE",
                )
                previews = self.preview(
                    source,
                    [fix],
                    {"F-99": finding},
                    self.machine,
                )
                self.assertEqual(
                    previews[0].fix.eligibility,
                    "NEEDS_DECISION",
                )
                with self.assertRaisesRegex(
                    ValidationError,
                    "semantic confirmation",
                ):
                    approve_fixes(
                        previews,
                        self.machine,
                        ["FIX-99"],
                        semantic_confirmed_fix_ids=[],
                    )

    def test_numeric_claim_cannot_be_replaced_with_blank_paragraph(self):
        source = "Выручка выросла на 40%."
        fix = self.make_fix(
            source,
            source,
            "\n\n",
            safety_class="REMOVE_UNSUPPORTED_CLAIM",
        )
        with self.assertRaises(UnsafeContentChangeError):
            self.preview(
                source,
                [fix],
                {"F-99": self.claim_finding(source)},
                self.machine,
            )

    def test_linked_unsupported_numeric_subclaim_can_be_removed(self):
        source = (
            "Продажи выросли на 40%. "
            "Выручка составила 10 млн."
        )
        fix = self.make_fix(
            source,
            source,
            "Выручка составила 10 млн.",
            safety_class="REMOVE_UNSUPPORTED_PART",
        )
        finding = self.claim_finding(
            "Продажи выросли на 40%. ",
            scope="SUBCLAIM",
        )
        previews = self.preview(
            source,
            [fix],
            {"F-99": finding},
            self.machine,
        )
        approved = self.approve(previews)
        result = self.apply(
            source,
            approved,
            {"F-99": finding},
            self.machine,
        )
        self.assertEqual(result.text, "Выручка составила 10 млн.")

    def test_supported_url_forms_are_automatically_protected(self):
        for url in (
            "www.example.com/path",
            "mailto:editor@example.com",
            "//cdn.example.com/file",
        ):
            with self.subTest(url=url):
                source = f"Подробнее: {url}"
                fix = self.make_fix(
                    source,
                    url,
                    "",
                    safety_class="REMOVE_UNSUPPORTED_CLAIM",
                )
                with self.assertRaises(ProtectedFragmentError):
                    self.preview(
                        source,
                        [fix],
                        {"F-99": "OPEN"},
                        self.machine,
                    )

    def test_edit_around_unchanged_url_is_allowed(self):
        source = "Подробнее: https://example.com/path."
        fix = self.make_fix(
            source,
            source,
            "Подробнее — https://example.com/path!",
        )
        previews = self.preview(
            source,
            [fix],
            {"F-99": "OPEN"},
            self.machine,
        )
        self.assertEqual(previews[0].fix.status, "PREVIEWED")

    def test_edit_around_unchanged_brand_is_allowed(self):
        source = "Компания ACME работает."
        fix = self.make_fix(
            source,
            source,
            "Компания ACME работает!",
        )
        previews = self.preview(
            source,
            [fix],
            {"F-99": "OPEN"},
            self.machine,
        )
        self.assertEqual(previews[0].fix.status, "PREVIEWED")

    def test_protected_brand_cannot_be_duplicated(self):
        source = "Компания ACME работает."
        fix = self.make_fix(
            source,
            source,
            "Компания ACME ACME работает.",
        )
        with self.assertRaises(ProtectedFragmentError):
            self.preview(
                source,
                [fix],
                {"F-99": "OPEN"},
                self.machine,
            )

    def test_unmarked_uppercase_brand_is_automatically_protected(self):
        source = "Компания ACME работает."
        fix = self.make_fix(
            source,
            "ACME",
            "EVIL",
        )
        with self.assertRaises((ProtectedFragmentError, UnsafeContentChangeError)):
            self.preview(
                source,
                [fix],
                {"F-99": "OPEN"},
                self.machine,
            )

    def test_stronger_guarantee_and_new_paragraph_are_rejected(self):
        cases = [
            (
                "Сервис работает",
                "Сервис гарантирует безошибочную работу",
            ),
            (
                "Сервис работает",
                "Сервис работает\n\nБез ограничений",
            ),
        ]
        for before, after in cases:
            with self.subTest(after=after):
                fix = self.make_fix(before, before, after)
                with self.assertRaises(UnsafeContentChangeError):
                    self.preview(
                        before,
                        [fix],
                        {"F-99": "OPEN"},
                        self.machine,
                    )

    def test_card_payload_cannot_change_after_preview(self):
        preview = self.preview(
            self.source,
            self.fixes,
            self.findings,
            self.machine,
            ["FIX-01"],
        )[0]
        tampered = replace(
            preview,
            fix=replace(
                preview.fix,
                after="Сервис гарантирует безошибочную работу.",
            ),
        )
        with self.assertRaisesRegex(ValidationError, "payload changed"):
            approve_fixes([tampered], self.machine, [tampered.fix.id])

        tampered_manifest = replace(
            preview,
            protected_manifest_digest="sha256:" + ("0" * 64),
        )
        with self.assertRaisesRegex(ValidationError, "payload changed"):
            approve_fixes(
                [tampered_manifest],
                self.machine,
                [tampered_manifest.fix.id],
            )

    def test_crlf_source_rejects_noncanonical_protected_offsets(self):
        source = "Первый абзац.\r\n\r\nБренд LINE."
        before = "Бренд LINE"
        fix = self.make_fix(
            source,
            before,
            "Бренд Line",
            paragraph=2,
        )
        start = source.index(before)
        with self.assertRaises(SourceFormatError):
            self.preview(
                source,
                [fix],
                {"F-99": "OPEN"},
                self.machine,
                protected_spans=[
                    ProtectedSpan(start, start + len(before), "бренд")
                ],
            )

    def test_unknown_fix_and_finding_are_rejected(self):
        with self.assertRaises(UnknownFixError):
            self.preview(
                self.source,
                self.fixes,
                self.findings,
                self.machine,
                ["FIX-404"],
            )
        with self.assertRaises(UnknownFindingError):
            self.preview(
                self.source,
                self.fixes,
                self.findings,
                self.machine,
                ["FIX-07"],
            )

    def test_direct_proposed_to_applied_is_forbidden(self):
        with self.assertRaises(InvalidTransitionError):
            transition_fix(self.by_id["FIX-01"], "APPLIED", self.machine)

    def test_preview_then_approval_is_required(self):
        previews = self.preview(
            self.source,
            self.fixes,
            self.findings,
            self.machine,
            ["FIX-01"],
        )
        approved = self.approve([previews[0]])
        self.assertEqual(approved[0].fix.status, "APPROVED")
        self.assertEqual(approved[0].fix.eligibility, "NEEDS_DECISION")
        self.assertTrue(approved[0].semantic_confirmed)

        with self.assertRaises(InvalidTransitionError):
            self.apply(
                self.source,
                [previews[0]],
                self.findings,
                self.machine,
            )

    def test_approval_requires_explicit_confirmed_fix_ids(self):
        previews = self.preview(
            self.source,
            self.fixes,
            self.findings,
            self.machine,
            ["FIX-01", "FIX-02"],
        )
        with self.assertRaisesRegex(ValidationError, "explicit user-confirmed"):
            approve_fixes(previews, self.machine)
        approved = approve_fixes(
            previews,
            self.machine,
            ["FIX-02"],
            semantic_confirmed_fix_ids=["FIX-02"],
        )
        self.assertEqual(
            [receipt.fix.id for receipt in approved],
            ["FIX-02"],
        )

        forged_status = replace(
            previews[0],
            fix=replace(previews[0].fix, status="APPROVED"),
        )
        with self.assertRaisesRegex(ValidationError, "payload changed"):
            self.apply(
                self.source,
                [forged_status],
                self.findings,
                self.machine,
            )

    def test_semantic_approval_requires_separate_confirmation(self):
        previews = self.preview(
            self.source,
            self.fixes,
            self.findings,
            self.machine,
            ["FIX-01"],
        )
        self.assertEqual(previews[0].fix.eligibility, "NEEDS_DECISION")
        self.assertFalse(previews[0].semantic_confirmed)

        with self.assertRaisesRegex(
            ValidationError,
            "separate semantic confirmation",
        ):
            approve_fixes(
                previews,
                self.machine,
                ["FIX-01"],
            )

        approved = approve_fixes(
            previews,
            self.machine,
            ["FIX-01"],
            semantic_confirmed_fix_ids=["FIX-01"],
        )
        self.assertTrue(approved[0].semantic_confirmed)
        result = self.apply(
            self.source,
            approved,
            self.findings,
            self.machine,
        )
        self.assertEqual(result.outcomes[0].fix.status, "APPLIED")

        tampered = replace(approved[0], semantic_confirmed=False)
        with self.assertRaisesRegex(ValidationError, "payload changed"):
            self.apply(
                self.source,
                [tampered],
                self.findings,
                self.machine,
            )

    def test_apply_uses_original_spans_in_reverse_order(self):
        previews = self.preview(
            self.source,
            self.fixes,
            self.findings,
            self.machine,
            ["FIX-01", "FIX-02", "FIX-03"],
        )
        approved = self.approve(previews)
        result = self.apply(
            self.source,
            approved,
            self.findings,
            self.machine,
        )

        self.assertEqual(
            result.text,
            (
                "Контекст проекта.\n\n"
                "Результат формируется за две минуты. "
                "Результат формируется за две минуты.\n\n"
                "Сервис обслужил 150 тысяч посетителей.\n\n"
                "Финальный абзац."
            ),
        )
        self.assertEqual(
            [outcome.fix.status for outcome in result.outcomes],
            ["APPLIED", "APPLIED", "APPLIED"],
        )
        self.assertEqual(
            result.source_version,
            calculate_source_version(SourceMaterial.from_text(result.text)),
        )

    def test_apply_marks_stale_without_changing_text(self):
        preview = self.preview(
            self.source,
            self.fixes,
            self.findings,
            self.machine,
            ["FIX-01"],
        )
        approved = self.approve(preview)
        changed_source = self.source + "\n"
        result = self.apply(
            changed_source,
            approved,
            self.findings,
            self.machine,
        )
        self.assertEqual(result.text, changed_source)
        self.assertEqual(result.outcomes[0].fix.status, "STALE")

    def test_apply_marks_ambiguous_locator_as_conflict(self):
        approved_card_without_receipt = replace(
            self.by_id["FIX-04"],
            status="APPROVED",
        )
        with self.assertRaises(ValidationError):
            self.apply(
                self.source,
                [approved_card_without_receipt],
                self.findings,
                self.machine,
            )

    def test_apply_marks_overlapping_fixes_as_conflict(self):
        first = self.approve(
            self.preview(
                self.source,
                self.fixes,
                self.findings,
                self.machine,
                ["FIX-05"],
            )
        )
        second = self.approve(
            self.preview(
                self.source,
                self.fixes,
                self.findings,
                self.machine,
                ["FIX-06"],
            )
        )
        approved = first + second
        result = self.apply(
            self.source,
            approved,
            self.findings,
            self.machine,
        )
        self.assertEqual(result.text, self.source)
        self.assertEqual(
            {outcome.fix.status for outcome in result.outcomes},
            {"CONFLICT"},
        )

    def test_apply_skips_closed_finding(self):
        approved = self.approve(
            self.preview(
                self.source,
                self.fixes,
                self.findings,
                self.machine,
                ["FIX-01"],
            )
        )
        closed_findings = dict(self.findings)
        closed_findings["F-01"] = "RESOLVED"
        result = self.apply(
            self.source,
            approved,
            closed_findings,
            self.machine,
        )
        self.assertEqual(result.text, self.source)
        self.assertEqual(result.outcomes[0].fix.status, "SKIPPED")

    def test_apply_rechecks_protected_fragment(self):
        start = self.source.index("Контекст")
        protected = ProtectedSpan(
            start=start,
            end=start + len("Контекст"),
            kind="защищённый фрагмент",
        )
        preview = self.preview(
            self.source,
            self.fixes,
            self.findings,
            self.machine,
            ["FIX-01"],
            protected_spans=[protected],
        )
        approved = self.approve(preview)
        with self.assertRaises(ProtectedFragmentError):
            self.apply(
                self.source,
                approved,
                self.findings,
                self.machine,
                protected_spans=[],
            )

    def test_terminal_status_cannot_transition(self):
        for terminal_status in self.machine.terminal_statuses:
            terminal_fix = replace(self.by_id["FIX-01"], status=terminal_status)
            with self.subTest(status=terminal_status):
                with self.assertRaises(InvalidTransitionError):
                    transition_fix(terminal_fix, "PREVIEWED", self.machine)

    def test_protected_token_cannot_be_embedded_in_a_new_name(self):
        source = "Продукт acmebrand работает."
        before = "acmebrand"
        start = source.index(before)
        fix = self.make_fix(source, before, "acmebrandPlus")
        with self.assertRaises(ProtectedFragmentError):
            self.preview(
                source,
                [fix],
                {"F-99": "OPEN"},
                self.machine,
                protected_spans=[
                    ProtectedSpan(start, start + len(before), "BRAND")
                ],
            )

    def test_redistributed_line_breaks_cannot_create_a_paragraph(self):
        cases = [
            (
                "первая\nвторая\nтретья",
                "первая\n\nвторая третья",
            ),
            (
                "Первая\nстрока.",
                "Первая строка\n.",
            ),
        ]
        for source, after in cases:
            with self.subTest(after=after):
                fix = self.make_fix(source, source, after)
                with self.assertRaisesRegex(
                    UnsafeContentChangeError,
                    "paragraph or line boundaries",
                ):
                    self.preview(
                        source,
                        [fix],
                        {"F-99": "OPEN"},
                        self.machine,
                    )

    def test_semantic_predicate_changes_and_new_entities_are_not_language_fixes(
        self,
    ):
        cases = [
            ("Сервис гарантирует ответ", "Сервис гарантирует прибыль"),
            ("Сервис работает", "Сервис исключает ошибки"),
            ("Сервис работает", "Сервис GigaChat работает"),
        ]
        for before, after in cases:
            with self.subTest(after=after):
                fix = self.make_fix(before, before, after)
                with self.assertRaises(UnsafeContentChangeError):
                    self.preview(
                        before,
                        [fix],
                        {"F-99": "OPEN"},
                        self.machine,
                    )

    def test_language_fix_cannot_reverse_meaning_with_negation(self):
        source = "Решение выгодно клиенту."
        fix = self.make_fix(
            source,
            "выгодно",
            "невыгодно",
        )
        with self.assertRaisesRegex(
            UnsafeContentChangeError,
            "changes negation",
        ):
            self.preview(
                source,
                [fix],
                {"F-99": "OPEN"},
                self.machine,
            )

    def test_attribution_must_exist_as_one_contiguous_source_fragment(self):
        source = (
            "По данным внутреннего отчёта сделан вывод.\n\n"
            "По итогам встречи отчёт обновили.\n\n"
            "Результат подтверждён."
        )
        fix = self.make_fix(
            source,
            "Результат подтверждён.",
            "По данным отчёта результат подтверждён.",
            safety_class="ADD_EXISTING_ATTRIBUTION",
            paragraph=3,
        )
        with self.assertRaisesRegex(
            UnsafeContentChangeError,
            "not a contiguous source fragment",
        ):
            self.preview(
                source,
                [fix],
                {"F-99": "OPEN"},
                self.machine,
            )

    def test_exact_existing_attribution_still_reaches_editor_preview(self):
        source = (
            "По данным отчёта сделан вывод.\n\n"
            "Результат подтверждён."
        )
        fix = self.make_fix(
            source,
            "Результат подтверждён.",
            "По данным отчёта результат подтверждён.",
            safety_class="ADD_EXISTING_ATTRIBUTION",
            paragraph=2,
        )
        previews = self.preview(
            source,
            [fix],
            {"F-99": "OPEN"},
            self.machine,
        )
        self.assertEqual(previews[0].fix.eligibility, "NEEDS_DECISION")
        self.assertFalse(previews[0].semantic_confirmed)

    def test_weakening_requires_exact_supported_replacement(self):
        source = "Результат вырос благодаря сервису."
        fix = self.make_fix(
            source,
            source,
            "Сервис мог повлиять на результат.",
            safety_class="WEAKEN_TO_SUPPORTED",
        )
        finding = {
            "resolution": "OPEN",
            "claim_support": "PARTIALLY_SUPPORTED_IN_PACKAGE",
        }
        with self.assertRaisesRegex(
            UnsafeContentChangeError,
            "exact supported wording",
        ):
            self.preview(
                source,
                [fix],
                {"F-99": finding},
                self.machine,
            )

        finding["supported_replacement"] = fix.after
        previews = self.preview(
            source,
            [fix],
            {"F-99": finding},
            self.machine,
        )
        self.assertEqual(previews[0].fix.eligibility, "NEEDS_DECISION")

    def test_sign_fraction_month_and_quarter_changes_are_not_safe(self):
        cases = [
            ("Показатель – 10", "Показатель 10"),
            ("Показатель -$10", "Показатель $10"),
            ("Срок — тремя днями", "Срок — четырьмя днями"),
            ("Запуск в мае", "Запуск в июне"),
            ("Запуск в I квартале", "Запуск в V квартале"),
        ]
        for before, after in cases:
            with self.subTest(before=before):
                fix = self.make_fix(
                    before,
                    before,
                    after,
                    safety_class="WEAKEN_TO_SUPPORTED",
                )
                with self.assertRaises(UnsafeContentChangeError):
                    self.preview(
                        before,
                        [fix],
                        {
                            "F-99": {
                                "resolution": "OPEN",
                                "claim_support": (
                                    "PARTIALLY_SUPPORTED_IN_PACKAGE"
                                ),
                            }
                        },
                        self.machine,
                    )

        fraction_source = "Доля составила ½."
        fraction_fix = self.make_fix(
            fraction_source,
            fraction_source,
            "",
            safety_class="REMOVE_UNSUPPORTED_CLAIM",
        )
        with self.assertRaisesRegex(
            UnsafeContentChangeError,
            "claim_span",
        ):
            self.preview(
                fraction_source,
                [fraction_fix],
                {
                    "F-99": {
                        "resolution": "OPEN",
                        "claim_support": "NOT_SUPPORTED_IN_PACKAGE",
                    }
                },
                self.machine,
            )

    def test_equivalent_quantity_format_and_inflection_are_safe(self):
        cases = [
            ("Объём — 150 тыс.", "Объём — 150 000"),
            ("Получено 2 заявка.", "Получено 2 заявки."),
            ("Рост составил 40,0%.", "Рост составил 40%."),
            ("Сумма — 1 000,00 ₽.", "Сумма — 1000 ₽."),
        ]
        for before, after in cases:
            with self.subTest(before=before):
                fix = self.make_fix(before, before, after)
                previews = self.preview(
                    before,
                    [fix],
                    {"F-99": "OPEN"},
                    self.machine,
                )
                self.assertEqual(previews[0].fix.status, "PREVIEWED")

    def test_duplicate_quantity_is_removed_from_linked_subclaim_only(self):
        source = "Неподтверждено 40%, подтверждено 40%."
        fix = self.make_fix(
            source,
            source,
            "подтверждено 40%.",
            safety_class="REMOVE_UNSUPPORTED_PART",
        )
        finding = self.claim_finding(
            "Неподтверждено 40%, ",
            scope="SUBCLAIM",
            claim_support="PARTIALLY_SUPPORTED_IN_PACKAGE",
        )
        previews = self.preview(
            source,
            [fix],
            {"F-99": finding},
            self.machine,
        )
        self.assertEqual(previews[0].fix.status, "PREVIEWED")

    def test_supported_claim_cannot_be_removed(self):
        source = "Выручка выросла на 40%."
        fix = self.make_fix(
            source,
            source,
            "",
            safety_class="REMOVE_UNSUPPORTED_CLAIM",
        )
        finding = self.claim_finding(
            source,
            claim_support="SUPPORTED_IN_PACKAGE",
        )
        with self.assertRaisesRegex(
            UnsafeContentChangeError,
            "fully unsupported",
        ):
            self.preview(
                source,
                [fix],
                {"F-99": finding},
                self.machine,
            )

    def test_confirmed_quantity_allows_equivalent_formatting_only(self):
        source = "Диапазон — 1–2 минуты."
        protected_text = "1–2 минуты"
        start = source.index(protected_text)
        fix = self.make_fix(
            source,
            source,
            "Диапазон — одну-две минуты.",
        )
        previews = self.preview(
            source,
            [fix],
            {"F-99": "OPEN"},
            self.machine,
            protected_spans=[
                ProtectedSpan(
                    start,
                    start + len(protected_text),
                    "CONFIRMED_QUANTITY",
                )
            ],
        )
        self.assertEqual(previews[0].fix.status, "PREVIEWED")


if __name__ == "__main__":
    unittest.main()
