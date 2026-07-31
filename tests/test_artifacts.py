import copy
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from validate_artifacts import (  # noqa: E402
    ArtifactValidationError,
    apply_operations,
    determine_approval_status,
    determine_content_status,
    expected_editorial_readiness,
    load_json,
    matrix_readiness,
    validate_audit_fixture,
    validate_negative_catalog,
    validate_negative_safe_fix_catalog,
    validate_readiness_matrix,
    validate_repository,
    validate_safe_fix_machine,
    validate_state_model,
)


STATE_MODEL = ROOT / "references" / "state-model.json"
READINESS_MATRIX = (
    ROOT / "references" / "editorial-readiness-matrix.json"
)
SAFE_FIX_MACHINE = (
    ROOT / "references" / "safe-fix-state-machine.json"
)
VALID_AUDIT = ROOT / "tests" / "fixtures" / "valid-audit.json"
NEGATIVE_CASES = (
    ROOT / "tests" / "fixtures" / "negative-artifact-cases.json"
)
NEGATIVE_SAFE_FIX_CASES = (
    ROOT / "tests" / "fixtures" / "negative-safe-fix-cases.json"
)
VALIDATOR = ROOT / "scripts" / "validate_artifacts.py"


class CanonicalArtifactTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.state_model = load_json(STATE_MODEL)
        cls.readiness_matrix = load_json(READINESS_MATRIX)
        cls.safe_fix_machine = load_json(SAFE_FIX_MACHINE)

    def test_state_model_is_valid(self):
        validate_state_model(self.state_model)
        self.assertEqual(self.state_model["schema_version"], "1.1")
        self.assertGreaterEqual(len(self.state_model["namespaces"]), 25)

    def test_same_code_can_exist_in_multiple_namespaces(self):
        namespaces = self.state_model["namespaces"]
        self.assertIn("PARTIAL", namespaces["input_status"]["values"])
        self.assertIn("PARTIAL", namespaces["criterion_state"]["values"])
        self.assertIn("PARTIAL", namespaces["check_status"]["values"])

    def test_human_gate_is_not_a_severity(self):
        severities = self.state_model["namespaces"]["finding_severity"][
            "values"
        ]
        self.assertNotIn("HUMAN_GATE", severities)

    def test_unknown_enum_is_rejected(self):
        audit = load_json(VALID_AUDIT)
        audit["findings"][0]["severity"] = "EXTREME"
        with self.assertRaisesRegex(
            ArtifactValidationError,
            "unknown finding_severity code",
        ):
            validate_audit_fixture(
                audit,
                self.state_model,
                self.readiness_matrix,
            )

    def test_readiness_matrix_has_all_sixteen_combinations(self):
        validate_readiness_matrix(self.readiness_matrix, self.state_model)
        self.assertEqual(
            self.readiness_matrix["evaluation_policy"]["rule_selection"],
            "FIRST_MATCH_WINS",
        )
        self.assertEqual(
            self.readiness_matrix["evaluation_policy"]["matrix_match"],
            "EXACTLY_ONE",
        )
        rows = self.readiness_matrix["matrix"]
        pairs = {
            (row["content_status"], row["approval_status"]) for row in rows
        }
        self.assertEqual(len(rows), 16)
        self.assertEqual(len(pairs), 16)

    def test_readiness_input_contract_is_enforced(self):
        approval_contract = self.readiness_matrix["input_contract"][
            "fields"
        ]["approvals"]
        self.assertEqual(
            approval_contract["item_required_fields"],
            ["id", "subject", "owner", "confirmed", "basis"],
        )
        self.assertEqual(
            approval_contract["non_empty_text_fields"],
            ["subject", "owner", "basis"],
        )
        mutated = copy.deepcopy(self.readiness_matrix)
        mutated["input_contract"]["fields"]["approvals"][
            "confirmed_type"
        ] = "STRING"
        with self.assertRaisesRegex(
            ArtifactValidationError,
            "approval registry contract",
        ):
            validate_readiness_matrix(mutated, self.state_model)

    def test_open_blocker_precedes_unavailable_input(self):
        findings = [{"severity": "BLOCKER", "resolution": "OPEN"}]
        self.assertEqual(
            determine_content_status(
                findings,
                input_status="BLOCKED",
                mandatory_criteria_not_assessed=1,
            ),
            "REVISION_REQUIRED",
        )

    def test_open_important_finding_requires_revision(self):
        findings = [{"severity": "IMPORTANT", "resolution": "OPEN"}]
        self.assertEqual(
            determine_content_status(
                findings,
                input_status="COMPLETE",
                mandatory_criteria_not_assessed=0,
            ),
            "REVISION_REQUIRED",
        )

    def test_unavailable_critical_input_produces_unknown_readiness(self):
        content_status = determine_content_status(
            [],
            input_status="BLOCKED",
            mandatory_criteria_not_assessed=1,
        )
        self.assertEqual(content_status, "BLOCKED_BY_INPUT")
        for approval_status in (
            "NOT_PROVIDED",
            "NOT_REQUIRED",
            "CONFIRMED",
            "DECISION_REQUIRED",
        ):
            with self.subTest(approval_status=approval_status):
                self.assertEqual(
                    matrix_readiness(
                        self.readiness_matrix,
                        content_status,
                        approval_status,
                    ),
                    "UNKNOWN",
                )

    def test_blocked_input_requires_an_unassessed_mandatory_criterion(self):
        self.assertEqual(
            determine_content_status(
                [],
                input_status="COMPLETE",
                mandatory_criteria_not_assessed=1,
            ),
            "READY",
        )
        self.assertEqual(
            determine_content_status(
                [],
                input_status="BLOCKED",
                mandatory_criteria_not_assessed=0,
            ),
            "READY",
        )

    def test_ready_content_without_approval_is_conditional(self):
        self.assertEqual(
            matrix_readiness(
                self.readiness_matrix,
                "READY",
                "NOT_PROVIDED",
            ),
            "CONDITIONAL",
        )
        blocking_gate = {
            "status": "OPEN",
            "blocks_readiness": True,
        }
        approval_status = determine_approval_status(
            [blocking_gate],
            user_declared_approvals_not_required=False,
            approvals=[{"id": "APR-01", "confirmed": True}],
        )
        self.assertEqual(approval_status, "DECISION_REQUIRED")
        self.assertEqual(
            matrix_readiness(
                self.readiness_matrix,
                "READY",
                approval_status,
            ),
            "CONDITIONAL",
        )

    def test_confirmed_requires_non_empty_approval_inventory(self):
        self.assertEqual(
            determine_approval_status(
                [],
                user_declared_approvals_not_required=False,
                approvals=[],
            ),
            "NOT_PROVIDED",
        )
        self.assertEqual(
            determine_approval_status(
                [],
                user_declared_approvals_not_required=False,
                approvals=[
                    {"id": "APR-01", "confirmed": True},
                    {"id": "APR-02", "confirmed": True},
                ],
            ),
            "CONFIRMED",
        )

    def test_ready_content_with_resolved_approvals_is_ready(self):
        for approval_status in ("CONFIRMED", "NOT_REQUIRED"):
            with self.subTest(approval_status=approval_status):
                self.assertEqual(
                    expected_editorial_readiness(
                        "READY_WITH_NOTES",
                        approval_status,
                    ),
                    "READY",
                )
                self.assertEqual(
                    matrix_readiness(
                        self.readiness_matrix,
                        "READY_WITH_NOTES",
                        approval_status,
                    ),
                    "READY",
                )

    def test_safe_fix_machine_is_preview_first(self):
        validate_safe_fix_machine(
            self.safe_fix_machine,
            self.state_model,
        )
        self.assertEqual(
            self.safe_fix_machine["transitions"]["PROPOSED"],
            ["PREVIEWED"],
        )
        self.assertNotIn(
            "APPLIED",
            self.safe_fix_machine["transitions"]["PROPOSED"],
        )


class FixtureAndRepositoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.state_model = load_json(STATE_MODEL)
        cls.readiness_matrix = load_json(READINESS_MATRIX)
        cls.valid_audit = load_json(VALID_AUDIT)
        cls.negative_cases = load_json(NEGATIVE_CASES)
        cls.negative_safe_fix_cases = load_json(NEGATIVE_SAFE_FIX_CASES)

    def test_valid_internal_audit_fixture(self):
        validate_audit_fixture(
            self.valid_audit,
            self.state_model,
            self.readiness_matrix,
        )

    def test_finding_requires_complete_non_empty_editorial_fields(self):
        for field in ("location", "fragment", "problem", "risk", "action"):
            with self.subTest(field=field):
                audit = copy.deepcopy(self.valid_audit)
                audit["findings"][0][field] = "  "
                with self.assertRaisesRegex(
                    ArtifactValidationError,
                    rf"findings\[0\]\.{field} must be a non-empty string",
                ):
                    validate_audit_fixture(
                        audit,
                        self.state_model,
                        self.readiness_matrix,
                    )

    def test_finding_rule_ids_must_be_unique(self):
        audit = copy.deepcopy(self.valid_audit)
        audit["findings"][0]["rule_ids"] = ["LANG-01", "LANG-01"]
        with self.assertRaisesRegex(
            ArtifactValidationError,
            "duplicate rule IDs",
        ):
            validate_audit_fixture(
                audit,
                self.state_model,
                self.readiness_matrix,
            )

    def test_gate_requires_question_confirmation_and_consistent_note(self):
        base_gate = {
            "id": "GATE-01",
            "question": "Можно ли закрыть вопрос?",
            "owner": "EDITOR",
            "status": "OPEN",
            "blocks_readiness": False,
            "related_findings": [],
            "required_confirmation": "Решение редактора",
            "resolution_note": None,
        }
        invalid_values = (
            ("question", "", r"gates\[0\]\.question"),
            (
                "required_confirmation",
                " ",
                r"gates\[0\]\.required_confirmation",
            ),
            (
                "resolution_note",
                "Решение ещё не принято.",
                "OPEN gate requires resolution_note=null",
            ),
        )
        for field, value, expected_error in invalid_values:
            with self.subTest(field=field):
                audit = copy.deepcopy(self.valid_audit)
                gate = copy.deepcopy(base_gate)
                gate[field] = value
                audit["gates"] = [gate]
                with self.assertRaisesRegex(
                    ArtifactValidationError,
                    expected_error,
                ):
                    validate_audit_fixture(
                        audit,
                        self.state_model,
                        self.readiness_matrix,
                    )

        audit = copy.deepcopy(self.valid_audit)
        open_gate_without_note = copy.deepcopy(base_gate)
        del open_gate_without_note["resolution_note"]
        audit["gates"] = [open_gate_without_note]
        with self.assertRaisesRegex(
            ArtifactValidationError,
            "OPEN gate requires resolution_note=null",
        ):
            validate_audit_fixture(
                audit,
                self.state_model,
                self.readiness_matrix,
            )

        audit = copy.deepcopy(self.valid_audit)
        resolved_gate = copy.deepcopy(base_gate)
        resolved_gate["status"] = "RESOLVED"
        audit["gates"] = [resolved_gate]
        with self.assertRaisesRegex(
            ArtifactValidationError,
            r"gates\[0\]\.resolution_note must be a non-empty string",
        ):
            validate_audit_fixture(
                audit,
                self.state_model,
                self.readiness_matrix,
            )

    def test_approval_card_requires_complete_inventory_fields(self):
        approval = {
            "id": "APR-01",
            "subject": "Результаты кейса",
            "owner": "Клиент",
            "confirmed": True,
            "basis": "Письмо клиента от 01.07.2026",
        }
        for field in ("subject", "owner", "basis"):
            with self.subTest(field=field):
                audit = copy.deepcopy(self.valid_audit)
                incomplete = copy.deepcopy(approval)
                incomplete[field] = ""
                audit["approvals"] = [incomplete]
                with self.assertRaisesRegex(
                    ArtifactValidationError,
                    rf"approvals\[0\]\.{field} must be a non-empty string",
                ):
                    validate_audit_fixture(
                        audit,
                        self.state_model,
                        self.readiness_matrix,
                    )

    def test_confirmed_audit_has_real_matching_approval_cards(self):
        audit = copy.deepcopy(self.valid_audit)
        audit["approvals"] = [
            {
                "id": "APR-01",
                "subject": "Результаты кейса",
                "owner": "Клиент",
                "confirmed": True,
                "basis": "Письмо клиента от 01.07.2026",
            }
        ]
        audit["mandatory_approvals_total"] = 1
        audit["mandatory_approvals_confirmed"] = 1
        audit["summary"]["approval_status"] = "CONFIRMED"
        audit["summary"]["editorial_readiness"] = "READY"
        validate_audit_fixture(
            audit,
            self.state_model,
            self.readiness_matrix,
        )

    def test_allowed_exception_requires_resolved_editor_gate(self):
        audit = copy.deepcopy(self.valid_audit)
        finding = audit["findings"][0]
        finding.update(
            {
                "rule_ids": ["PUB-16"],
                "resolution": "ACCEPTED_EXCEPTION",
                "requires_human_decision": True,
                "gate_ids": ["GATE-01"],
                "exception_allowed_by_rule": True,
            }
        )
        audit["gates"] = [
            {
                "id": "GATE-01",
                "question": "Принять обоснованное отклонение от ориентира?",
                "owner": "EDITOR",
                "status": "RESOLVED",
                "blocks_readiness": False,
                "related_findings": ["F-01"],
                "required_confirmation": "Решение редактора",
                "resolution_note": "Длина оправдана структурой материала.",
            }
        ]
        audit["summary"]["counts"] = {
            "blockers": 0,
            "important": 0,
            "suggestions": 0,
            "open_gates": 0,
            "safe_fixes": 0,
        }
        validate_audit_fixture(
            audit,
            self.state_model,
            self.readiness_matrix,
        )

    def test_each_negative_artifact_case_is_rejected(self):
        validate_negative_catalog(
            self.negative_cases,
            state_model=self.state_model,
            readiness_matrix=self.readiness_matrix,
        )

    def test_negative_case_cli_exits_nonzero(self):
        for case in self.negative_cases:
            with self.subTest(case=case["id"]):
                result = subprocess.run(
                    [
                        sys.executable,
                        str(VALIDATOR),
                        "--negative-case",
                        case["id"],
                    ],
                    cwd=ROOT,
                    capture_output=True,
                    check=False,
                    text=True,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(
                    case["expected_error"],
                    result.stderr,
                )

    def test_each_negative_safe_fix_case_is_rejected(self):
        validate_negative_safe_fix_catalog(self.negative_safe_fix_cases)

    def test_negative_safe_fix_case_cli_exits_nonzero(self):
        for case in self.negative_safe_fix_cases:
            with self.subTest(case=case["id"]):
                result = subprocess.run(
                    [
                        sys.executable,
                        str(VALIDATOR),
                        "--negative-safe-fix-case",
                        case["id"],
                    ],
                    cwd=ROOT,
                    capture_output=True,
                    check=False,
                    text=True,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(
                    case["expected_error"],
                    result.stderr,
                )

    def test_missing_matrix_row_is_rejected(self):
        case = next(
            case
            for case in self.negative_cases
            if case["id"] == "incomplete_readiness_matrix"
        )
        invalid = apply_operations(
            self.readiness_matrix,
            case["operations"],
        )
        with self.assertRaisesRegex(
            ArtifactValidationError,
            "matrix does not cover",
        ):
            validate_readiness_matrix(invalid, self.state_model)

    def test_repository_artifacts_validate_together(self):
        validate_repository()


if __name__ == "__main__":
    unittest.main()
