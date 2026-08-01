import json
import os
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "scripts" / "safe_fix_cli.py"
SOURCE_SNAPSHOT = ROOT / "references" / "source-snapshot.json"


class SafeFixCliTests(unittest.TestCase):
    maxDiff = None

    def run_cli(
        self,
        command,
        payload=None,
        *,
        raw_input=None,
        input_path=None,
        output_path=None,
        env_overrides=None,
    ):
        args = [sys.executable, str(CLI), command]
        if input_path is not None:
            args.extend(["--input", str(input_path)])
        if output_path is not None:
            args.extend(["--output", str(output_path)])
        if raw_input is None and payload is not None:
            raw_input = json.dumps(payload, ensure_ascii=False)
        environment = os.environ.copy()
        environment["PYTHONPYCACHEPREFIX"] = "/tmp/b2b-cli-test-pycache"
        if env_overrides is not None:
            environment.update(env_overrides)
        return subprocess.run(
            args,
            cwd=ROOT,
            input=raw_input,
            text=True,
            capture_output=True,
            check=False,
            env=environment,
        )

    def parse_success(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        return json.loads(result.stdout)

    def parse_error(self, result):
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        return json.loads(result.stderr)

    def make_snapshot(self, text):
        return self.parse_success(
            self.run_cli(
                "snapshot",
                {
                    "input_type": "TEXT",
                    "text": text,
                },
            )
        )

    def workflow_records(self, snapshot):
        before = " без сбоев"
        findings = {
            "F-01": {
                "resolution": "OPEN",
                "claim_support": "PARTIALLY_SUPPORTED_IN_PACKAGE",
            }
        }
        fixes = [
            {
                "id": "FIX-01",
                "finding_id": "F-01",
                "source_version": snapshot["source_version"],
                "locator": {
                    "paragraph": 2,
                    "exact": before,
                    "occurrence": 1,
                },
                "before": before,
                "after": "",
                "safety_class": "REMOVE_UNSUPPORTED_PART",
                "eligibility": "SAFE",
                "status": "PROPOSED",
            }
        ]
        return findings, fixes

    def approved_workflow(
        self,
        text="Контекст.\n\nСервис работает без сбоев.",
    ):
        snapshot = self.make_snapshot(text)
        findings, fixes = self.workflow_records(snapshot)
        preview = self.parse_success(
            self.run_cli(
                "preview",
                {
                    "source_snapshot": snapshot,
                    "findings": findings,
                    "fixes": fixes,
                    "requested_fix_ids": ["FIX-01"],
                },
            )
        )
        approval = self.parse_success(
            self.run_cli(
                "approve",
                {
                    **preview,
                    "confirmed_fix_ids": ["FIX-01"],
                    "semantic_confirmed_fix_ids": [],
                },
            )
        )
        return snapshot, findings, fixes, preview, approval

    def test_snapshot_is_canonical_and_paragraph_offsets_are_reproducible(self):
        result = self.make_snapshot(
            "Первый.\r\n\r\nВторая\nстрока.\r\n"
        )

        self.assertEqual(result["schema_version"], "1.1.1")
        self.assertEqual(result["input_type"], "TEXT")
        self.assertEqual(result["extraction_basis"], "USER_TEXT")
        self.assertEqual(result["index_unit"], "UNICODE_CODE_POINT")
        self.assertEqual(
            result["text"],
            "Первый.\n\nВторая\nстрока.\n",
        )
        self.assertRegex(result["source_version"], r"^sha256:[0-9a-f]{64}$")
        self.assertEqual(
            result["paragraphs"],
            [
                {
                    "id": "paragraph-1",
                    "start": 0,
                    "end": 7,
                    "text": "Первый.",
                },
                {
                    "id": "paragraph-2",
                    "start": 9,
                    "end": 23,
                    "text": "Вторая\nстрока.",
                },
            ],
        )
        self.assertEqual(result["protected_spans"], [])

        repeated = self.make_snapshot(result["text"])
        self.assertEqual(repeated, result)

    def test_snapshot_supports_input_and_output_files(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            input_path = Path(temp_dir) / "request.json"
            output_path = Path(temp_dir) / "snapshot.json"
            input_path.write_text(
                json.dumps(
                    {"input_type": "TEXT", "text": "Текст."},
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )

            result = self.run_cli(
                "snapshot",
                input_path=input_path,
                output_path=output_path,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, "")
            snapshot = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertEqual(snapshot["text"], "Текст.")

    def test_snapshot_preserves_explicit_protected_spans(self):
        snapshot = self.parse_success(
            self.run_cli(
                "snapshot",
                {
                    "input_type": "TEXT",
                    "text": "Бренд ACME.",
                    "protected_spans": [
                        {"start": 6, "end": 10, "kind": "CONFIRMED_BRAND"}
                    ],
                },
            )
        )

        self.assertEqual(
            snapshot["protected_spans"],
            [{"start": 6, "end": 10, "kind": "CONFIRMED_BRAND"}],
        )

    def test_snapshot_declares_code_point_offsets_for_astral_text(self):
        snapshot = self.parse_success(
            self.run_cli(
                "snapshot",
                {
                    "input_type": "TEXT",
                    "text": "😀xsecretz",
                    "protected_spans": [
                        {"start": 2, "end": 8, "kind": "SECRET"}
                    ],
                },
            )
        )

        self.assertEqual(snapshot["index_unit"], "UNICODE_CODE_POINT")
        self.assertEqual(
            snapshot["protected_spans"],
            [{"start": 2, "end": 8, "kind": "SECRET"}],
        )

    def test_only_empty_lf_lines_split_paragraphs(self):
        text = "A\u2028\nB\u0085C"

        snapshot = self.make_snapshot(text)

        self.assertEqual(
            snapshot["paragraphs"],
            [
                {
                    "id": "paragraph-1",
                    "start": 0,
                    "end": len(text),
                    "text": text,
                }
            ],
        )

    def test_canonical_source_snapshot_fixture_is_accepted(self):
        snapshot = json.loads(SOURCE_SNAPSHOT.read_text(encoding="utf-8"))

        preview = self.parse_success(
            self.run_cli(
                "preview",
                {
                    "source_snapshot": snapshot,
                    "findings": {},
                    "fixes": [],
                },
            )
        )

        self.assertEqual(preview["source_snapshot"], snapshot)
        self.assertEqual(preview["previews"], [])

        noncanonical = deepcopy(snapshot)
        noncanonical["future_snapshot_field"] = True
        error = self.parse_error(
            self.run_cli(
                "preview",
                {
                    "source_snapshot": noncanonical,
                    "findings": {},
                    "fixes": [],
                },
            )
        )
        self.assertEqual(error["error"]["code"], "INVALID_INPUT")
        self.assertIn("future_snapshot_field", error["error"]["message"])

    def test_subprocess_end_to_end_snapshot_preview_approve_apply(self):
        snapshot, findings, _, preview, approval = self.approved_workflow()

        self.assertEqual(preview["previews"][0]["fix"]["status"], "PREVIEWED")
        self.assertEqual(
            approval["approvals"][0]["fix"]["status"],
            "APPROVED",
        )
        self.assertEqual(approval["confirmed_fix_ids"], ["FIX-01"])
        self.assertEqual(approval["semantic_confirmed_fix_ids"], [])

        applied = self.parse_success(self.run_cli("apply", approval))

        self.assertEqual(
            applied["text"],
            "Контекст.\n\nСервис работает.",
        )
        self.assertNotEqual(applied["source_version"], snapshot["source_version"])
        self.assertEqual(
            applied["outcomes"][0]["fix"]["status"],
            "APPLIED",
        )
        self.assertEqual(applied["outcomes"][0]["message"], "Fix applied")
        self.assertEqual(
            applied["paragraphs"][1]["text"],
            "Сервис работает.",
        )
        self.assertEqual(applied["input_type"], "TEXT")
        self.assertEqual(applied["extraction_basis"], "USER_TEXT")
        self.assertEqual(applied["index_unit"], "UNICODE_CODE_POINT")
        self.assertEqual(approval["findings"], findings)

    def test_apply_reports_stale_source_without_modifying_it(self):
        _, findings, _, _, approval = self.approved_workflow()
        changed_snapshot = self.make_snapshot(
            "Контекст изменён.\n\n"
            "Сервис работает без сбоев."
        )
        stale_request = {
            **approval,
            "source_snapshot": changed_snapshot,
            "findings": findings,
        }

        result = self.parse_success(self.run_cli("apply", stale_request))

        self.assertEqual(result["text"], changed_snapshot["text"])
        self.assertEqual(result["source_version"], changed_snapshot["source_version"])
        self.assertEqual(result["outcomes"][0]["fix"]["status"], "STALE")
        self.assertIn("changed", result["outcomes"][0]["message"])

    def test_apply_requires_confirmation_lists_from_approve_output(self):
        *_, approval = self.approved_workflow()

        for field_name in (
            "confirmed_fix_ids",
            "semantic_confirmed_fix_ids",
        ):
            with self.subTest(field_name=field_name):
                tampered = deepcopy(approval)
                tampered.pop(field_name)
                error = self.parse_error(self.run_cli("apply", tampered))
                self.assertEqual(error["error"]["code"], "INVALID_INPUT")
                self.assertIn(field_name, error["error"]["message"])

        mismatched = deepcopy(approval)
        mismatched["confirmed_fix_ids"] = ["FIX-999"]
        error = self.parse_error(self.run_cli("apply", mismatched))
        self.assertEqual(error["error"]["code"], "INVALID_INPUT")
        self.assertIn("exactly match", error["error"]["message"])

    def test_malformed_receipt_type_is_a_structured_error(self):
        *_, approval = self.approved_workflow()
        approval["approvals"][0]["start"] = "0"

        error = self.parse_error(self.run_cli("apply", approval))

        self.assertEqual(error["error"]["code"], "INVALID_INPUT")
        self.assertIn("bounds must be integers", error["error"]["message"])

    def test_approve_rejects_unconfirmed_fix_id(self):
        snapshot = self.make_snapshot(
            "Контекст.\n\nСервис работает без сбоев."
        )
        findings, fixes = self.workflow_records(snapshot)
        preview = self.parse_success(
            self.run_cli(
                "preview",
                {
                    "source_snapshot": snapshot,
                    "findings": findings,
                    "fixes": fixes,
                },
            )
        )

        error = self.parse_error(
            self.run_cli(
                "approve",
                {
                    **preview,
                    "confirmed_fix_ids": [],
                    "semantic_confirmed_fix_ids": [],
                },
            )
        )

        self.assertEqual(error["error"]["code"], "VALIDATION_ERROR")
        self.assertIn("confirmed_fix_ids", error["error"]["message"])

    def test_deterministic_approve_does_not_require_semantic_field(self):
        snapshot = self.make_snapshot(
            "Контекст.\n\nСервис работает без сбоев."
        )
        findings, fixes = self.workflow_records(snapshot)
        preview = self.parse_success(
            self.run_cli(
                "preview",
                {
                    "source_snapshot": snapshot,
                    "findings": findings,
                    "fixes": fixes,
                },
            )
        )

        approval = self.parse_success(
            self.run_cli(
                "approve",
                {
                    **preview,
                    "confirmed_fix_ids": ["FIX-01"],
                },
            )
        )

        self.assertEqual(approval["semantic_confirmed_fix_ids"], [])
        self.assertEqual(
            self.parse_success(self.run_cli("apply", approval))["text"],
            "Контекст.\n\nСервис работает.",
        )

    def test_approve_rejects_unknown_receipt_fields_instead_of_dropping_them(self):
        snapshot = self.make_snapshot(
            "Контекст.\n\nСервис работает без сбоев."
        )
        findings, fixes = self.workflow_records(snapshot)
        preview = self.parse_success(
            self.run_cli(
                "preview",
                {
                    "source_snapshot": snapshot,
                    "findings": findings,
                    "fixes": fixes,
                },
            )
        )
        tampered_receipt = deepcopy(preview)
        tampered_receipt["previews"][0]["future_security_field"] = True
        tampered_fix = deepcopy(preview)
        tampered_fix["previews"][0]["fix"]["future_fix_field"] = True

        for tampered, field_name in (
            (tampered_receipt, "future_security_field"),
            (tampered_fix, "future_fix_field"),
        ):
            with self.subTest(field_name=field_name):
                error = self.parse_error(
                    self.run_cli(
                        "approve",
                        {
                            **tampered,
                            "confirmed_fix_ids": ["FIX-01"],
                            "semantic_confirmed_fix_ids": [],
                        },
                    )
                )

                self.assertEqual(error["error"]["code"], "INVALID_INPUT")
                self.assertIn("unknown fields", error["error"]["message"])
                self.assertIn(field_name, error["error"]["message"])

    def test_semantic_confirmation_is_separate_from_fix_confirmation(self):
        snapshot = self.make_snapshot("Это сервиз.")
        findings = {
            "F-02": {
                "resolution": "OPEN",
                "claim_support": "PARTIALLY_SUPPORTED_IN_PACKAGE",
            }
        }
        preview = self.parse_success(
            self.run_cli(
                "preview",
                {
                    "source_snapshot": snapshot,
                    "findings": findings,
                    "fixes": [
                        {
                            "id": "FIX-02",
                            "finding_id": "F-02",
                            "source_version": snapshot["source_version"],
                            "locator": {
                                "paragraph": 1,
                                "exact": "сервиз",
                                "occurrence": 1,
                            },
                            "before": "сервиз",
                            "after": "сервис",
                            "safety_class": "LANGUAGE_UNAMBIGUOUS",
                            "eligibility": "SAFE",
                            "status": "PROPOSED",
                        }
                    ],
                },
            )
        )
        self.assertEqual(
            preview["previews"][0]["fix"]["eligibility"],
            "NEEDS_DECISION",
        )

        missing_semantic = self.parse_error(
            self.run_cli(
                "approve",
                {
                    **preview,
                    "confirmed_fix_ids": ["FIX-02"],
                },
            )
        )
        self.assertEqual(
            missing_semantic["error"]["code"],
            "VALIDATION_ERROR",
        )
        self.assertIn(
            "separate semantic confirmation",
            missing_semantic["error"]["message"],
        )

        approval = self.parse_success(
            self.run_cli(
                "approve",
                {
                    **preview,
                    "confirmed_fix_ids": ["FIX-02"],
                    "semantic_confirmed_fix_ids": ["FIX-02"],
                },
            )
        )
        self.assertTrue(approval["approvals"][0]["semantic_confirmed"])
        missing_apply_confirmation = deepcopy(approval)
        missing_apply_confirmation["semantic_confirmed_fix_ids"] = []
        error = self.parse_error(
            self.run_cli("apply", missing_apply_confirmation)
        )
        self.assertEqual(error["error"]["code"], "INVALID_INPUT")
        self.assertIn("exactly match", error["error"]["message"])
        applied = self.parse_success(self.run_cli("apply", approval))
        self.assertEqual(applied["text"], "Это сервис.")
        self.assertEqual(
            applied["outcomes"][0]["fix"]["status"],
            "APPLIED",
        )

    def test_semantic_confirmation_order_is_canonicalized(self):
        snapshot = self.make_snapshot("Это сервиз. Это проэкт.")
        findings = {
            "F-02": {"resolution": "OPEN"},
            "F-03": {"resolution": "OPEN"},
        }
        fixes = [
            {
                "id": fix_id,
                "finding_id": finding_id,
                "source_version": snapshot["source_version"],
                "locator": {
                    "paragraph": 1,
                    "exact": before,
                    "occurrence": 1,
                },
                "before": before,
                "after": after,
                "safety_class": "LANGUAGE_UNAMBIGUOUS",
                "eligibility": "NEEDS_DECISION",
                "status": "PROPOSED",
            }
            for fix_id, finding_id, before, after in (
                ("FIX-02", "F-02", "сервиз", "сервис"),
                ("FIX-03", "F-03", "проэкт", "проект"),
            )
        ]
        preview = self.parse_success(
            self.run_cli(
                "preview",
                {
                    "source_snapshot": snapshot,
                    "findings": findings,
                    "fixes": fixes,
                },
            )
        )

        approval = self.parse_success(
            self.run_cli(
                "approve",
                {
                    **preview,
                    "confirmed_fix_ids": ["FIX-02", "FIX-03"],
                    "semantic_confirmed_fix_ids": ["FIX-03", "FIX-02"],
                },
            )
        )

        self.assertEqual(
            approval["semantic_confirmed_fix_ids"],
            ["FIX-02", "FIX-03"],
        )
        applied = self.parse_success(self.run_cli("apply", approval))
        self.assertEqual(applied["text"], "Это сервис. Это проект.")

    def test_snapshot_rejects_docx_and_url_until_extractors_exist(self):
        for input_type in ("DOCX", "URL"):
            with self.subTest(input_type=input_type):
                error = self.parse_error(
                    self.run_cli(
                        "snapshot",
                        {"input_type": input_type, "text": "Текст."},
                    )
                )
                self.assertEqual(
                    error["error"]["code"],
                    "UNSUPPORTED_INPUT_TYPE",
                )
                self.assertIn("only TEXT", error["error"]["message"])

    def test_invalid_json_is_a_structured_error(self):
        error = self.parse_error(
            self.run_cli("snapshot", raw_input='{"input_type":')
        )

        self.assertEqual(error["schema_version"], "1.1.1")
        self.assertEqual(error["error"]["code"], "INVALID_JSON")
        self.assertIn("line 1", error["error"]["message"])

    def test_stdio_is_utf8_even_when_python_text_encoding_is_ascii(self):
        result = self.run_cli(
            "snapshot",
            {"input_type": "TEXT", "text": "Русский текст."},
            env_overrides={"PYTHONIOENCODING": "ascii"},
        )

        snapshot = self.parse_success(result)
        self.assertEqual(snapshot["text"], "Русский текст.")

    def test_duplicate_keys_and_non_finite_numbers_are_invalid_json(self):
        invalid_inputs = (
            ('{"input_type":"TEXT","input_type":"TEXT","text":"x"}',
             "duplicate JSON key"),
            ('{"input_type":"TEXT","text":"x","value":NaN}',
             "non-finite JSON number"),
            ('{"input_type":"TEXT","text":"x","value":1e999}',
             "non-finite JSON number"),
            ('{"input_type":"TEXT","text":"x","value":"\\ud800"}',
             "Unicode surrogate code point"),
        )

        for raw_input, expected_message in invalid_inputs:
            with self.subTest(raw_input=raw_input):
                error = self.parse_error(
                    self.run_cli("snapshot", raw_input=raw_input)
                )
                self.assertEqual(error["error"]["code"], "INVALID_JSON")
                self.assertIn(expected_message, error["error"]["message"])


if __name__ == "__main__":
    unittest.main()
