import hashlib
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
        cwd=None,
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
            cwd=ROOT if cwd is None else cwd,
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
        snapshot = self.parse_success(
            self.run_cli(
                "snapshot",
                {
                    "input_type": "TEXT",
                    "text": text,
                },
            )
        )
        return self.parse_success(
            self.run_cli(
                "protect",
                {"source_snapshot": snapshot, "annotations": []},
            )
        )

    def bind_fix(self, snapshot, record):
        located = self.parse_success(
            self.run_cli(
                "locate",
                {
                    "source_snapshot": snapshot,
                    "before": record["before"],
                },
            )
        )
        selected = next(
            match
            for match in located["matches"]
            if match["locator"] == record["locator"]
        )
        return {
            **record,
            "locate_candidate_id": selected["candidate_id"],
            "locate_binding_digest": selected["binding_digest"],
        }

    def workflow_records(self, snapshot):
        before = "  "
        findings = {
            "F-01": {
                "resolution": "OPEN",
            }
        }
        fixes = [
            self.bind_fix(snapshot, {
                "id": "FIX-01",
                "finding_id": "F-01",
                "source_version": snapshot["source_version"],
                "locator": {
                    "paragraph": 2,
                    "exact": before,
                    "occurrence": 1,
                },
                "before": before,
                "after": " ",
                "safety_class": "TYPOGRAPHY_ONLY",
                "eligibility": "SAFE",
                "status": "PROPOSED",
            })
        ]
        return findings, fixes

    def approved_workflow(
        self,
        text="Контекст.\n\nСервис  работает.",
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

        self.assertEqual(result["schema_version"], "1.2.0")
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
        self.assertTrue(result["protection_reviewed"])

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

    def test_protect_creates_explicit_protected_spans_from_locate(self):
        snapshot = self.parse_success(
            self.run_cli(
                "snapshot",
                {
                    "input_type": "TEXT",
                    "text": "Бренд ACME.",
                },
            )
        )
        candidate = self.parse_success(
            self.run_cli(
                "locate",
                {"source_snapshot": snapshot, "before": "ACME"},
            )
        )["matches"][0]
        snapshot = self.parse_success(
            self.run_cli(
                "protect",
                {
                    "source_snapshot": snapshot,
                    "annotations": [
                        {
                            "locator": candidate["locator"],
                            "locate_candidate_id": candidate["candidate_id"],
                            "locate_binding_digest": candidate[
                                "binding_digest"
                            ],
                            "kind": "BRAND",
                        }
                    ],
                },
            )
        )

        self.assertEqual(
            snapshot["protected_spans"],
            [{"start": 6, "end": 10, "kind": "BRAND"}],
        )

    def test_locate_returns_every_canonical_match_with_bound_context(self):
        snapshot = self.make_snapshot(
            "😀 начало цель и цель конец.\n\nцель."
        )

        located = self.parse_success(
            self.run_cli(
                "locate",
                {"source_snapshot": snapshot, "before": "цель"},
            )
        )

        self.assertEqual(
            set(located),
            {"schema_version", "source_version", "before", "matches"},
        )
        self.assertEqual(located["schema_version"], snapshot["schema_version"])
        self.assertEqual(located["source_version"], snapshot["source_version"])
        self.assertEqual(located["before"], "цель")
        self.assertEqual(
            [match["candidate_id"] for match in located["matches"]],
            ["LOC-01", "LOC-02", "LOC-03"],
        )
        self.assertEqual(
            [match["locator"] for match in located["matches"]],
            [
                {"paragraph": 1, "exact": "цель", "occurrence": 1},
                {"paragraph": 1, "exact": "цель", "occurrence": 2},
                {"paragraph": 2, "exact": "цель", "occurrence": 1},
            ],
        )
        self.assertEqual(
            [
                (
                    match["context_before"],
                    match["exact"],
                    match["context_after"],
                )
                for match in located["matches"]
            ],
            [
                ("😀 начало ", "цель", " и цель конец."),
                ("😀 начало цель и ", "цель", " конец."),
                ("", "цель", "."),
            ],
        )
        for match in located["matches"]:
            binding_payload = {
                "source_version": snapshot["source_version"],
                "candidate_id": match["candidate_id"],
                "locator": match["locator"],
                "context_before": match["context_before"],
                "context_after": match["context_after"],
            }
            encoded = json.dumps(
                binding_payload,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            self.assertEqual(
                match["binding_digest"],
                f"sha256:{hashlib.sha256(encoded).hexdigest()}",
            )
            self.assertNotIn("start", match)
            self.assertNotIn("end", match)

    def test_locate_includes_overlapping_occurrences(self):
        snapshot = self.make_snapshot("ааа")

        located = self.parse_success(
            self.run_cli(
                "locate",
                {"source_snapshot": snapshot, "before": "аа"},
            )
        )

        self.assertEqual(len(located["matches"]), 2)
        self.assertEqual(
            [match["locator"]["occurrence"] for match in located["matches"]],
            [1, 2],
        )
        self.assertEqual(located["matches"][0]["context_after"], "а")
        self.assertEqual(located["matches"][1]["context_before"], "а")

    def test_locate_context_uses_unicode_code_points(self):
        snapshot = self.make_snapshot("😀" * 60 + "цель" + "я" * 60)

        match = self.parse_success(
            self.run_cli(
                "locate",
                {"source_snapshot": snapshot, "before": "цель"},
            )
        )["matches"][0]

        self.assertEqual(match["context_before"], "😀" * 48)
        self.assertEqual(match["context_after"], "я" * 48)

    def test_locate_rejects_empty_before_and_unknown_fields(self):
        snapshot = self.make_snapshot("Текст.")

        for payload, expected_message in (
            (
                {"source_snapshot": snapshot, "before": ""},
                "non-empty",
            ),
            (
                {
                    "source_snapshot": snapshot,
                    "before": "Текст",
                    "future_field": True,
                },
                "unknown fields",
            ),
        ):
            with self.subTest(expected_message=expected_message):
                error = self.parse_error(self.run_cli("locate", payload))
                self.assertEqual(error["error"]["code"], "INVALID_INPUT")
                self.assertIn(expected_message, error["error"]["message"])

    def test_locate_returns_empty_matches_and_runs_from_unrelated_cwd(self):
        snapshot = self.make_snapshot("Текст без совпадений.")

        with tempfile.TemporaryDirectory() as temp_dir:
            located = self.parse_success(
                self.run_cli(
                    "locate",
                    {"source_snapshot": snapshot, "before": "нет"},
                    cwd=temp_dir,
                )
            )

        self.assertEqual(located["matches"], [])

    def test_preview_binds_cli_display_context_for_selected_occurrence(self):
        text = "Первый  показатель. Второй  показатель."
        snapshot = self.make_snapshot(text)
        located = self.parse_success(
            self.run_cli(
                "locate",
                {"source_snapshot": snapshot, "before": "  "},
            )
        )
        selected = located["matches"][1]
        preview = self.parse_success(
            self.run_cli(
                "preview",
                {
                    "source_snapshot": snapshot,
                    "findings": {"F-01": {"resolution": "OPEN"}},
                    "fixes": [
                        self.bind_fix(snapshot, {
                            "id": "FIX-01",
                            "finding_id": "F-01",
                            "source_version": snapshot["source_version"],
                            "locator": selected["locator"],
                            "locate_candidate_id": selected["candidate_id"],
                            "locate_binding_digest": selected["binding_digest"],
                            "before": "  ",
                            "after": " ",
                            "safety_class": "TYPOGRAPHY_ONLY",
                            "eligibility": "SAFE",
                            "status": "PROPOSED",
                        })
                    ],
                    "requested_fix_ids": ["FIX-01"],
                },
            )
        )

        context = preview["previews"][0]["display_context"]
        self.assertEqual(context["candidate_id"], selected["candidate_id"])
        self.assertEqual(context["context_before"], selected["context_before"])
        self.assertEqual(context["exact"], selected["exact"])
        self.assertEqual(context["context_after"], selected["context_after"])
        self.assertEqual(context["paragraph_lead"], text[:48])
        self.assertNotIn("paragraph", context)
        self.assertNotIn("start", context)
        self.assertNotIn("end", context)

        tampered = deepcopy(preview)
        original_context = tampered["previews"][0]["display_context"][
            "context_before"
        ]
        tampered["previews"][0]["display_context"][
            "context_before"
        ] = "X" + original_context[1:]
        tampered.update(
            {
                "confirmed_fix_ids": ["FIX-01"],
                "semantic_confirmed_fix_ids": [],
            }
        )
        error = self.parse_error(self.run_cli("approve", tampered))
        self.assertIn("payload changed", error["error"]["message"])

    def test_preview_requires_exact_locate_binding_for_identical_contexts(self):
        text = "Повтор  текста.\n\nПовтор  текста."
        snapshot = self.make_snapshot(text)
        located = self.parse_success(
            self.run_cli(
                "locate",
                {"source_snapshot": snapshot, "before": "  "},
            )
        )
        self.assertEqual(
            [match["candidate_id"] for match in located["matches"]],
            ["LOC-01", "LOC-02"],
        )
        self.assertEqual(
            located["matches"][0]["context_before"],
            located["matches"][1]["context_before"],
        )
        selected = located["matches"][1]
        base_fix = {
            "id": "FIX-01",
            "finding_id": "F-01",
            "source_version": snapshot["source_version"],
            "locator": selected["locator"],
            "locate_candidate_id": selected["candidate_id"],
            "locate_binding_digest": selected["binding_digest"],
            "before": "  ",
            "after": " ",
            "safety_class": "TYPOGRAPHY_ONLY",
            "eligibility": "SAFE",
            "status": "PROPOSED",
        }
        preview = self.parse_success(
            self.run_cli(
                "preview",
                {
                    "source_snapshot": snapshot,
                    "findings": {"F-01": {"resolution": "OPEN"}},
                    "fixes": [base_fix],
                },
            )
        )
        self.assertEqual(
            preview["previews"][0]["display_context"]["candidate_id"],
            "LOC-02",
        )

        missing_binding = deepcopy(base_fix)
        missing_binding.pop("locate_binding_digest")
        error = self.parse_error(
            self.run_cli(
                "preview",
                {
                    "source_snapshot": snapshot,
                    "findings": {"F-01": {"resolution": "OPEN"}},
                    "fixes": [missing_binding],
                },
            )
        )
        self.assertIn("locate_binding_digest", error["error"]["message"])

        wrong_binding = deepcopy(base_fix)
        wrong_binding["locate_binding_digest"] = located["matches"][0][
            "binding_digest"
        ]
        error = self.parse_error(
            self.run_cli(
                "preview",
                {
                    "source_snapshot": snapshot,
                    "findings": {"F-01": {"resolution": "OPEN"}},
                    "fixes": [wrong_binding],
                },
            )
        )
        self.assertIn("binding does not match", error["error"]["message"])

        legacy_locator = deepcopy(base_fix)
        legacy_locator["locator"] = "paragraph-2"
        error = self.parse_error(
            self.run_cli(
                "preview",
                {
                    "source_snapshot": snapshot,
                    "findings": {"F-01": {"resolution": "OPEN"}},
                    "fixes": [legacy_locator],
                },
            )
        )
        self.assertIn("object from locate", error["error"]["message"])

        missing_occurrence = deepcopy(base_fix)
        missing_occurrence["locator"].pop("occurrence")
        error = self.parse_error(
            self.run_cli(
                "preview",
                {
                    "source_snapshot": snapshot,
                    "findings": {"F-01": {"resolution": "OPEN"}},
                    "fixes": [missing_occurrence],
                },
            )
        )
        self.assertEqual(error["error"]["code"], "VALIDATION_ERROR")
        self.assertIn("occurrence", error["error"]["message"])

    def test_cli_requires_semantic_confirmation_for_part_removal(self):
        snapshot = self.make_snapshot("Сервис не работает")
        fix = self.bind_fix(
            snapshot,
            {
                "id": "FIX-01",
                "finding_id": "F-01",
                "source_version": snapshot["source_version"],
                "locator": {
                    "paragraph": 1,
                    "exact": "Сервис не работает",
                    "occurrence": 1,
                },
                "before": "Сервис не работает",
                "after": "Сервис работает",
                "safety_class": "REMOVE_UNSUPPORTED_PART",
                "eligibility": "SAFE",
                "status": "PROPOSED",
            },
        )
        preview = self.parse_success(
            self.run_cli(
                "preview",
                {
                    "source_snapshot": snapshot,
                    "findings": {
                        "F-01": {
                            "resolution": "OPEN",
                            "claim_support": "PARTIALLY_SUPPORTED_IN_PACKAGE",
                            "claim_span": {
                                "scope": "SUBCLAIM",
                                "locator": {
                                    "paragraph": 1,
                                    "exact": "не ",
                                    "occurrence": 1,
                                },
                            },
                        }
                    },
                    "fixes": [fix],
                },
            )
        )
        self.assertEqual(
            preview["previews"][0]["fix"]["eligibility"],
            "NEEDS_DECISION",
        )
        error = self.parse_error(
            self.run_cli(
                "approve",
                {
                    **preview,
                    "confirmed_fix_ids": ["FIX-01"],
                    "semantic_confirmed_fix_ids": [],
                },
            )
        )
        self.assertIn("semantic confirmation", error["error"]["message"])

    def test_cli_rejects_false_complete_claim_boundary(self):
        text = "Сервис не работает"
        snapshot = self.make_snapshot(text)
        fix = self.bind_fix(
            snapshot,
            {
                "id": "FIX-01",
                "finding_id": "F-01",
                "source_version": snapshot["source_version"],
                "locator": {
                    "paragraph": 1,
                    "exact": "не ",
                    "occurrence": 1,
                },
                "before": "не ",
                "after": "",
                "safety_class": "REMOVE_UNSUPPORTED_CLAIM",
                "eligibility": "SAFE",
                "status": "PROPOSED",
            },
        )
        error = self.parse_error(
            self.run_cli(
                "preview",
                {
                    "source_snapshot": snapshot,
                    "findings": {
                        "F-01": {
                            "resolution": "OPEN",
                            "claim_support": "NOT_SUPPORTED_IN_PACKAGE",
                            "claim_span": {
                                "scope": "CLAIM",
                                "locator": {
                                    "paragraph": 1,
                                    "exact": "не ",
                                    "occurrence": 1,
                                },
                            },
                        }
                    },
                    "fixes": [fix],
                },
            )
        )
        self.assertEqual(
            error["error"]["code"],
            "UNSAFE_CONTENT_CHANGE_ERROR",
        )
        self.assertIn("complete paragraph", error["error"]["message"])

    def test_cli_rejects_punctuation_move(self):
        text = "Казнить, нельзя помиловать."
        snapshot = self.make_snapshot(text)
        fix = self.bind_fix(
            snapshot,
            {
                "id": "FIX-01",
                "finding_id": "F-01",
                "source_version": snapshot["source_version"],
                "locator": {
                    "paragraph": 1,
                    "exact": text,
                    "occurrence": 1,
                },
                "before": text,
                "after": "Казнить нельзя, помиловать.",
                "safety_class": "TYPOGRAPHY_ONLY",
                "eligibility": "SAFE",
                "status": "PROPOSED",
            },
        )
        error = self.parse_error(
            self.run_cli(
                "preview",
                {
                    "source_snapshot": snapshot,
                    "findings": {"F-01": {"resolution": "OPEN"}},
                    "fixes": [fix],
                },
            )
        )
        self.assertEqual(
            error["error"]["code"],
            "UNSAFE_CONTENT_CHANGE_ERROR",
        )

    def test_cli_rejects_typography_atom_and_dash_bypasses(self):
        cases = [
            ("Баланс – 20 рублей.", "Баланс –20 рублей."),
            ("Баланс – 20 рублей.", "Баланс -20 рублей."),
            ("У нас одна команда.", "У нас первая команда."),
            ("Это один вариант.", "Это первый вариант."),
        ]
        for before, after in cases:
            with self.subTest(before=before, after=after):
                snapshot = self.make_snapshot(before)
                fix = self.bind_fix(
                    snapshot,
                    {
                        "id": "FIX-01",
                        "finding_id": "F-01",
                        "source_version": snapshot["source_version"],
                        "locator": {
                            "paragraph": 1,
                            "exact": before,
                            "occurrence": 1,
                        },
                        "before": before,
                        "after": after,
                        "safety_class": "TYPOGRAPHY_ONLY",
                        "eligibility": "SAFE",
                        "status": "PROPOSED",
                    },
                )
                error = self.parse_error(
                    self.run_cli(
                        "preview",
                        {
                            "source_snapshot": snapshot,
                            "findings": {"F-01": {"resolution": "OPEN"}},
                            "fixes": [fix],
                        },
                    )
                )
                self.assertEqual(
                    error["error"]["code"],
                    "UNSAFE_CONTENT_CHANGE_ERROR",
                )

    def test_snapshot_declares_code_point_offsets_for_astral_text(self):
        snapshot = self.parse_success(
            self.run_cli(
                "snapshot",
                {
                    "input_type": "TEXT",
                    "text": "😀xsecretz",
                },
            )
        )
        candidate = self.parse_success(
            self.run_cli(
                "locate",
                {"source_snapshot": snapshot, "before": "secret"},
            )
        )["matches"][0]
        snapshot = self.parse_success(
            self.run_cli(
                "protect",
                {
                    "source_snapshot": snapshot,
                    "annotations": [
                        {
                            "locator": candidate["locator"],
                            "locate_candidate_id": candidate["candidate_id"],
                            "locate_binding_digest": candidate[
                                "binding_digest"
                            ],
                            "kind": "CODE_OR_IDENTIFIER",
                        }
                    ],
                },
            )
        )

        self.assertEqual(snapshot["index_unit"], "UNICODE_CODE_POINT")
        self.assertEqual(
            snapshot["protected_spans"],
            [{"start": 2, "end": 8, "kind": "CODE_OR_IDENTIFIER"}],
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
        self.assertFalse(snapshot["protection_reviewed"])
        reviewed = self.parse_success(
            self.run_cli(
                "protect",
                {"source_snapshot": snapshot, "annotations": []},
            )
        )

        preview = self.parse_success(
            self.run_cli(
                "preview",
                {
                    "source_snapshot": reviewed,
                    "findings": {},
                    "fixes": [],
                },
            )
        )

        self.assertEqual(preview["source_snapshot"], reviewed)
        self.assertEqual(preview["previews"], [])

        noncanonical = deepcopy(reviewed)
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
            "Сервис  работает."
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
            "Контекст.\n\nСервис  работает."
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
            "Контекст.\n\nСервис  работает."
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
            "Контекст.\n\nСервис  работает."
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
                        self.bind_fix(snapshot, {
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
                        })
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
            self.bind_fix(snapshot, {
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
            })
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

        self.assertEqual(error["schema_version"], "1.2.0")
        self.assertEqual(error["error"]["code"], "INVALID_JSON")
        self.assertIn("line 1", error["error"]["message"])

    def test_deeply_nested_json_is_a_structured_error(self):
        raw_input = "[" * 1200 + "0" + "]" * 1200
        error = self.parse_error(
            self.run_cli("snapshot", raw_input=raw_input)
        )
        self.assertEqual(error["error"]["code"], "INVALID_JSON")
        self.assertIn("nesting is too deep", error["error"]["message"])

    def test_claim_span_and_locator_reject_unknown_fields(self):
        snapshot = self.make_snapshot("Текст.")
        for claim_span in (
            {
                "scope": "CLAIM",
                "locator": {
                    "paragraph": 1,
                    "exact": "Текст.",
                    "occurrence": 1,
                },
                "future_field": True,
            },
            {
                "scope": "CLAIM",
                "locator": {
                    "paragraph": 1,
                    "exact": "Текст.",
                    "occurrence": 1,
                    "future_field": True,
                },
            },
        ):
            with self.subTest(claim_span=claim_span):
                error = self.parse_error(
                    self.run_cli(
                        "preview",
                        {
                            "source_snapshot": snapshot,
                            "findings": {
                                "F-01": {
                                    "resolution": "OPEN",
                                    "claim_span": claim_span,
                                }
                            },
                            "fixes": [],
                        },
                    )
                )
                self.assertEqual(error["error"]["code"], "INVALID_INPUT")
                self.assertIn("future_field", error["error"]["message"])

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
