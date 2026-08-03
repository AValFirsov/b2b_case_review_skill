import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "scripts" / "safe_fix_cli.py"
sys.path.insert(0, str(ROOT / "scripts"))

import safe_fix_cli  # noqa: E402


class SafeFixCliSessionTests(unittest.TestCase):
    maxDiff = None

    def run_cli(
        self,
        command,
        payload,
        *,
        runtime_parent,
        output_path=None,
    ):
        environment = os.environ.copy()
        environment.update(
            {
                "PYTHONPYCACHEPREFIX": "/tmp/b2b-cli-session-test-pycache",
                "TMPDIR": str(runtime_parent),
            }
        )
        arguments = [sys.executable, str(CLI), command]
        if output_path is not None:
            arguments.extend(["--output", str(output_path)])
        return subprocess.run(
            arguments,
            cwd=ROOT,
            input=json.dumps(payload, ensure_ascii=False),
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

    def init_session(self, runtime_parent):
        return self.parse_success(
            self.run_cli("session-init", {}, runtime_parent=runtime_parent)
        )

    def preview_session(self, runtime_parent, text, before, after):
        session = self.init_session(runtime_parent)
        session_id = session["runtime_session_id"]
        snapshot = self.parse_success(
            self.run_cli(
                "snapshot",
                {
                    "runtime_session_id": session_id,
                    "input_type": "TEXT",
                    "text": text,
                },
                runtime_parent=runtime_parent,
            )
        )
        snapshot = self.parse_success(
            self.run_cli(
                "protect",
                {
                    "runtime_session_id": session_id,
                    "annotations": [],
                },
                runtime_parent=runtime_parent,
            )
        )
        located = self.parse_success(
            self.run_cli(
                "locate",
                {
                    "runtime_session_id": session_id,
                    "source_snapshot": snapshot,
                    "before": before,
                },
                runtime_parent=runtime_parent,
            )
        )
        selected = located["matches"][0]
        preview = self.parse_success(
            self.run_cli(
                "preview",
                {
                    "runtime_session_id": session_id,
                    "source_snapshot": snapshot,
                    "findings": {"F-01": {"resolution": "OPEN"}},
                    "fixes": [
                        {
                            "id": "FIX-01",
                            "finding_id": "F-01",
                            "source_version": snapshot["source_version"],
                            "locator": selected["locator"],
                            "before": before,
                            "after": after,
                            "safety_class": "TYPOGRAPHY_ONLY",
                            "eligibility": "SAFE",
                            "status": "PROPOSED",
                            "locate_candidate_id": selected["candidate_id"],
                            "locate_binding_digest": selected[
                                "binding_digest"
                            ],
                        }
                    ],
                },
                runtime_parent=runtime_parent,
            )
        )
        return session, snapshot, preview

    def test_session_survives_processes_and_binds_preview_approval_apply(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            runtime_parent = Path(temp_dir)
            session, _, preview = self.preview_session(
                runtime_parent,
                "Сервис\u00a0работает.",
                "Сервис\u00a0работает.",
                "Сервис работает.",
            )
            session_id = session["runtime_session_id"]

            self.parse_success(
                self.run_cli(
                    "render-preview",
                    {
                        "runtime_session_id": session_id,
                        "selected_fix_ids": ["FIX-01"],
                    },
                    runtime_parent=runtime_parent,
                )
            )

            waiting = self.parse_success(
                self.run_cli(
                    "session-status",
                    {"runtime_session_id": session_id},
                    runtime_parent=runtime_parent,
                )
            )
            self.assertEqual(waiting["status"], "WAITING_CONFIRMATION")
            self.assertIn("preview_result", waiting["artifacts"])
            self.assertEqual(preview["runtime_session_id"], session_id)

            runtime_root = (
                Path("/tmp").resolve()
                / f"b2b-case-review-runtime-{os.getuid()}"
            )
            session_dir = runtime_root / f"session-{session_id}"
            self.assertFalse(
                (
                    runtime_parent
                    / f"b2b-case-review-runtime-{os.getuid()}"
                ).exists()
            )
            self.assertEqual(stat.S_IMODE(runtime_root.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(session_dir.stat().st_mode), 0o700)
            for path in session_dir.iterdir():
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

            approval = self.parse_success(
                self.run_cli(
                    "approve",
                    {
                        "runtime_session_id": session_id,
                        "confirmed_fix_ids": ["FIX-01"],
                        "semantic_confirmed_fix_ids": [],
                    },
                    runtime_parent=runtime_parent,
                )
            )
            self.assertEqual(approval["runtime_session_id"], session_id)
            approved = self.parse_success(
                self.run_cli(
                    "session-status",
                    {"runtime_session_id": session_id},
                    runtime_parent=runtime_parent,
                )
            )
            self.assertEqual(approved["status"], "APPROVED")

            subset_error = self.parse_error(
                self.run_cli(
                    "apply",
                    {
                        "runtime_session_id": session_id,
                        "requested_fix_ids": ["FIX-01"],
                    },
                    runtime_parent=runtime_parent,
                )
            )
            self.assertEqual(subset_error["error"]["code"], "INVALID_INPUT")
            still_approved = self.parse_success(
                self.run_cli(
                    "session-status",
                    {"runtime_session_id": session_id},
                    runtime_parent=runtime_parent,
                )
            )
            self.assertEqual(still_approved["status"], "APPROVED")

            applied = self.parse_success(
                self.run_cli(
                    "apply",
                    {"runtime_session_id": session_id},
                    runtime_parent=runtime_parent,
                )
            )
            self.assertEqual(applied["text"], "Сервис работает.")
            terminal = self.parse_success(
                self.run_cli(
                    "session-status",
                    {"runtime_session_id": session_id},
                    runtime_parent=runtime_parent,
                )
            )
            self.assertEqual(terminal["status"], "TERMINAL")
            self.assertIn("apply_result", terminal["artifacts"])

            cleaned = self.parse_success(
                self.run_cli(
                    "session-cleanup",
                    {"runtime_session_id": session_id},
                    runtime_parent=runtime_parent,
                )
            )
            self.assertEqual(cleaned["status"], "CLEANED")
            self.assertFalse(session_dir.exists())

            missing = self.parse_error(
                self.run_cli(
                    "approve",
                    {
                        "runtime_session_id": session_id,
                        "confirmed_fix_ids": ["FIX-01"],
                    },
                    runtime_parent=runtime_parent,
                )
            )
            self.assertEqual(missing["error"]["code"], "SESSION_NOT_FOUND")

    def test_render_preview_safely_escapes_and_marks_invisible_unicode(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            runtime_parent = Path(temp_dir)
            text = (
                "```|</table><details>\u202e\u200bA\u0301 "
                "Сервис\u00a0работает."
            )
            _, _, preview = self.preview_session(
                runtime_parent,
                text,
                "Сервис\u00a0работает.",
                "Сервис работает.",
            )
            session_id = preview["runtime_session_id"]

            rendered_process = self.run_cli(
                "render-preview",
                {
                    "runtime_session_id": session_id,
                    "selected_fix_ids": ["FIX-01"],
                },
                runtime_parent=runtime_parent,
            )
            for unsafe in (
                "```",
                "</table>",
                "<details>",
                "\u202e",
                "\u200b",
                "\u00a0",
            ):
                self.assertNotIn(unsafe, rendered_process.stdout)
            rendered = self.parse_success(rendered_process)
            self.assertEqual(rendered["render_format"], "ASCII_ESCAPED_JSON_V1")
            card = rendered["cards"][0]
            self.assertEqual(
                card["before"]["display_escaped"],
                "Сервис\\u00A0работает\\u002E",
            )
            self.assertEqual(
                card["before"]["ascii_escaped"],
                "\\u0421\\u0435\\u0440\\u0432\\u0438\\u0441"
                "\\u00A0\\u0440\\u0430\\u0431\\u043E\\u0442"
                "\\u0430\\u0435\\u0442\\u002E",
            )
            before_flags = {
                flag
                for point in card["before"]["flagged_code_points"]
                for flag in point["flags"]
            }
            context_flags = {
                flag
                for point in card["location"]["context_before"][
                    "flagged_code_points"
                ]
                for flag in point["flags"]
            }
            self.assertIn("NBSP", before_flags)
            self.assertTrue(
                {"BIDI_CONTROL", "ZERO_WIDTH", "COMBINING"}
                <= context_flags
            )
            change = card["changed_code_points"][0]
            self.assertEqual(change["operation"], "REPLACE")
            self.assertEqual(
                change["before_code_points"][0]["code_point"],
                "U+00A0",
            )
            self.assertEqual(
                change["after_code_points"][0]["code_point"],
                "U+0020",
            )

            tampered = deepcopy(preview)
            tampered["previews"][0]["display_context"][
                "context_before"
            ] = "changed"
            tampered["selected_fix_ids"] = ["FIX-01"]
            tampered.pop("runtime_session_id")
            error = self.parse_error(
                self.run_cli(
                    "render-preview",
                    tampered,
                    runtime_parent=runtime_parent,
                )
            )
            self.assertEqual(error["error"]["code"], "INVALID_INPUT")
            self.assertIn("canonical source", error["error"]["message"])

            self.parse_success(
                self.run_cli(
                    "session-cleanup",
                    {"runtime_session_id": session_id},
                    runtime_parent=runtime_parent,
                )
            )

    def test_terminal_apply_result_can_be_retried_after_output_failure(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            runtime_parent = Path(temp_dir)
            session, _, _ = self.preview_session(
                runtime_parent,
                "Сервис\u00a0работает.",
                "Сервис\u00a0работает.",
                "Сервис работает.",
            )
            session_id = session["runtime_session_id"]
            self.parse_success(
                self.run_cli(
                    "render-preview",
                    {
                        "runtime_session_id": session_id,
                        "selected_fix_ids": ["FIX-01"],
                    },
                    runtime_parent=runtime_parent,
                )
            )
            self.parse_success(
                self.run_cli(
                    "approve",
                    {
                        "runtime_session_id": session_id,
                        "confirmed_fix_ids": ["FIX-01"],
                        "semantic_confirmed_fix_ids": [],
                    },
                    runtime_parent=runtime_parent,
                )
            )

            failed_output = self.run_cli(
                "apply",
                {"runtime_session_id": session_id},
                runtime_parent=runtime_parent,
                output_path=runtime_parent / "missing" / "result.json",
            )
            self.assertNotEqual(failed_output.returncode, 0)
            terminal = self.parse_success(
                self.run_cli(
                    "session-status",
                    {"runtime_session_id": session_id},
                    runtime_parent=runtime_parent,
                )
            )
            self.assertEqual(terminal["status"], "TERMINAL")

            replay = self.parse_success(
                self.run_cli(
                    "apply",
                    {"runtime_session_id": session_id},
                    runtime_parent=runtime_parent,
                )
            )
            self.assertEqual(replay["text"], "Сервис работает.")
            self.parse_success(
                self.run_cli(
                    "session-cleanup",
                    {"runtime_session_id": session_id},
                    runtime_parent=runtime_parent,
                )
            )

    def test_session_approve_requires_cli_rendered_fix_card(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            runtime_parent = Path(temp_dir)
            session, _, _ = self.preview_session(
                runtime_parent,
                "Сервис\u00a0работает.",
                "Сервис\u00a0работает.",
                "Сервис работает.",
            )
            session_id = session["runtime_session_id"]

            error = self.parse_error(
                self.run_cli(
                    "approve",
                    {
                        "runtime_session_id": session_id,
                        "confirmed_fix_ids": ["FIX-01"],
                        "semantic_confirmed_fix_ids": [],
                    },
                    runtime_parent=runtime_parent,
                )
            )

            self.assertEqual(
                error["error"]["code"],
                "SESSION_ARTIFACT_ERROR",
            )
            self.assertIn("render_preview_result", error["error"]["message"])
            self.parse_success(
                self.run_cli(
                    "session-cleanup",
                    {"runtime_session_id": session_id},
                    runtime_parent=runtime_parent,
                )
            )

    def test_cleanup_rejects_paths_and_never_reaches_other_directories(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            runtime_parent = Path(temp_dir)
            victim = runtime_parent / "victim"
            victim.mkdir()
            marker = victim / "keep.txt"
            marker.write_text("keep", encoding="utf-8")

            error = self.parse_error(
                self.run_cli(
                    "session-cleanup",
                    {"runtime_session_id": "../victim"},
                    runtime_parent=runtime_parent,
                )
            )

            self.assertEqual(error["error"]["code"], "INVALID_SESSION_ID")
            self.assertEqual(marker.read_text(encoding="utf-8"), "keep")

    def test_expired_session_is_removed_and_confirmation_cannot_be_reused(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            runtime_parent = Path(temp_dir)
            session = self.init_session(runtime_parent)
            session_id = session["runtime_session_id"]
            session_dir = (
                Path("/tmp").resolve()
                / f"b2b-case-review-runtime-{os.getuid()}"
                / f"session-{session_id}"
            )
            metadata_path = session_dir / "session.json"
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            metadata["updated_at"] = "2000-01-01T00:00:00Z"
            metadata_path.write_text(
                json.dumps(
                    metadata,
                    allow_nan=False,
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                )
                + "\n",
                encoding="utf-8",
            )

            expired = self.parse_error(
                self.run_cli(
                    "session-status",
                    {"runtime_session_id": session_id},
                    runtime_parent=runtime_parent,
                )
            )

            self.assertEqual(expired["error"]["code"], "SESSION_NOT_FOUND")
            self.assertIn("expired", expired["error"]["message"])
            self.assertFalse(session_dir.exists())

    def test_large_repetitive_preview_diff_uses_bounded_region(self):
        before = "а " * 1_000
        after = "а\u00a0" * 1_000

        with patch.object(
            safe_fix_cli.difflib,
            "SequenceMatcher",
            side_effect=AssertionError("unbounded matcher must not run"),
        ):
            changes = safe_fix_cli._changed_code_points(before, after)

        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0]["operation"], "REPLACE")
        self.assertEqual(changes[0]["before_range"], [1, len(before)])
        self.assertEqual(changes[0]["after_range"], [1, len(after)])

    def test_render_work_cap_is_checked_before_cards_are_built(self):
        long_value = "а" * (safe_fix_cli.MAX_RENDER_WORK_CODE_POINTS + 1)
        receipt = SimpleNamespace(
            fix=SimpleNamespace(id="FIX-01", before=long_value, after=""),
            display_context=SimpleNamespace(
                paragraph_lead="",
                context_before="",
                exact="",
                context_after="",
            ),
        )

        with self.assertRaises(safe_fix_cli.LimitExceededError) as caught:
            safe_fix_cli._render_work_size([receipt])

        self.assertEqual(
            caught.exception.field,
            "render-preview.work_code_points",
        )


if __name__ == "__main__":
    unittest.main()
