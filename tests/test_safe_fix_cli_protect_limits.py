import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "scripts" / "safe_fix_cli.py"
MAX_JSON_BYTES = 5 * 1024 * 1024


class SafeFixCliProtectAndLimitTests(unittest.TestCase):
    maxDiff = None

    def run_cli(self, command, payload=None, *, raw_input=None, env=None):
        if raw_input is None:
            raw_input = json.dumps(payload, ensure_ascii=False)
        environment = os.environ.copy()
        environment["PYTHONPYCACHEPREFIX"] = "/tmp/b2b-protect-test-pycache"
        if env:
            environment.update(env)
        return subprocess.run(
            [sys.executable, str(CLI), command],
            cwd=ROOT,
            input=raw_input,
            text=True,
            capture_output=True,
            check=False,
            env=environment,
        )

    def success(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        return json.loads(result.stdout)

    def error(self, result):
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        return json.loads(result.stderr)

    def snapshot(self, text):
        return self.success(
            self.run_cli(
                "snapshot",
                {"input_type": "TEXT", "text": text},
            )
        )

    def locate(self, snapshot, before):
        return self.success(
            self.run_cli(
                "locate",
                {"source_snapshot": snapshot, "before": before},
            )
        )

    def annotation(self, candidate, kind="BRAND"):
        return {
            "locator": candidate["locator"],
            "locate_candidate_id": candidate["candidate_id"],
            "locate_binding_digest": candidate["binding_digest"],
            "kind": kind,
        }

    def test_protect_distinguishes_missing_review_from_reviewed_empty(self):
        snapshot = self.snapshot("Обычный текст.")

        self.assertFalse(snapshot["protection_reviewed"])
        self.assertEqual(snapshot["protected_spans"], [])
        rejected = self.error(
            self.run_cli(
                "preview",
                {
                    "source_snapshot": snapshot,
                    "findings": {},
                    "fixes": [],
                },
            )
        )
        self.assertEqual(rejected["error"]["code"], "INVALID_INPUT")
        self.assertIn("run protect", rejected["error"]["message"])

        reviewed = self.success(
            self.run_cli(
                "protect",
                {"source_snapshot": snapshot, "annotations": []},
            )
        )
        self.assertTrue(reviewed["protection_reviewed"])
        preview = self.success(
            self.run_cli(
                "preview",
                {
                    "source_snapshot": reviewed,
                    "findings": {},
                    "fixes": [],
                },
            )
        )
        self.assertEqual(preview["previews"], [])

    def test_protect_resolves_unicode_offsets_from_locate_binding(self):
        text = "😀 Бренд acme\u00a0cloud работает."
        snapshot = self.snapshot(text)
        candidate = self.locate(snapshot, "acme\u00a0cloud")["matches"][0]

        protected = self.success(
            self.run_cli(
                "protect",
                {
                    "source_snapshot": snapshot,
                    "annotations": [self.annotation(candidate)],
                },
            )
        )

        start = text.index("acme\u00a0cloud")
        self.assertEqual(
            protected["protected_spans"],
            [
                {
                    "start": start,
                    "end": start + len("acme\u00a0cloud"),
                    "kind": "BRAND",
                }
            ],
        )
        self.assertTrue(protected["protection_reviewed"])

    def test_protect_rejects_stale_binding_and_unknown_kind(self):
        snapshot = self.snapshot("Бренд acme cloud.")
        candidate = self.locate(snapshot, "acme cloud")["matches"][0]

        stale = self.annotation(candidate)
        stale["locate_binding_digest"] = "sha256:" + "0" * 64
        stale_error = self.error(
            self.run_cli(
                "protect",
                {"source_snapshot": snapshot, "annotations": [stale]},
            )
        )
        self.assertIn("binding does not match", stale_error["error"]["message"])

        unknown = self.annotation(candidate, kind="ARBITRARY")
        kind_error = self.error(
            self.run_cli(
                "protect",
                {"source_snapshot": snapshot, "annotations": [unknown]},
            )
        )
        self.assertIn("must be one of", kind_error["error"]["message"])

    def test_session_bound_protect_persists_reviewed_snapshot(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            environment = {"TMPDIR": temp_dir}
            session = self.success(
                self.run_cli("session-init", {}, env=environment)
            )
            session_id = session["runtime_session_id"]
            snapshot = self.success(
                self.run_cli(
                    "snapshot",
                    {
                        "runtime_session_id": session_id,
                        "input_type": "TEXT",
                        "text": "Текст.",
                    },
                    env=environment,
                )
            )
            reviewed = self.success(
                self.run_cli(
                    "protect",
                    {
                        "runtime_session_id": session_id,
                        "annotations": [],
                    },
                    env=environment,
                )
            )
            self.assertTrue(reviewed["protection_reviewed"])
            located = self.success(
                self.run_cli(
                    "locate",
                    {
                        "runtime_session_id": session_id,
                        "source_snapshot": reviewed,
                        "before": "Текст",
                    },
                    env=environment,
                )
            )
            self.assertEqual(len(located["matches"]), 1)
            self.success(
                self.run_cli(
                    "session-cleanup",
                    {"runtime_session_id": session_id},
                    env=environment,
                )
            )
            self.assertFalse(snapshot["protection_reviewed"])

    def test_json_and_locate_limits_are_structured(self):
        oversized = self.error(
            self.run_cli(
                "snapshot",
                raw_input=" " * (MAX_JSON_BYTES + 1),
            )
        )
        self.assertEqual(oversized["error"]["code"], "LIMIT_EXCEEDED")
        self.assertEqual(oversized["error"]["field"], "input.json_bytes")
        self.assertEqual(oversized["error"]["limit"], MAX_JSON_BYTES)

        snapshot = self.snapshot("a" * 501)
        too_many = self.error(
            self.run_cli(
                "locate",
                {"source_snapshot": snapshot, "before": "a"},
            )
        )
        self.assertEqual(too_many["error"]["code"], "LIMIT_EXCEEDED")
        self.assertEqual(too_many["error"]["field"], "locate.matches")
        self.assertEqual(too_many["error"]["limit"], 500)
        self.assertEqual(too_many["error"]["actual"], 501)

    def test_paragraph_and_finding_limits_are_structured(self):
        too_many_paragraphs = self.error(
            self.run_cli(
                "snapshot",
                {
                    "input_type": "TEXT",
                    "text": "a\n\n" * 10_001,
                },
            )
        )
        self.assertEqual(
            too_many_paragraphs["error"]["field"],
            "source.paragraphs",
        )
        self.assertEqual(too_many_paragraphs["error"]["limit"], 10_000)

        snapshot = self.snapshot("Текст.")
        reviewed = self.success(
            self.run_cli(
                "protect",
                {"source_snapshot": snapshot, "annotations": []},
            )
        )
        too_many_findings = self.error(
            self.run_cli(
                "preview",
                {
                    "source_snapshot": reviewed,
                    "findings": {
                        f"F-{index}": {"resolution": "OPEN"}
                        for index in range(1, 1_002)
                    },
                    "fixes": [],
                },
            )
        )
        self.assertEqual(too_many_findings["error"]["field"], "findings")
        self.assertEqual(too_many_findings["error"]["limit"], 1_000)


if __name__ == "__main__":
    unittest.main()
