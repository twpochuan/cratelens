"""Qualify provider writeback with data-only artifacts and controlled GitHub responses."""
import importlib.util
import io
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch
from zipfile import ZipFile

spec = importlib.util.spec_from_file_location("feedback", Path(__file__).resolve().parents[1] / "tools/pr-feedback.py")
feedback = importlib.util.module_from_spec(spec)
spec.loader.exec_module(feedback)


class Feedback(unittest.TestCase):
    repo = "owner/cratelens"
    head = "2" * 40
    base = "1" * 40

    def responses(self, deny=False, stale=False, markdown="## Policy\n<script>@owner"):
        writes = []
        report = {"comparison": {"base_sha": self.base, "head_sha": self.head},
                  "verdict": "VIOLATION", "exit_code": 1, "execution": {"checked_sha": self.head}}
        sarif = {"runs": [{"properties": {"verdict": "VIOLATION"}, "invocations": [{"exitCode": 1}],
                 "results": [{"ruleId": "bad-call", "level": "error", "message": {"text": "use gateway"},
                              "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/lib.rs"},
                                                                   "region": {"startLine": 2}}}]}]}]}
        buf = io.BytesIO()
        with ZipFile(buf, "w") as archive:
            for name, data in [("cratelens.json", json.dumps(report)), ("cratelens.md", markdown),
                               ("cratelens.sarif", json.dumps(sarif))]:
                archive.writestr(name, data)

        def provider(path, data=None, method=None, binary=False):
            if data is not None:
                if deny:
                    raise PermissionError("Read-only token")
                writes.append((path, data, method))
                return {"id": 42}
            if "/pulls/" in path:
                return {"state": "open", "base": {"sha": self.base},
                        "head": {"sha": "changed" if stale else self.head, "repo": {"full_name": self.repo}}}
            if "/artifacts?" in path:
                return {"artifacts": [{"name": "cratelens-pr-review", "id": 1, "expired": False, "size_in_bytes": 1000}]}
            if path.endswith("/zip"):
                self.assertTrue(binary)
                return buf.getvalue()
            if "/comments?" in path:
                return []
            self.fail(path)
        return provider, writes

    def publish(self, provider):
        return feedback.publish(self.repo, {"head_sha": self.head, "id": 33},
                                {"number": 2, "base": {"sha": self.base}}, provider)

    def test_same_repo_comment_annotations_follow_original_failed_decision(self):
        provider, writes = self.responses()
        self.publish(provider)
        self.assertIn("&lt;script&gt;&#64;owner", writes[0][1]["body"])
        note, = writes[2][1]["output"]["annotations"]
        self.assertEqual((note["path"], note["start_line"], note["annotation_level"]), ("src/lib.rs", 2, "failure"))
        self.assertEqual(writes[-1][1]["conclusion"], "failure")

    def test_preview_keeps_only_complete_lines(self):
        command = "  rustup run stable cargo check --workspace --all-targets --features _extra_"
        for size in (7999, 8000, 8001):
            markdown = "x" * (size - len(command) - 1) + "\n" + command
            provider, writes = self.responses(markdown=markdown)
            self.publish(provider)
            body = writes[0][1]["body"]
            if size <= 8000:
                self.assertIn(command, body)
            else:
                self.assertNotIn("cargo check", body)
                self.assertIn("Preview truncated", body)
                self.assertIn("Full reports and annotations", body)

    def test_stale_head_creates_no_feedback(self):
        provider, writes = self.responses(stale=True)
        self.assertIn("Stale", self.publish(provider))
        self.assertEqual(writes, [])

    def test_denied_write_retains_original_decision(self):
        provider, writes = self.responses(deny=True)
        with self.assertRaises(PermissionError):
            self.publish(provider)
        self.assertEqual(writes, [])
