"""Qualify provider writeback with data-only artifacts and controlled GitHub responses."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import unittest
import delivery
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
spec = importlib.util.spec_from_file_location("feedback", Path(__file__).resolve().parents[1] / "tools/pr-feedback.py")
feedback = importlib.util.module_from_spec(spec)
spec.loader.exec_module(feedback)


class Feedback(unittest.TestCase):
    repo = "owner/cratelens"
    head = "2" * 40
    base = "1" * 40

    def responses(self, deny=False, stale=False, markdown="<script>@owner", verdict="VIOLATION", change=None, title_override=None):
        writes = []
        report, title, sarif = delivery.bundle(verdict, self.head, self.base)
        if verdict == "VIOLATION":
            sarif["runs"][0]["results"] = [
                {"ruleId": "sample", "level": "error", "message": {"text": "use gateway"},
                 "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/lib.rs"},
                                                       "region": {"startLine": 2}}}]}]
        if change:
            change(report, sarif["runs"][0])
        markdown = (title_override if title_override is not None else title) + markdown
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

    def publish(self, provider, conclusion="failure"):
        return feedback.publish(self.repo, {"head_sha": self.head, "id": 33, "conclusion": conclusion},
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
            markdown = "x" * (size - len(command) - len(delivery.bundle("VIOLATION", self.head, self.base)[1]) - 1) + "\n" + command
            provider, writes = self.responses(markdown=markdown)
            self.publish(provider)
            body = writes[0][1]["body"]
            if size <= 8000:
                self.assertIn(command, body)
            else:
                self.assertNotIn("cargo check", body)
                self.assertIn("Preview truncated", body)
                self.assertIn("Full reports and annotations", body)

    def test_pass_requires_successful_workflow_and_consistent_gated_evidence(self):
        provider, writes = self.responses(verdict="PASS")
        self.publish(provider)
        self.assertFalse(writes)
        self.publish(provider, "success")
        self.assertEqual(writes[-1][1]["conclusion"], "success")
        provider, writes = self.responses(verdict="PASS", markdown="## CrateLens INCOMPLETE\n")
        with self.assertRaises(ValueError):
            self.publish(provider, "success")
        self.assertFalse(writes)
        for change in (
            lambda doc, run: doc.update(gating=False),
            lambda doc, run: doc.update(schema_version=99),
            lambda doc, run: doc.update(schema_version=2.0),
            lambda doc, run: run["properties"].update(requiredFiles=["src/lib.rs"]),
            lambda doc, run: run["properties"].update(configuredScenarios={"release": {}}),
            lambda doc, run: doc.update(policy_snapshot=None),
            lambda doc, run: doc.update(policy_snapshot={"scenarios": {}}),
            lambda doc, run: doc.update(rule_ids=[]),
            lambda doc, run: doc.update(findings={}),
            lambda doc, run: doc["coverage"].update(gaps=None),
            lambda doc, run: doc["execution"]["inputs"][0].update(sha256="not a hash"),
            lambda doc, run: doc["execution"]["unit_cfg"].update(unit=""),
            lambda doc, run: doc["execution"]["compiler"].update(commit=" "),
            lambda doc, run: doc["comparison"].update(gaps=[{"code": "compile_failed"}]),
            lambda doc, run: run["invocations"][0].update(toolExecutionNotifications=[{"level": "error"}]),
            lambda doc, run: run["properties"].update(scenarios={"stale": {}}),
            lambda doc, run: doc.update(exit_code=False),
            lambda doc, run: run["invocations"][0].update(exitCode=False),
            lambda doc, run: doc["execution"].update(units=[], unit_cfg={}),
            lambda doc, run: doc["execution"].update(inputs=[]),
            lambda doc, run: doc.update(policy_snapshot={"scenarios": {"dev": {}}}),
            lambda doc, run: run["results"].append({"level": "error"}),
            lambda doc, run: run["invocations"].append(run["invocations"][0]),
            lambda doc, run: doc["comparison"].update(verdict="VIOLATION"),
            lambda doc, run: run["properties"].update(checkedSha="other"),
            lambda doc, run: run["properties"].update(comparison=None),
            lambda doc, run: run["invocations"][0].update(exitCode=2),
            lambda doc, run: doc["coverage"]["gaps"].append({"code": "driver_io_error"}),
        ):
            provider, writes = self.responses(verdict="PASS", change=change)
            with self.assertRaises(ValueError):
                self.publish(provider, "success")
            self.assertFalse(writes)

    def test_comparison_must_match_both_verdicts_in_either_layout(self):
        title = delivery.bundle("PASS", self.head, self.base)[1]
        legacy = title.replace("Policy, waivers and scope", "Coverage and verdict")
        provider, writes = self.responses(verdict="PASS", title_override=legacy)
        self.publish(provider, "success")
        self.assertEqual(writes[-1][1]["conclusion"], "success")
        for broken in (title.replace("PASS →", "INCOMPLETE →"), legacy.replace("→ PASS", "→ VIOLATION"),
                       title.replace("PASS → PASS.", "PASS → PASS.\nCrateLens PASS → PASS."),
                       title.replace("Policy, waivers and scope", "Unrelated"), "## CrateLens PASS\n"):
            provider, writes = self.responses(verdict="PASS", title_override=broken)
            with self.assertRaises(ValueError):
                self.publish(provider, "success")
            self.assertFalse(writes)

    def test_completed_failures_need_their_diagnostics(self):
        for verdict, change in (
            ("VIOLATION", lambda doc, run: doc.update(findings=[])),
            ("VIOLATION", lambda doc, run: doc["coverage"].update(gaps=[{"code": "compile_failed"}])),
            ("INCOMPLETE", lambda doc, run: doc["coverage"].update(gaps=[])),
            ("CONFIG_ERROR", lambda doc, run: doc.update(configuration_errors=[])),
        ):
            provider, writes = self.responses(verdict=verdict, change=change)
            with self.assertRaises(ValueError):
                self.publish(provider)
            self.assertFalse(writes)

    def test_same_verdict_and_revisions_cannot_hide_a_different_waiver_summary(self):
        title = delivery.bundle("PASS", self.head, self.base)[1]
        notice = "- New or increased waiver allowances: 1. Review each change."

        def stamp(doc, run):
            run["properties"].update(markdownSha256=hashlib.sha256((title + notice).encode()).hexdigest(),
                                     jsonSha256=hashlib.sha256(json.dumps(doc).encode()).hexdigest())

        provider, writes = self.responses(verdict="PASS", markdown=notice, change=stamp)
        self.publish(provider, "success")
        self.assertIn(notice, writes[0][1]["body"])
        for change in (
            lambda doc, props: props.pop("jsonSha256"),
            lambda doc, props: props.pop("markdownSha256"),
            lambda doc, props: doc["policy_snapshot"].update(coverage=["src/lib.rs"]),
            lambda doc, props: doc["policy_snapshot"]["rules"]["sample"].update(to=["demo::other"]),
        ):
            def exchange(doc, run):
                stamp(doc, run)
                change(doc, run["properties"])

            provider, writes = self.responses(verdict="PASS", markdown=notice, change=exchange)
            with self.assertRaises(ValueError):
                self.publish(provider, "success")
            self.assertFalse(writes)
        provider, writes = self.responses(verdict="PASS", markdown="", change=stamp)
        with self.assertRaises(ValueError):
            self.publish(provider, "success")
        self.assertFalse(writes)

    def test_versioned_rust_evidence_requires_both_reports_and_digests(self):
        title = delivery.bundle("PASS", self.head, self.base)[1]
        digest = hashlib.sha256(title.encode()).hexdigest()
        for doc_version, sarif_version, stamp, valid in (
            (1, 1, True, True), (None, 1, True, False), (1, None, True, False), (1, 1, False, False),
            (True, 1, True, False), (1, True, True, False), (1, 2, True, False), (2, 2, True, False),
        ):
            def change(doc, run):
                if doc_version is not None:
                    doc["rust_evidence_version"] = doc_version
                if sarif_version is not None:
                    run["properties"]["rustEvidenceVersion"] = sarif_version
                if stamp:
                    run["properties"].update(markdownSha256=digest,
                                             jsonSha256=hashlib.sha256(json.dumps(doc).encode()).hexdigest())

            provider, writes = self.responses(verdict="PASS", markdown="", change=change)
            if valid:
                self.publish(provider, "success")
                self.assertEqual(writes[-1][1]["conclusion"], "success")
            else:
                with self.assertRaises(ValueError):
                    self.publish(provider, "success")
                self.assertFalse(writes)

    def test_bad_annotations_cannot_leave_a_partial_check(self):
        for verdict, change in (
            ("INCOMPLETE", lambda doc, run: run["invocations"][0].pop("toolExecutionNotifications")),
            ("CONFIG_ERROR", lambda doc, run: run["invocations"][0]["toolExecutionNotifications"][0].update(level="note")),
            ("VIOLATION", lambda doc, run: run["results"][0].update(ruleId="other")),
            ("VIOLATION", lambda doc, run: run["results"][0].update(properties={"scenario": "other"})),
            ("VIOLATION", lambda doc, run: run.pop("results")),
            ("VIOLATION", lambda doc, run: run["results"].clear()),
            ("VIOLATION", lambda doc, run: run["results"][0].update(level="warning")),
            ("PASS", lambda doc, run: run.update(results={})),
            ("PASS", lambda doc, run: run["invocations"][0].update(toolExecutionNotifications={})),
            ("PASS", lambda doc, run: run["results"].append({"level": "warning", "locations": None})),
        ):
            provider, writes = self.responses(verdict=verdict, change=change)
            with self.assertRaises((KeyError, TypeError, ValueError)):
                self.publish(provider, "success")
            self.assertFalse(writes)

    def test_stale_head_creates_no_feedback(self):
        provider, writes = self.responses(stale=True)
        self.assertIn("Stale", self.publish(provider))
        self.assertEqual(writes, [])

    def test_denied_write_retains_original_decision(self):
        provider, writes = self.responses(deny=True)
        with self.assertRaises(PermissionError):
            self.publish(provider)
        self.assertEqual(writes, [])
