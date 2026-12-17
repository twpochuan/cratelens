"""Exercise the self-check handoff without compiling additional workspaces."""

from pathlib import Path
import copy
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import delivery
import stage1_self as gate


class SelfReports(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.dest = self.root / "reports"
        self.summary = self.root / "summary"
        self.sha = "a" * 40
        self.enterContext(patch.dict(os.environ, GITHUB_SHA=self.sha, CRATELENS_REPORT_DIR=str(self.dest),
                                    GITHUB_STEP_SUMMARY=str(self.summary)))
        self.compiler = delivery.bundle("PASS")[0]["execution"]["compiler"]

    def run_check(self, change, negative=False, context=None, expected_ids=None):
        verdict, code = ("VIOLATION", 1) if negative else ("PASS", 0)
        report, md, sarif = delivery.bundle(verdict, None if negative else self.sha)
        if negative:
            report["findings"][0]["kind"] = "call"
        report["policy_snapshot"]["waivers"] = []
        selector = {"kind": "forbid", "settings": {"id": "sample", "from": "demo::**", "to": ["std::fs::**"]}}
        report["policy_snapshot"]["rules"]["sample"] = selector
        report.update(rule_ids=["sample"], analysis_scope="selected only", waiver_counts=[])
        run = report["execution"]
        run["configuration"].update(requested_features=[], all_features=False, no_default_features=False)
        run["units"] = [f"{name}::{name} [bin] features=" for name in ("cratelens", "cratelens-driver")]
        run["inputs"] = [{"file": f"crates/{name}/src/main.rs", "sha256": "b" * 64}
                         for name in ("cratelens", "cratelens-driver")]
        if context:
            context(run)
        run["unit_cfg"] = {name: "c" * 64 for name in run["units"]}
        host, compiler = run["compiler"]["host"], run["compiler"]["release"]
        profile, target = run["configuration"]["profile"], run["configuration"]["target"]
        run["scenario"] = f"{profile};target={target};features=;all=false;no-default=false"
        sarif["runs"][0]["properties"].update(analysisScope="selected only", ruleIds=["sample"], waiverCounts=[],
                                               checkedSha=run["checked_sha"], compiler=run["compiler"].copy(),
                                               units=run["units"],
                                               configuration=run["configuration"].copy())
        md += (f"- selected host {host} (rustc {compiler})\n"
               f"- selected configuration `profile={profile} target={target} features= "
               "all_features=false no_default_features=false`\n")
        sarif["runs"][0]["properties"]["markdownSha256"] = hashlib.sha256(md.encode()).hexdigest()
        sarif["runs"][0]["properties"]["jsonSha256"] = hashlib.sha256(json.dumps(report).encode()).hexdigest()
        data = [report, md, sarif]
        policy = {**report["policy_snapshot"], "rules": {
            key: copy.deepcopy(selector) if key == "sample" else {"kind": "forbid"}
            for key in expected_ids or {"sample"}}}
        change(data)
        raw = b"native diagnostic\n"

        def invoke(args, **kwargs):
            self.assertIn("--strict-waivers", args)
            self.assertEqual(args[args.index("--profile") + 1], "dev")
            self.assertEqual(args[args.index("--report-dir") + 1], self.dest)
            delivery.save(self.dest, data)
            stdout = (self.dest / "cratelens.json").read_bytes()
            return subprocess.CompletedProcess(args, code, stdout, raw)

        with patch("subprocess.run", side_effect=invoke), patch("sys.stderr") as stderr, \
             patch.object(gate.self_controls, "confirm_violations"):
            self.log = stderr.buffer
            report, _ = gate.check(self.root if negative else gate.ROOT, "dev", self.compiler,
                                   verdict, code, self.dest, policy)
            return report

    def test_reject_wrong_context_and_preserve_diagnostics(self):
        # Recompute valid digests to exercise the actual context checks.
        def other_profile(data):
            data[1] = data[1].replace("profile=dev", "profile=release")
            data[2]["runs"][0]["properties"]["markdownSha256"] = hashlib.sha256(data[1].encode()).hexdigest()

        def other_scenario(data):
            data[0]["execution"]["scenario"] = "other"
            data[2]["runs"][0]["properties"]["jsonSha256"] = hashlib.sha256(json.dumps(data[0]).encode()).hexdigest()

        for negative in (False, True):
            for index, change in enumerate((
                lambda d: d[2]["runs"][0]["properties"].update(verdict="OBSERVED"),
                lambda d: d[2]["runs"][0]["properties"]["configuration"].update(profile="release"),
                other_profile,
                other_scenario,
                lambda d: d[2]["runs"][0]["properties"].pop("ruleIds"),
                lambda d: d[2]["runs"][0]["properties"].pop("markdownSha256"),
                lambda d: d[2]["runs"][0]["properties"].pop("jsonSha256"),
                lambda d: d[2]["runs"][0]["properties"].update(markdownSha256="invalid"),
            )):
                with self.subTest(negative=negative, index=index):
                    self.dest = self.root / f"{negative}-{index}"
                    with self.assertRaises((AssertionError, ValueError, KeyError)):
                        self.run_check(change, negative)
                    self.assertEqual((self.dest / "unverified.stdout.txt").read_bytes(),
                                     (self.dest / "cratelens.json").read_bytes())
                    self.assertEqual((self.dest / "json.stderr.txt").read_bytes(), b"native diagnostic\n")
                    self.assertFalse(self.summary.exists())

    def test_consistent_renderers_cannot_prove_the_wrong_build(self):
        for negative in (False, True):
            self.dest = self.root / f"valid-{negative}"
            self.run_check(lambda d: None, negative)
            changes = [
                lambda run: run["configuration"].update(profile="release"),
                lambda run: run["configuration"].update(target="foreign"),
                lambda run: run["compiler"].update(host="other"),
                lambda run: run["compiler"].update(commit="other"),
            ]
            if not negative:
                changes.extend((lambda run: run["units"].pop(), lambda run: run["inputs"].pop(0)))
            for index, mutate in enumerate(changes):
                self.dest = self.root / f"context-{negative}-{index}"
                with self.subTest(negative=negative, index=index), self.assertRaises(AssertionError):
                    self.run_check(lambda d: None, negative, mutate)

    def test_product_rejects_wrong_checked_sha(self):
        wrong_sha = "b" * 40
        with self.assertRaisesRegex(AssertionError, f"^{wrong_sha}$"):
            self.run_check(lambda d: None, context=lambda run: run.update(checked_sha=wrong_sha))

    def test_isolated_control_rejects_non_null_checked_sha(self):
        for sha in (self.sha, "b" * 40):
            self.dest = self.root / f"control-{sha}"
            with self.subTest(checked_sha=sha), self.assertRaisesRegex(AssertionError, f"^{sha}$"):
                self.run_check(lambda d: None, negative=True, context=lambda run: run.update(checked_sha=sha))

    def test_warning_does_not_prove_the_rule_blocked(self):
        def drop_error(data):
            doc, _, sarif = data
            doc["findings"].append({"rule": "second", "severity": "warning", "kind": "rule_target_absent"})
            doc["rule_ids"].append("second")
            doc["policy_snapshot"]["rules"]["second"] = {"kind": "forbid"}
            run = sarif["runs"][0]
            run["results"] = delivery.results(doc)
            run["properties"]["ruleIds"] = doc["rule_ids"]
            run["properties"]["jsonSha256"] = hashlib.sha256(json.dumps(doc).encode()).hexdigest()

        with self.assertRaises(AssertionError):
            self.run_check(drop_error, True, expected_ids={"sample", "second"})

    def test_same_rule_name_cannot_hide_a_changed_selector(self):
        def weaken(data):
            doc, _, sarif = data
            doc["policy_snapshot"]["rules"]["sample"]["settings"]["to"] = ["std::fs::read"]
            sarif["runs"][0]["properties"]["jsonSha256"] = hashlib.sha256(json.dumps(doc).encode()).hexdigest()

        with self.assertRaisesRegex(AssertionError, "Control policy differs"):
            self.run_check(weaken, True)
        self.assertTrue((self.dest / "unverified.stdout.txt").is_file())

    def test_failed_unowned_control_keeps_raw_output(self):
        report, _, _ = delivery.bundle("INCOMPLETE")
        report["analysis_scope"] = "selected only"
        run = report["execution"]
        run["configuration"].update(requested_features=[], all_features=False, no_default_features=False)
        run["scenario"] = "dev;target=host;features=;all=false;no-default=false"
        raw = json.dumps(report).encode()
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 2, raw, b"")), \
             patch.object(gate.self_controls, "confirm_unowned", side_effect=AssertionError("wrong gap")), \
             patch("sys.stderr") as stderr, self.assertRaisesRegex(AssertionError, "wrong gap"):
            gate.check(self.root, "dev", self.compiler, "INCOMPLETE", 2, policy=report["policy_snapshot"])
        stderr.buffer.write.assert_called_once_with(raw)

    def test_log_survives_failed_diagnostic_writes(self):
        write = Path.write_bytes

        def fail(path, data):
            if path.suffix == ".txt":
                raise OSError(path.name)
            return write(path, data)

        with patch.object(Path, "write_bytes", fail), self.assertRaisesRegex(OSError, "json.stderr.txt"):
            self.run_check(lambda d: None)
        self.log.write.assert_called_once_with(
            b"native diagnostic\n" + (self.dest / "cratelens.json").read_bytes())
        self.assertFalse(self.summary.exists())

    def test_summary_uses_verified_bytes(self):
        def checked(*args):
            return {"policy_snapshot": {}}, args[1] + " verified\n"

        with patch("subprocess.check_output", return_value="test"), patch.object(gate, "compiler"), \
             patch.object(gate, "check", side_effect=checked), patch.object(gate, "controls"):
            gate.main()
        self.assertEqual(self.summary.read_bytes(), b"dev verified\nrelease verified\n")

    def test_no_overwrite(self):
        self.assertEqual(self.run_check(lambda d: None)["verdict"], "PASS")
        with self.assertRaisesRegex(ValueError, "fresh"):
            self.run_check(lambda d: None)

    def test_failed_control_does_not_publish_a_summary(self):
        def passing(*args):
            destination = args[-1]
            destination.mkdir(parents=True)
            (destination / "cratelens.md").write_bytes(b"## CrateLens PASS\n")
            return {"policy_snapshot": {}}, "## CrateLens PASS\n"

        with patch("subprocess.check_output", return_value="test"), patch.object(gate, "compiler"), \
             patch.object(gate, "check", side_effect=passing), \
             patch.object(gate, "controls", side_effect=[None, AssertionError("missing control")]):
            with self.assertRaisesRegex(AssertionError, "missing control"):
                gate.main()
        self.assertFalse(self.summary.exists())
