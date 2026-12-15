"""Exercise the self-check handoff without compiling additional workspaces."""

from pathlib import Path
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

    def run_check(self, change, negative=False):
        verdict, code = ("VIOLATION", 1) if negative else ("PASS", 0)
        report, md, sarif = delivery.bundle(verdict, None if negative else self.sha)
        report["policy_snapshot"]["waivers"] = []
        report.update(rule_ids=["sample"], analysis_scope="selected only", waiver_counts=[])
        run = report["execution"]
        run["configuration"].update(requested_features=[], all_features=False, no_default_features=False)
        run["scenario"] = "dev;target=host;features=;all=false;no-default=false"
        sarif["runs"][0]["properties"].update(analysisScope="selected only", ruleIds=["sample"], waiverCounts=[],
                                               compiler=run["compiler"].copy(), units=run["units"],
                                               configuration=run["configuration"].copy())
        md += ("- selected host host (rustc test)\n"
               "- selected configuration `profile=dev target=host features= all_features=false no_default_features=false`\n")
        sarif["runs"][0]["properties"]["markdownSha256"] = hashlib.sha256(md.encode()).hexdigest()
        sarif["runs"][0]["properties"]["jsonSha256"] = hashlib.sha256(json.dumps(report).encode()).hexdigest()
        data = [report, md, sarif]
        change(data)
        raw = b"native diagnostic\n"

        def invoke(args, **kwargs):
            self.assertIn("--strict-waivers", args)
            self.assertEqual(args[args.index("--profile") + 1], "dev")
            self.assertEqual(args[args.index("--report-dir") + 1], self.dest)
            delivery.save(self.dest, data)
            stdout = (self.dest / "cratelens.json").read_bytes()
            return subprocess.CompletedProcess(args, code, stdout, raw)

        with patch("subprocess.run", side_effect=invoke), patch("sys.stderr"):
            return gate.check(self.root if negative else gate.ROOT, "dev", self.compiler,
                              verdict, code, self.dest)

    def test_reject_wrong_context_and_preserve_diagnostics(self):
        for negative in (False, True):
            for index, change in enumerate((
                lambda d: d[0]["execution"]["configuration"].update(profile="release"),
                lambda d: d[0]["execution"]["configuration"].update(target="foreign"),
                lambda d: d[0]["execution"]["compiler"].update(host="other"),
                lambda d: d[0]["execution"].update(checked_sha="b" * 40),
                lambda d: d[2]["runs"][0]["properties"].update(verdict="OBSERVED"),
                lambda d: d[2]["runs"][0]["properties"]["configuration"].update(profile="release"),
                lambda d: d.__setitem__(1, d[1].replace("profile=dev", "profile=release")),
                lambda d: d[0]["execution"].update(scenario="other"),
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

    def test_no_overwrite(self):
        self.assertEqual(self.run_check(lambda d: None)["verdict"], "PASS")
        with self.assertRaisesRegex(ValueError, "fresh"):
            self.run_check(lambda d: None)

    def test_failed_control_does_not_publish_a_summary(self):
        def passing(*args):
            destination = args[-1]
            destination.mkdir(parents=True)
            (destination / "cratelens.md").write_bytes(b"## CrateLens PASS\n")
            return {"rule_ids": ["sample"]}

        with patch("subprocess.check_output", return_value="test"), patch.object(gate, "compiler"), \
             patch.object(gate, "check", side_effect=passing), \
             patch.object(gate, "controls", side_effect=[None, AssertionError("missing control")]):
            with self.assertRaisesRegex(AssertionError, "missing control"):
                gate.main()
        self.assertFalse(self.summary.exists())
