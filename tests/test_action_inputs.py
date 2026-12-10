"""Exercise optional Action inputs at the installer and native command boundary."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("install", Path(__file__).resolve().parents[1] / "tools/install.py")
install = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(install)


class ActionInputs(unittest.TestCase):
    def invoke(self, command, **inputs):
        with tempfile.TemporaryDirectory() as folder:
            env = {"CL_COMMAND": command, "CL_WORKDIR": folder, "CL_FORMAT": "json",
                   "CL_TAG": "v0.1.0", "RUNNER_TEMP": folder, **inputs}
            manifest = {"toolchain": "test-pin", "rustc_commit": "test-commit", "target": "test-host"}
            ok = subprocess.CompletedProcess([], 0, stdout=b"", stderr=b"")
            with patch.dict(os.environ, env, clear=True), \
                 patch.object(install, "install", return_value=(Path(folder), manifest)), \
                 patch("subprocess.run", return_value=ok) as run, \
                 patch("subprocess.check_output", return_value="commit-hash: other"):
                self.assertEqual(install.main(), 0)
                return run.call_args.args[0][1:], run.call_args.kwargs["env"]

    def test_invalid_strict_value_fails_before_any_download(self):
        for value in ("TRUE", "yes", "1", ""):
            with self.subTest(value=value), patch.dict(os.environ, CL_STRICT_WAIVERS=value), \
                 patch.object(install, "install") as download, patch("sys.stderr") as errors:
                self.assertEqual(install.main(), 3)
                errors.write.assert_any_call("strict-waivers must be 'true' or 'false'")
                download.assert_not_called()

    def test_check_uses_distinct_arguments_for_selected_scenarios(self):
        args, _ = self.invoke("check", CL_SCENARIO=" first, second\r\n third \n", CL_STRICT_WAIVERS="true",
                              CL_BASE="base report.json", CL_BASE_SHA="expected")
        self.assertEqual(args[:12], ["check", "--base", "base report.json", "--base-sha", "expected",
                                     "--strict-waivers", "--scenario", "first", "--scenario", "second",
                                     "--scenario", "third"])
        default, _ = self.invoke("check")
        self.assertNotIn("--strict-waivers", default)
        self.assertNotIn("--scenario", default)
        self.assertNotIn("--base-sha", default)

    def test_offline_diff_base_identity_respects_explicit_and_inherited_values(self):
        for explicit in ("", "selected"):
            with self.subTest(explicit=explicit):
                args, env = self.invoke("diff", CL_BASE="before.json", CL_HEAD="after.json",
                                        CL_BASE_SHA=explicit, CRATELENS_BASE_SHA="inherited")
                self.assertEqual(args, ["diff", "before.json", "after.json", "--format", "json"])
                self.assertEqual(env["CRATELENS_BASE_SHA"], explicit or "inherited")
