"""Check macro attribution in active and stripped compiler inputs."""

import json
import os
from pathlib import Path
import shutil
import tempfile

from stage1_boundary import HERE, command


def check_macro_sites(cli):
    with tempfile.TemporaryDirectory(prefix="cratelens macro sites ") as temp:
        ws = Path(temp) / "workspace"
        shutil.copytree(HERE / "corpus/macro-sites", ws)
        env = {**os.environ, "CARGO_NET_OFFLINE": "true"}
        policy = ws / "cratelens.toml"

        def check(code, *options):
            return json.loads(command([cli, "check", "--format", "json", *options], ws, env, code))

        policy.write_text(command([cli, "init"], ws, env), encoding="utf-8")
        clean = check(0)
        assert clean["verdict"] == "PASS" and not clean["coverage"]["gaps"], clean

        policy.write_text('''version = 1
[[rules.forbid]]
id = "no-assert-eq"
from = "**"
to = ["core::macros::assert_eq"]
[[rules.forbid]]
id = "guard"
from = "macro_sites::guard"
to = ["core::macros::debug_assert", "core::panicking::panic"]
''', encoding="utf-8")
        library = {("src/lib.rs", 5), ("src/lib.rs", 10)}
        integration = {("tests/gated.rs", 5), ("tests/conditional.rs", 5)}
        for options, expected in [((), library), (("--features", "active"), library | integration)]:
            report = check(1, *options)
            assert report["verdict"] == "VIOLATION" and not report["coverage"]["gaps"], report
            sites = {(f["location"]["file"], f["location"]["line"]) for f in report["findings"]
                     if f["rule"] == "no-assert-eq" and f["kind"] == "macro"
                     and f["target"] == "core::macros::assert_eq"}
            assert sites == expected, (expected, report)
            # Both the macro and its generated panic belong to the caller.
            generated = {(f["target"], f["location"]["file"], f["location"]["line"],
                          f["location"]["column"]) for f in report["findings"] if f["rule"] == "guard"}
            assert generated == {(name, "src/lib.rs", 14, 5)
                                 for name in ("core::macros::debug_assert", "core::panicking::panic")}, report

        # Only the module importing the custom #[test] keeps its two production bodies.
        # Its child and the crate root with selective #[macro_use(named)] use the built-in.
        partial = check(2, "--features", "shadow")
        gap, = partial["coverage"]["gaps"]
        assert partial["verdict"] == "INCOMPLETE" and gap["code"] == "driver_io_error", partial
        assert "macro_sites [lib]" in gap["detail"] and ": 2 direct references" in gap["detail"], gap

        policy.write_text("version = 1\n", encoding="utf-8")
        for case in ("consumed_test", "shadowed_outer"):
            shutil.copyfile(ws / "cases" / f"{case}.rs", ws / "src/lib.rs")
            report = check(2, "--features", "shadow")
            gap, = report["coverage"]["gaps"]
            assert report["verdict"] == "INCOMPLETE" and gap["code"] == "driver_io_error", (case, report)
            assert "macro_sites [lib]" in gap["detail"] and ": 1 direct references" in gap["detail"], (case, gap)

        for case in ("disabled_crate", "disabled_item"):
            shutil.copyfile(ws / "cases" / f"{case}.rs", ws / "src/lib.rs")
            report = check(0)
            assert report["verdict"] == "PASS" and not report["coverage"]["gaps"], (case, report)
