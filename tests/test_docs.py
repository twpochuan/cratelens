"""Exercise offline documentation checks on small temporary pages."""

from pathlib import Path
import runpy
import tempfile
import unittest


docs = runpy.run_path(Path(__file__).resolve().parents[1] / "tools/check-docs.py")
check = docs["check"]


class DocumentationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.readme = self.root / "README.md"
        self.guide = self.root / "docs" / "guides" / "setup.md"
        self.guide.parent.mkdir(parents=True)
        self.guide.write_text("## 2. Local `check`!\n\n[Home](../../README.md#start)\n")

    def test_local_links_and_fences(self):
        self.readme.write_text(
            "# Start\n\n[Setup](docs/guides/setup.md#2-local-check)\n## Start\n[Again](#start-1)\n"
            "[Site](https://example.invalid)\n`[sample](missing)`\n"
            "````text\n```\n[example](missing)\n````\n~~~toml\nversion = 1\n~~~\n")
        self.assertEqual(check(self.root), 2)

    def test_broken_links_and_hidden_heading(self):
        for link, reason in [("missing.md", "missing target"), ("#hidden", "missing heading"),
                             ("docs/guides/setup.md#obsolete", "missing heading")]:
            self.readme.write_text(f"# Start\n[Setup]({link})\n```md\n## Hidden\n```\n")
            with self.subTest(link=link), self.assertRaisesRegex(ValueError, f"README.md:2: {reason}"):
                check(self.root)

    def test_invalid_examples_and_conflicts(self):
        for body, reason in [("```toml\nversion =\n```", "invalid TOML"), ("~~~sh", "unclosed"),
                             ("<<<<<<< HEAD", "merge conflict")]:
            self.readme.write_text("# Start\n" + body)
            with self.subTest(body=body), self.assertRaisesRegex(ValueError, f"README.md:2: .*{reason}"):
                check(self.root)

    def test_check_synopsis_matches_exact_help_flags(self):
        spec = "cratelens check [--base FILE]\n  [--base-sha SHA] [--report-dir DIR]\ncratelens diff A B"
        help_text = "  --base FILE\n  --base-sha SHA\n  --report-dir DIR\n"
        docs["check_flags"](spec, help_text)
        for wrong in (spec.replace("--report-dir", "--report-directory"), spec.replace("[--base FILE]", "")):
            with self.assertRaisesRegex(ValueError, "flags differ"):
                docs["check_flags"](wrong, help_text)

    def test_current_installation_examples(self):
        page = ("https://github.com/twpochuan/cratelens/releases/latest\n"
                "cratelens-TAG-aarch64-apple-darwin.tar.gz\nuses: twpochuan/cratelens@TAG\n"
                "Older releases through v0.1.3 used different waiver defaults.")
        docs["check_installation"](page)
        for bad in (page.replace("-TAG-", "-v0.1.2-"), page.replace("@TAG", "@main"),
                    page.replace("@TAG", "@v0.1.2"), page.replace("/latest", "/tag/v0.1.2")):
            with self.subTest(text=bad), self.assertRaisesRegex(ValueError, "TAG placeholders"):
                docs["check_installation"](bad)

    def test_waiver_example_rejects_an_increase(self):
        page = Path(__file__).resolve().parents[1] / "docs/CHECKING.md"
        sample = "```python\npass\n```\n" + page.read_text(encoding="utf-8")
        guide = self.root / "docs/CHECKING.md"
        guide.write_text(sample, encoding="utf-8")
        docs["check_allowances"](self.root)
        guide.write_text(sample.replace('after["count"] >', 'after["count"] <'), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "accepted an increased allowance"):
            docs["check_allowances"](self.root)
