"""Check the repository's Markdown headings, relative links, fences and TOML examples offline."""

from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
from urllib.parse import unquote, urlsplit


def scan(path, lines):
    headings = set()
    links = []
    fence = None
    for number, line in enumerate(lines, 1):
        if re.match(r"^(<<<<<<<|=======|>>>>>>>)( |$)", line):
            raise ValueError(f"{path}:{number}: unresolved merge conflict")
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)", line)
        if fence:
            if marker and marker[1].startswith(fence) and not marker[2].strip():
                if language == "toml":
                    try:
                        tomllib.loads("\n".join(lines[start:number - 1]))
                    except tomllib.TOMLDecodeError as error:
                        raise ValueError(f"{path}:{start}: invalid TOML: {error}") from error
                fence = None
            continue
        if marker:
            fence, language, start = marker[1], marker[2].strip(), number
            continue
        if heading := re.match(r"^ {0,3}#{1,6}\s+(.+)", line):
            slug = re.sub(r"[^\w -]", "", heading[1].strip().lower()).replace(" ", "-")
            anchor = slug
            suffix = 0
            while anchor in headings:
                suffix += 1
                anchor = f"{slug}-{suffix}"
            headings.add(anchor)
        prose = re.sub(r"`[^`]*`", "", line)
        links.extend((number, dest) for dest in re.findall(r"\]\(([^\s)]+)", prose))
    if fence:
        raise ValueError(f"{path}:{start}: unclosed code fence")
    return headings, links


def check(root):
    root = root.resolve()
    pages = {}
    for path in [*root.glob("*.md"), *(root / "docs").rglob("*.md")]:
        if not path.resolve().is_relative_to(root):
            raise ValueError(f"{path.relative_to(root)}: Markdown source outside the checkout")
        pages[path] = scan(path.relative_to(root), path.read_text(encoding="utf-8").splitlines())
    for path, (_, links) in pages.items():
        for number, dest in links:
            url = urlsplit(dest)
            if url.scheme or url.netloc:
                continue
            target = (path.parent / unquote(url.path)).resolve() if url.path else path
            if not target.is_relative_to(root) or not target.exists():
                raise ValueError(f"{path.relative_to(root)}:{number}: missing target {dest}")
            if url.fragment and target in pages and unquote(url.fragment) not in pages[target][0]:
                raise ValueError(f"{path.relative_to(root)}:{number}: missing heading {dest}")
    return len(pages)


def check_flags(spec, help_text):
    # Compare whole names so --base-sha cannot stand in for --base.
    synopsis = re.search(r"^cratelens check .*(?:\n[ \t]+.*)*", spec, re.M)
    if not synopsis:
        raise ValueError("docs/REQUIREMENTS.md: missing cratelens check synopsis")
    documented = set(re.findall(r"--[\w-]+", synopsis[0]))
    actual = set(re.findall(r"^  (--[\w-]+) ", help_text, re.M))
    if not actual or documented != actual:
        raise ValueError(f"cratelens check flags differ. Only in docs: {sorted(documented - actual)}. "
                         f"Only in help: {sorted(actual - documented)}.")


def check_help(root):
    """Compile the offline help on the docs path without Cargo or a driver."""
    source = 'mod help; fn main() -> std::process::ExitCode { help::show("check".as_ref()) }'
    with tempfile.TemporaryDirectory() as folder:
        exe = Path(folder) / ("check-help.exe" if sys.platform == "win32" else "check-help")
        subprocess.run(["rustc", "+stable", "--edition=2024", "-", "-o", exe],
                       cwd=root / "crates/cratelens/src", input=source, text=True, check=True)
        help_text = subprocess.check_output([exe], encoding="utf-8")
    check_flags((root / "docs/REQUIREMENTS.md").read_text(encoding="utf-8"), help_text)


def allowance_guard(root):
    page = (root / "docs/CHECKING.md").read_text(encoding="utf-8")
    sample, = (s for s in page.split("```python\n")[1:] if s.startswith("def require_no_increase("))
    example = {}
    exec(sample.split("\n```")[0], example)
    return example["require_no_increase"]


def check_allowances(root):
    guard = allowance_guard(root)
    change = {"id": "sample", "before": {"count": 1}, "after": {"count": 1}}
    pair = {"base_verdict": "VIOLATION", "verdict": "PASS", "policy_history_complete": True,
            "initial_adoption": False, "waivers": [change]}
    guard(pair)
    change["after"]["count"] = 2
    try:
        guard(pair)
    except ValueError:
        return
    raise ValueError("docs/CHECKING.md: example accepted an increased allowance")


def check_installation(page):
    # The release PR can precede publication. Pin copyable commands
    # in its release notes and keep the README independent of that tag.
    if ("https://github.com/twpochuan/cratelens/releases/latest" not in page
            or "cratelens-TAG-" not in page or "twpochuan/cratelens@TAG" not in page
            or re.search(r"cratelens-v\d+\.\d+\.\d+-|twpochuan/cratelens@(?!TAG\b)", page)):
        raise ValueError("README.md: use the latest release link and TAG placeholders for installation")


def check_example(root):
    """Run the dependency-free example with the runner's installed stable compiler."""
    page = (root / "README.md").read_text(encoding="utf-8")
    check_installation(page)
    files = re.findall(r"^`src/([a-z_]+\.rs)`\n\n```rust\n(.*?)^```$", page, re.M | re.S)
    if not files or not any(name == "lib.rs" for name, _ in files):
        raise ValueError("README.md: missing standalone library example")
    with tempfile.TemporaryDirectory() as folder:
        for name, source in files:
            Path(folder, name).write_text(source, encoding="utf-8")
        subprocess.run(["rustc", "+stable", "--test", "--edition=2024", "lib.rs", "-o", "example"],
                       cwd=folder, check=True)
        subprocess.run(["./example"], cwd=folder, check=True)


if __name__ == "__main__":
    try:
        print(f"Checked {check(Path.cwd())} Markdown files.")
        if "--example" in sys.argv:
            check_help(Path.cwd())
            check_example(Path.cwd())
            check_allowances(Path.cwd())
    except ValueError as error:
        raise SystemExit(str(error))
