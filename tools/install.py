"""Install the exact native release named in SHA256SUMS, then invoke the requested command."""
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from urllib.request import urlopen
import zipfile

import report_bundle


VERSION_TAG = re.compile(r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}")


def release_tag(requested, action_ref):
    if requested:
        if not VERSION_TAG.fullmatch(requested):
            raise ValueError("Select a release tag such as v0.1.0")
        return requested
    if action_ref and VERSION_TAG.fullmatch(action_ref):
        return action_ref
    # A commit-pinned action must select the release declared by its own checkout.
    # The distribution kit contains this same manifest. This action also runs on Python 3.10.
    manifest = (Path(__file__).resolve().parents[1] / "Cargo.toml").read_text(encoding="utf-8")
    section = re.search(r"(?ms)^\[workspace\.package\][^\n]*\n(.*?)(?=^\[|\Z)", manifest)
    version = section and re.search(r'(?m)^version\s*=\s*"([^"]+)"', section.group(1))
    if not version or not VERSION_TAG.fullmatch("v" + version.group(1)):
        raise ValueError("Cannot identify the release version of this action checkout")
    return "v" + version.group(1)


def native_host():
    machine = platform.machine().lower()
    if machine in ("aarch64", "arm64"):
        arch = "aarch64"
    elif machine in ("x86_64", "amd64"):
        arch = "x86_64"
    else:
        raise ValueError(f"Unsupported architecture {machine}")
    systems = {"Linux": {"aarch64": "aarch64-unknown-linux-gnu", "x86_64": "x86_64-unknown-linux-gnu"},
               "Darwin": {"aarch64": "aarch64-apple-darwin"},
               "Windows": {"x86_64": "x86_64-pc-windows-msvc"}}
    host = systems.get(platform.system(), {}).get(arch)
    if host is None:
        raise ValueError(f"Unsupported native platform {platform.system()} on {machine}")
    return host


def fetch(url):
    with urlopen(url, timeout=120) as stream:
        return stream.read()


def install(tag, base, parent):
    host = native_host()
    win = host.endswith("-msvc")
    name = f"cratelens-{tag}-{host}" + (".zip" if win else ".tar.gz")
    base = (base or f"https://github.com/twpochuan/cratelens/releases/download/{tag}").rstrip("/")
    sums = fetch(base + "/SHA256SUMS").decode("ascii").splitlines()
    digests = [line[:64] for line in sums if re.fullmatch(r"[0-9a-f]{64}  " + re.escape(name), line)]
    if len(digests) != 1:
        raise ValueError(f"Expected one SHA-256 entry for {name}")
    data = fetch(base + "/" + name)
    if hashlib.sha256(data).hexdigest() != digests[0]:
        raise ValueError(f"SHA-256 mismatch for {name}")
    dest = Path(tempfile.mkdtemp(prefix="cratelens-", dir=parent))
    expected = {"manifest.json", "LICENSE", "cratelens" + (".exe" if win else ""),
                "cratelens-driver" + (".exe" if win else "")}
    try:
        if win:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                if sorted(archive.namelist()) != sorted(expected):
                    raise ValueError("Unexpected ZIP contents")
                for member in expected:
                    (dest / member).write_bytes(archive.read(member))
        else:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
                members = archive.getmembers()
                if sorted(x.name for x in members) != sorted(expected) or not all(x.isfile() for x in members):
                    raise ValueError("Unexpected tar contents")
                for member in members:
                    file = dest / member.name
                    with file.open("wb") as out, archive.extractfile(member) as source:
                        shutil.copyfileobj(source, out)
                    if file.name.startswith("cratelens"):
                        file.chmod(0o755)
        manifest = json.loads((dest / "manifest.json").read_text())
        if manifest["version"] != tag[1:] or manifest["target"] != host:
            raise ValueError("Archive manifest does not match the selected release and host")
        return dest, manifest
    except Exception:
        shutil.rmtree(dest)
        raise


def rustup_binary(env, workspace, channel, name):
    which = ["rustup", "which", "--toolchain", channel, name]
    result = subprocess.run(which, cwd=workspace, env=env, capture_output=True, encoding="utf-8")
    if result.returncode:
        subprocess.run(["rustup", "toolchain", "install", channel, "--no-self-update",
                        "--profile", "minimal"], cwd=workspace, env=env, check=True)
        result = subprocess.run(which, cwd=workspace, env=env, stdout=subprocess.PIPE,
                                encoding="utf-8", check=True)
    return result.stdout.strip()


def select_compiler(env, workspace, manifest):
    selected = env["RUSTUP_TOOLCHAIN"]
    env["RUSTC"] = rustup_binary(env, workspace, selected, "rustc")
    identity = subprocess.check_output([env["RUSTC"], "-vV"], cwd=workspace, env=env, encoding="utf-8").splitlines()
    expected = {"release": manifest["toolchain"], "host": manifest["target"], "commit": manifest["rustc_commit"]}
    matches = all(f"{key}: {expected[field]}" in identity
                  for key, field in [("release", "release"), ("host", "host"), ("commit-hash", "commit")])
    # Cargo can resolve features before the driver reports a compiler mismatch.
    # An older Cargo may ignore the private lock path and write to the checkout.
    env["CARGO"] = rustup_binary(env, workspace, selected if matches else manifest["toolchain"], "cargo")
    if matches:
        # A loadable driver can be part of basic rustc on some hosts. Ask
        # rustup for the documented components even on such installations.
        installed = subprocess.check_output(["rustup", "component", "list", "--installed",
                                             "--toolchain", selected], cwd=workspace, env=env,
                                            encoding="utf-8").splitlines()
        names = {line.removesuffix("-" + manifest["target"]) for line in installed}
        missing = [] if "rustc-dev" in names else ["rustc-dev"]
        if not names.intersection({"llvm-tools", "llvm-tools-preview"}):
            missing.append("llvm-tools-preview")
        if missing:
            subprocess.run(["rustup", "component", "add", *missing, "--toolchain", selected],
                           cwd=workspace, env=env, check=True)
    return expected if matches else None


def main():
    env = os.environ.copy()
    strict = env.get("CL_STRICT_WAIVERS", "false")
    if strict not in ("false", "true"):
        print("strict-waivers must be 'true' or 'false'", file=sys.stderr)
        return 3
    tag = release_tag(env.get("CL_TAG"), env.get("CL_ACTION_REF"))
    binary, manifest = install(tag, env.get("CL_DIST"), env["RUNNER_TEMP"])
    workspace = Path(env["CL_WORKDIR"]).resolve()
    cli = binary / ("cratelens.exe" if os.name == "nt" else "cratelens")
    command = env["CL_COMMAND"]
    if command == "check":
        selected = env.get("CL_TOOLCHAIN") or env.get("RUSTUP_TOOLCHAIN") or manifest["toolchain"]
        if not selected or selected.startswith("-"):
            print("Invalid rustup toolchain. Supply a toolchain name without a leading dash.", file=sys.stderr)
            return 3
        env["RUSTUP_TOOLCHAIN"] = selected
        try:
            expected = select_compiler(env, workspace, manifest)
        except (OSError, subprocess.CalledProcessError) as error:
            print(f"CrateLens toolchain setup failed: {error}\nCheck the working directory and rustup. "
                  f"Verify rustc and cargo for {selected} and the archive toolchain "
                  f"{manifest['toolchain']}.", file=sys.stderr)
            return 1
        args = [cli, "check"]
        for option in ["base", "config"]:
            if value := env.get("CL_" + option.upper()):
                args += ["--" + option, value]
        if base_sha := env.get("CL_BASE_SHA"):
            args.extend(["--base-sha", base_sha])
        if strict == "true":
            args.append("--strict-waivers")
        selected_names = [s.strip() for s in re.split(r"[,\n]", env.get("CL_SCENARIO", "")) if s.strip()]
        for name in selected_names:
            args.extend(["--scenario", name])
        reports = binary / "reports"
        args += ["--report-dir", reports]
    elif command == "diff" and env.get("CL_BASE") and env.get("CL_HEAD"):
        if base_sha := env.get("CL_BASE_SHA"):
            env["CRATELENS_BASE_SHA"] = base_sha
        args = [cli, "diff", env["CL_BASE"], env["CL_HEAD"]]
    else:
        raise ValueError("Select check or provide base and head reports for diff")
    result = subprocess.run([*args, "--format", env["CL_FORMAT"]], cwd=workspace, env=env, capture_output=True)
    sys.stderr.buffer.write(result.stderr)
    code = result.returncode
    complete = False
    if command == "diff":
        summary = result.stdout if env["CL_FORMAT"] == "markdown" else b""
    else:
        try:
            report, markdown, _ = report_bundle.read(
                reports, result, env["CL_FORMAT"], bool(env.get("CL_CONFIG")), selected_names)
            for run in report["scenarios"].values() or [report]:
                if run["exit_code"] < 2 and run["execution"]["compiler"] != expected:
                    raise ValueError("Completed check used a different compiler than the selected release")
            if env.get("CL_BASE"):
                base = env.get("CL_BASE_SHA") or env.get("CRATELENS_BASE_SHA")
                comparison = report["comparison"]
                if comparison is None:
                    # Even a policy error can be compared with a readable baseline.
                    if code != 3 or not any(isinstance(e, str) and e.startswith("base comparison: ")
                                            for e in report["configuration_errors"]):
                        raise ValueError("Missing comparison for the selected base")
                elif base and comparison["base_sha"] != base:
                    raise ValueError("Mismatched comparison for the selected base")
            summary = markdown.encode("utf-8")
            complete = True
        except (OSError, ValueError, KeyError, TypeError) as error:
            print(f"CrateLens report delivery failed: {error}", file=sys.stderr)
            code = 3 if code == 3 else 2
            summary = b"CrateLens reports unavailable or inconsistent. See the check diagnostics.\n"
    if complete or command == "diff":
        sys.stdout.buffer.write(result.stdout)
    elif result.returncode in (1, 2, 3) and result.stdout:
        print("Unverified command output follows. Discard saved reports.", file=sys.stderr)
        sys.stderr.buffer.write(result.stdout)
    if summary and env.get("GITHUB_STEP_SUMMARY"):
        with open(env["GITHUB_STEP_SUMMARY"], "ab") as out:
            out.write(summary)
    if output := env.get("GITHUB_OUTPUT"):
        with open(output, "a", encoding="utf-8") as out:
            out.write(f"bin={binary}\nexit-code={code}\n")
            if complete:
                out.write(f"report-dir={reports}\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
