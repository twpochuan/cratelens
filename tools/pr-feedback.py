"""Publish data from a completed read-only run using only trusted checkout code."""
import html
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from urllib.parse import unquote
from zipfile import ZipFile

import report_bundle


def api(path, data=None, method=None, binary=False):
    command = ["gh", "api", path]
    if method:
        command.extend(["--method", method])
    if data is not None:
        command.extend(["--input", "-"])
    result = subprocess.run(command, input=json.dumps(data).encode() if data is not None else None,
                            capture_output=True)
    if result.returncode:
        message = result.stderr.decode(errors="replace")
        if "HTTP 403" in message or "HTTP 404" in message:
            raise PermissionError("GitHub feedback is unavailable")
        raise RuntimeError("GitHub API request failed: " + message)
    return result.stdout if binary else json.loads(result.stdout)


def annotations(sarif):
    for result in sarif["runs"][0]["results"]:
        for loc in result.get("locations", [])[:1]:
            place = loc.get("physicalLocation", {})
            path = unquote(place.get("artifactLocation", {}).get("uri", ""))
            line = place.get("region", {}).get("startLine")
            if (not path or path.startswith("/") or "\\" in path or ":" in path
                    or any(x in ("", ".", "..") for x in path.split("/"))
                    or any(ord(c) < 32 for c in path) or type(line) is not int or line < 1):
                continue
            yield {"path": path, "start_line": line, "end_line": line,
                   "annotation_level": "failure" if result["level"] == "error" else "warning",
                   "message": result["message"]["text"][:4000], "title": result["ruleId"][:255]}


def report_files(archive):
    with ZipFile(io.BytesIO(archive)) as bundle:
        data = {}
        for name in ("cratelens.json", "cratelens.md", "cratelens.sarif"):
            entries = [x for x in bundle.infolist() if x.filename == name]
            if len(entries) != 1 or entries[0].file_size > 16 * 1024 * 1024:
                raise ValueError("Missing, ambiguous or oversized review report")
            data[name] = bundle.read(entries[0]).decode("utf-8")
    return json.loads(data["cratelens.json"]), data["cratelens.md"], json.loads(data["cratelens.sarif"])


def publish(repo, run, event_pr, request=api):
    prefix = "repos/" + repo
    run_id = int(run["id"])
    number = int(event_pr["number"])
    pr = request(f"{prefix}/pulls/{number}")
    if (pr["state"] != "open" or pr["head"]["repo"]["full_name"] != repo
            or pr["head"]["sha"] != run["head_sha"] or pr["base"]["sha"] != event_pr["base"]["sha"]):
        return "Stale or read-only review; original reports retained."
    listing = request(f"{prefix}/actions/runs/{run_id}/artifacts?name=cratelens-pr-review")
    artifacts = [a for a in listing["artifacts"] if a["name"] == "cratelens-pr-review" and not a["expired"]]
    if len(artifacts) != 1 or artifacts[0]["size_in_bytes"] > 32 * 1024 * 1024:
        raise ValueError("Missing, ambiguous or oversized review artifact")
    raw = request(f"{prefix}/actions/artifacts/{int(artifacts[0]['id'])}/zip", binary=True)
    head, markdown, sarif = report_files(raw)
    diff = head.get("comparison") or {}
    report_bundle.verify(head, markdown, sarif, head["exit_code"], require_policy=True)
    if head["execution"]["checked_sha"] != pr["head"]["sha"] or diff.get("base_sha") != pr["base"]["sha"]:
        raise ValueError("Review reports disagree with the pull request identities")
    if head["exit_code"] == 0 and run.get("conclusion") != "success":
        return "No passing feedback for an unsuccessful source workflow. See the original run."
    url = f"https://github.com/{repo}/actions/runs/{run_id}"
    # Treat artifact text as plain text when a privileged identity posts it.
    # Never turn a recovery command into a different command by cutting off flags.
    if len(markdown) > 8000:
        markdown = markdown[:8000].rpartition("\n")[0] + "\n[Preview truncated. See full reports.]"
    preview = html.escape(markdown).replace("@", "&#64;")
    marker = "<!-- cratelens-review -->"
    body = f"{marker}\n<pre>{preview}</pre>\n[Full reports and annotations]({url})"
    comments = request(f"{prefix}/issues/{number}/comments?per_page=100")
    prior = next((c for c in comments if c["user"]["login"] == "github-actions[bot]"
                  and c["body"].startswith(marker)), None)
    if prior:
        request(f"{prefix}/issues/comments/{int(prior['id'])}", {"body": body}, "PATCH")
    else:
        request(f"{prefix}/issues/{number}/comments", {"body": body}, "POST")
    summary = {"title": "CrateLens " + head["verdict"], "summary": f"[Full reports]({url})"}
    review = request(f"{prefix}/check-runs", {"name": "CrateLens annotations", "head_sha": pr["head"]["sha"],
                     "status": "in_progress", "details_url": url, "output": summary}, "POST")
    endpoint = f"{prefix}/check-runs/{int(review['id'])}"
    notes = list(annotations(sarif))
    for i in range(0, len(notes), 50):
        request(endpoint, {"output": {**summary, "annotations": notes[i:i+50]}}, "PATCH")
    request(endpoint, {"status": "completed", "conclusion": "success" if head["exit_code"] == 0 else "failure",
                       "output": summary}, "PATCH")
    return "Published PR summary and annotations."


def main():
    run = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())["workflow_run"]
    repo = os.environ["GITHUB_REPOSITORY"]
    prs = run.get("pull_requests", [])
    if (run["event"] != "pull_request" or run.get("path") != ".github/workflows/pr-check.yml"
            or run["head_repository"]["full_name"] != repo or len(prs) != 1):
        return "Read-only or unattributed run; see the job summary and downloadable reports."
    try:
        return publish(repo, run, prs[0])
    except PermissionError:
        return "Write permission unavailable; see the original job summary and downloadable reports."


if __name__ == "__main__":
    print(main())
