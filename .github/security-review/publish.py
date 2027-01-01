"""Publish one advisory review on the event PR from an isolated job."""

import io
import json
import os
import re
import runpy
import subprocess
import zipfile
from collections.abc import Iterator
from functools import cache
from pathlib import Path
from typing import Any


def api(endpoint: str, body: dict[str, Any] | None = None) -> bytes:
    command = ["gh", "api", endpoint]
    if body is not None:
        command.extend(["--method", "POST", "--input", "-"])
    return subprocess.check_output(
        command, input=None if body is None else json.dumps(body).encode(),
        stderr=subprocess.DEVNULL, timeout=30,
    )


def added_lines(patch: str) -> set[int]:
    lines: set[int] = set()
    number = 0
    for text in patch.split("\n"):
        header = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", text)
        if header:
            number = int(header[1])
        elif text.startswith(("+", " ")):
            if text.startswith("+"):
                lines.add(number)
            number += 1
    return lines


def pages(endpoint: str) -> Iterator[dict[str, Any]]:
    page = 1
    while True:
        items = json.loads(api(f"{endpoint}?per_page=100&page={page}"))
        yield from items
        if len(items) < 100:
            return
        page += 1


def through_line(patch: str, line: int) -> str:
    hunk: list[str] = []
    number = 0
    for text in patch.split("\n"):
        header = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", text)
        if header:
            number = int(header[1])
            hunk = []
        elif text.startswith(("+", " ")):
            hunk.append(text)
            if number == line:
                return "\n".join(hunk)
            number += 1
    return ""


def publish(pr: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    repo = os.environ["GITHUB_REPOSITORY"]
    path = f"repos/{repo}/pulls/{pr['number']}"
    head, base = pr["head"]["sha"], pr["base"]["sha"]
    if (result["head"], result["base"], result["pr"]) != (head, base, pr["number"]):
        raise ValueError("Review artifact does not match this revision")
    validate = runpy.run_path(str(Path(__file__).with_name("review.py")))["validate"]
    findings = validate({"findings": result["findings"]})
    history = runpy.run_path(str(Path(__file__).with_name("history.py")))
    files: dict[str, set[int]] = {}
    patches: dict[str, str] = {}
    renamed: dict[str, str] = {}
    current = json.loads(api(path))
    for page in range(1, (current["changed_files"] + 99) // 100 + 1):
        for file in json.loads(api(f"{path}/files?per_page=100&page={page}")):
            name = file["filename"]
            if file.get("previous_filename"):
                renamed[file["previous_filename"]] = name
            patches[name] = file.get("patch", "")
            files[name] = added_lines(patches[name])
    if len(files) != current["changed_files"]:
        raise ValueError("Incomplete PR file inventory")
    previous = []
    for endpoint, inline in [("comments", True), ("reviews", False)]:
        for item in pages(f"{path}/{endpoint}"):
            for prior in history["parse"](item, inline):
                prior["file"] = renamed.get(prior["file"], prior["file"])
                previous.append(prior)
    @cache
    def tree(sha: str) -> str:
        return json.loads(api(f"repos/{repo}/git/commits/{sha}"))["tree"]["sha"]

    def duplicate(prior: dict[str, Any], candidate: dict[str, Any]) -> bool:
        if not history["same_issue"](prior, candidate):
            return False
        if prior["severity"] != "MEDIUM" or candidate["severity"] != "HIGH":
            return True
        commit = prior.get("commit")
        if not commit or not re.fullmatch(r"[0-9a-f]{40}", commit):
            return False
        if commit == head:
            return True
        try:
            return tree(commit) == tree(head)
        except subprocess.SubprocessError:
            return False

    comments, summary, published, repeated = [], [], [], []
    for index in sorted(range(len(findings)), key=lambda i: findings[i]["severity"]):
        finding = findings[index]
        file, line = finding["file"], finding["line"]
        if file not in files:
            raise ValueError("Finding does not belong to a changed file")
        candidate = dict(finding, hunk=through_line(patches[file], line))
        match = next((p for p in previous if duplicate(p, candidate)), None)
        if match:
            repeated.append({"index": index, "prior": match.get("id"), "inline": match.get("inline")})
            continue
        published.append(index)
        previous.append(candidate)
        title = f"🤖 **Security Issue: {finding['severity']} · {finding['category']}**"
        text = f"    {finding['description']}\n    Recommendation: {finding['recommendation']}"
        if line in files[file]:
            comments.append(dict(path=file, line=line, side="RIGHT", body=f"{title}\n\n{text}"))
        else:
            summary.append(f"{title}\n\n    {file} (check location)\n{text}")
    current = json.loads(api(path))
    if (
        current["state"] != "open" or current["head"]["sha"] != head
        or current["base"]["sha"] != base or current["head"]["repo"]["full_name"] != repo
    ):
        raise ValueError("PR closed or changed before publishing")
    body: dict[str, Any] = dict(commit_id=head, event="COMMENT", comments=comments)
    if summary:
        body["body"] = "\n\n".join(summary)
    if published:
        api(path + "/reviews", body)
    return {"published": published, "repeated": repeated}


def main() -> None:
    pr = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())["pull_request"]
    repo = os.environ["GITHUB_REPOSITORY"]
    artifact = int(os.environ["RESULT_ID"])
    data = api(f"repos/{repo}/actions/artifacts/{artifact}/zip")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        info = archive.getinfo("claudecode-results.json")
        if info.file_size > 100000:
            raise ValueError("Oversized review artifact")
        outcome = publish(pr, json.loads(archive.read(info)))
    outcome.update(repo=repo, pr=pr["number"], head=pr["head"]["sha"],
                   run=os.environ["GITHUB_RUN_ID"], attempt=os.environ["GITHUB_RUN_ATTEMPT"])
    Path("publication.json").write_text(json.dumps(outcome))
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
        print(f"Published {len(outcome['published'])}. Repeated {len(outcome['repeated'])}.", file=summary)
        for repeat in outcome["repeated"]:
            if repeat["prior"]:
                anchor = "discussion_r" if repeat["inline"] else "pullrequestreview-"
                url = f"https://github.com/{repo}/pull/{pr['number']}#{anchor}{int(repeat['prior'])}"
                print(f"- Finding {repeat['index'] + 1} matches an [earlier report]({url}).", file=summary)


if __name__ == "__main__":
    main()
