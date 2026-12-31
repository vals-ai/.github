"""Publish one advisory review on the event PR from an isolated job."""

import io
import json
import os
import re
import runpy
import subprocess
import zipfile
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


def publish(pr: dict[str, Any], result: dict[str, Any]) -> None:
    repo = os.environ["GITHUB_REPOSITORY"]
    path = f"repos/{repo}/pulls/{pr['number']}"
    head, base = pr["head"]["sha"], pr["base"]["sha"]
    if (result["head"], result["base"], result["pr"]) != (head, base, pr["number"]):
        raise ValueError("Review artifact does not match this revision")
    validate = runpy.run_path(str(Path(__file__).with_name("review.py")))["validate"]
    findings = validate({"findings": result["findings"]})
    files: dict[str, set[int]] = {}
    current = json.loads(api(path))
    pages = (current["changed_files"] + 99) // 100
    for page in range(1, pages + 1):
        for file in json.loads(api(f"{path}/files?per_page=100&page={page}")):
            files[file["filename"]] = added_lines(file.get("patch", ""))
    if len(files) != current["changed_files"]:
        raise ValueError("Incomplete PR file inventory")
    comments, summary = [], []
    for finding in findings:
        file, line = finding["file"], finding["line"]
        if file not in files:
            raise ValueError("Finding does not belong to a changed file")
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
    if findings:
        api(path + "/reviews", body)


def main() -> None:
    pr = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())["pull_request"]
    repo = os.environ["GITHUB_REPOSITORY"]
    artifact = int(os.environ["RESULT_ID"])
    data = api(f"repos/{repo}/actions/artifacts/{artifact}/zip")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        info = archive.getinfo("claudecode-results.json")
        if info.file_size > 100000:
            raise ValueError("Oversized review artifact")
        publish(pr, json.loads(archive.read(info)))


if __name__ == "__main__":
    main()
