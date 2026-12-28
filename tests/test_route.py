import json
import os
import runpy
import subprocess
import urllib.request
from io import BytesIO
from pathlib import Path
from typing import Any, cast

import pytest

ROUTE = Path(__file__).parents[1] / ".github/security-review/route.py"


def git(*args: str) -> str:
    return subprocess.check_output(["git", "-C", "source", *args], text=True).strip()


def commit(path: str, contents: str) -> str:
    (Path("source") / path).write_text(contents)
    git("add", ".")
    git("commit", "-qm", "change")
    return git("rev-parse", "HEAD")


@pytest.fixture
def history(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.chdir(tmp_path)
    Path("source").mkdir()
    git("init", "-q")
    git("config", "user.name", "Test")
    git("config", "user.email", "test@example.invalid")
    git("config", "commit.gpgsign", "false")
    base = commit("base", "original")
    first = commit("code.py", "original")
    commit("readme.md", "first skipped edit")
    head = commit("notes.md", "second edit")
    for key, value in {
        "GITHUB_REPOSITORY": "org/repo",
        "GITHUB_REPOSITORY_ID": "11",
        "GITHUB_RUN_ID": "2",
        "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_EVENT_PATH": "event",
        "GITHUB_OUTPUT": "output",
        "GITHUB_STEP_SUMMARY": "summary",
        "REVIEW_KEY": "test-key",
        "SHADOW": "false",
    }.items():
        monkeypatch.setenv(key, value)

    fixture: dict[str, Any] = {
        "event": {
            "action": "synchronize",
            "pull_request": {"number": 7, "base": {"sha": base}, "head": {"sha": head}},
        },
        "previous": {
            "workflow_id": 3,
            "head_repository": {"id": 11},
            "head_sha": first,
            "event": "pull_request",
            "conclusion": "success",
            "referenced_workflows": [{"sha": "pin"}],
        },
        "artifacts": [
            {
                "name": f"security-review-full-7-{base}",
                "expired": False,
                "workflow_run": {"id": 1},
            }
        ],
        "response": {
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 150, "output_tokens": 2},
            "content": [{"type": "text", "text": "SKIP"}],
        },
        "requests": [],
    }

    check_output = subprocess.check_output

    def api(cmd: list[str], **kwargs: Any) -> Any:
        if cmd[0] != "gh":
            return cast(str, check_output(cmd, **kwargs))
        if "artifacts?" in cmd[2]:
            assert f"name=security-review-full-7-{base}&" in cmd[2]
            return json.dumps({"artifacts": fixture["artifacts"]})
        if cmd[2].endswith("/runs/1"):
            return json.dumps(fixture["previous"])
        assert cmd[2].endswith("/runs/2")
        return json.dumps({"workflow_id": 3, "referenced_workflows": [{"sha": "pin"}]})

    def model(request: urllib.request.Request, timeout: int) -> BytesIO:
        assert request.full_url == "https://api.anthropic.com/v1/messages"
        assert timeout == 25
        assert isinstance(request.data, bytes)
        fixture["requests"].append(json.loads(request.data))
        if fixture["response"] is None:
            raise TimeoutError()
        return BytesIO(json.dumps(fixture["response"]).encode())

    monkeypatch.setattr(subprocess, "check_output", api)
    monkeypatch.setattr(urllib.request, "urlopen", model)
    return fixture


def run(history: dict[str, Any]) -> dict[str, Any]:
    Path("event").write_text(json.dumps(history["event"]))
    runpy.run_path(str(ROUTE), run_name="__main__")
    assert os.environ["REVIEW_KEY"] not in Path("decision.json").read_text()
    return json.loads(Path("decision.json").read_text())


@pytest.mark.parametrize("shadow", [True, False])
def test_decision_uses_all_unreviewed_commits_and_pr_inventory(
    history: dict[str, Any], monkeypatch: pytest.MonkeyPatch, shadow: bool
):
    monkeypatch.setenv("SHADOW", str(shadow).lower())
    result = run(history)
    assert result["full"] is shadow and result["decision"] == "skip"
    assert result["gate_estimated_usd"] == pytest.approx(0.000008)
    (request,) = history["requests"]
    message = json.loads(request["messages"][0]["content"])
    assert set(message["pr_files"]) == {"code.py", "readme.md", "notes.md"}
    assert "first skipped edit" in message["unreviewed_diff"]
    assert "second edit" in message["unreviewed_diff"]
    assert "code.py" not in message["unreviewed_diff"]
    assert "first skipped edit" not in Path("decision.json").read_text()


@pytest.mark.parametrize(
    ("change", "response", "full"),
    [
        ("return sorted(visible_rows, key=by_name)", "SKIP", False),
        ("return rows_for_user(user, tenant)", "REVIEW", True),
    ],
)
def test_functional_edits_use_security_impact_policy(
    history: dict[str, Any], change: str, response: str, full: bool
):
    history["event"]["pull_request"]["head"]["sha"] = commit("code.py", change)
    history["response"]["content"][0]["text"] = response
    result = run(history)
    (request,) = history["requests"]
    assert "combined security impact" in request["system"]
    assert "Any behavior change" not in request["system"]
    assert change in json.loads(request["messages"][0]["content"])["unreviewed_diff"]
    assert result["gate_policy"] == "security-impact-v1"
    assert result["decision"] == response.lower()
    assert result["full"] is full


@pytest.mark.parametrize("action", ["opened", "reopened"])
def test_first_review(history: dict[str, Any], action: str):
    history["event"]["action"] = action
    result = run(history)
    assert result["full"] and not history["requests"]
    assert "gate_policy" not in result


@pytest.mark.parametrize("change", ["failed", "foreign", "missing", "expired", "pin", "rewrite"])
def test_requires_completed_matching_baseline(history: dict[str, Any], change: str):
    if change == "failed":
        history["previous"]["conclusion"] = "failure"
    if change == "foreign":
        history["previous"]["workflow_id"] = 9
    if change == "missing":
        history["artifacts"] = []
    if change == "expired":
        history["artifacts"][0]["expired"] = True
    if change == "pin":
        history["previous"]["referenced_workflows"] = []
    if change == "rewrite":
        git("checkout", "-q", history["event"]["pull_request"]["base"]["sha"])
        history["event"]["pull_request"]["head"]["sha"] = commit("new.md", "rewritten")
    assert run(history)["full"] and not history["requests"]


@pytest.mark.parametrize("answer", ["REVIEW", "SKIP?", "timeout", "incomplete", "truncated"])
def test_only_explicit_skip_can_suppress_review(history: dict[str, Any], answer: str):
    if answer == "timeout":
        history["response"] = None
    elif answer == "incomplete":
        history["response"] = {}
    elif answer == "truncated":
        history["response"]["stop_reason"] = "max_tokens"
    else:
        history["response"]["content"][0]["text"] = answer
    assert run(history)["full"]


@pytest.mark.parametrize(
    ("path", "content"),
    [("auth.py", "change"), ("new.yaml", "ci"), ("large", "a" * 65000), ("pic", "\0")],
)
def test_force_review(history: dict[str, Any], path: str, content: str):
    history["event"]["pull_request"]["head"]["sha"] = commit(path, content)
    assert run(history)["full"] and not history["requests"]
