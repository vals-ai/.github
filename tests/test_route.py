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
    monkeypatch.setattr("secrets.randbelow", lambda n: n-1)
    monkeypatch.setattr("time.time", lambda: 1798800000)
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
        "GH_TOKEN": "github-read",
        "REVIEW_KEY": "test-key",
        "SHADOW": "false",
    }.items():
        monkeypatch.setenv(key, value)

    fixture: dict[str, Any] = {
        "event": {
            "action": "synchronize",
            "repository": {"visibility": "internal"},
            "pull_request": {"number": 7, "base": {"sha": base}, "head": {"sha": head}},
        },
        "previous": {
            "workflow_id": 3,
            "head_repository": {"id": 11},
            "head_sha": first,
            "event": "pull_request",
            "conclusion": "success",
            "referenced_workflows": [{"sha": "pin", "path": "vals-ai/.github/.github/workflows/claude-security-review.yml@pin"}],
        },
        "artifacts": [
            {
                "name": f"security-review-full-7-{base}",
                "expired": False,
                "id": 1,
                "created_at": "2026-12-31T21:00:00Z",
                "workflow_run": {"id": 1},
            }
        ],
        "response": {
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 150, "output_tokens": 2},
            "content": [{"type": "text", "text": json.dumps({"impact": "none"})}],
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
        return json.dumps({"workflow_id": 3, "referenced_workflows": [{"sha": "pin", "path": "vals-ai/.github/.github/workflows/claude-security-review.yml@pin"}]})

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
    assert result["gate_estimated_usd"] == pytest.approx(0.000016)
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
    history["response"]["content"][0]["text"] = json.dumps(
        {"impact": "access" if response == "REVIEW" else "none"}
    )
    result = run(history)
    (request,) = history["requests"]
    assert "combined security impact" in request["system"]
    assert "Any behavior change" not in request["system"]
    assert change in json.loads(request["messages"][0]["content"])["unreviewed_diff"]
    assert result["gate_policy"] == "security-impact-v2"
    assert result["decision"] == response.lower()
    assert result["full"] is full


@pytest.mark.parametrize("action", ["opened", "reopened"])
def test_first_review(history: dict[str, Any], action: str):
    history["event"]["action"] = action
    history["artifacts"] = []
    result = run(history)
    assert not result["full"] and result["basis"] == "whole-pr"
    request, = history["requests"]
    assert "code.py" in json.loads(request["messages"][0]["content"])["unreviewed_diff"]
    assert request["output_config"]["format"]["type"] == "json_schema"
    assert request["max_tokens"] == 256
    assert "tools" not in request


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
        commit("code.py", "reworked")
        history["event"]["pull_request"]["head"]["sha"] = commit("new.md", "rewritten")
    result = run(history)
    if change == "rewrite":
        assert result["basis"] == "since-review"
        assert result["since"] == history["previous"]["head_sha"]
        delta = json.loads(history["requests"][0]["messages"][0]["content"])["unreviewed_diff"]
        assert "new.md" in delta and "code.py" in delta
    else:
        assert result["basis"] == "whole-pr" and "since" not in result
        assert result["comparison_base"] == history["event"]["pull_request"]["base"]["sha"]
    assert len(history["requests"]) == 1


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
    [("auth.py", "change"), ("pyproject.toml", "ci"), ("large", "a" * 95000), ("pic", "\0")],
)
def test_force_review(history: dict[str, Any], path: str, content: str):
    history["event"]["pull_request"]["head"]["sha"] = commit(path, content)
    assert run(history)["full"] and not history["requests"]

def test_no_changes_since_verified_review(history: dict[str, Any]):
    history["event"]["pull_request"]["head"]["sha"] = history["previous"]["head_sha"]
    result = run(history)
    assert result["decision"] == "unchanged"
    assert result["full"] is False and not history["requests"]


def test_manual_override(history: dict[str, Any], monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    result = run(history)
    assert result["decision"] == "manual" and result["full"] and not result["compare"]


def test_random_audit_does_not_publish(history: dict[str, Any], monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("secrets.randbelow", lambda n: 0)
    history["event"]["action"] = "opened"
    result = run(history)
    assert result["shadow"] and result["full"] and result["decision"] == "skip"
    assert result["audit_rate"] == 0.05
    assert "comment=false" in Path("output").read_text()
    monkeypatch.setattr("time.time", lambda: 1800000000)
    result = run(history)
    assert not result["full"] and not result["compare"]


@pytest.mark.parametrize("path", ["test_registry_auth.py", "chart.yaml", "run_models.sh"])
def test_loose_keyword_is_not_a_bypass(history: dict[str, Any], path: str):
    history["event"]["pull_request"]["head"]["sha"] = commit(path, "renamed label")
    history["event"]["repository"]["visibility"] = "public"
    result = run(history)
    assert result["impact"] == "none" and not result["compare"]


def test_shadow_votes_are_separate(history: dict[str, Any], monkeypatch: pytest.MonkeyPatch):
    result = run(history)
    monkeypatch.setenv("ARM", "luna")
    monkeypatch.setenv("LIVE", result["decision"])
    monkeypatch.setenv("TOKEN", "example")
    monkeypatch.setenv("START", result["comparison_base"])
    monkeypatch.setattr("secrets.randbelow", lambda n: 10)
    def request(req: urllib.request.Request, timeout: int) -> BytesIO:
        assert req.data and req.full_url == "https://dev.model-gateway.vals.ai/query"
        body = json.loads(req.data)
        assert "tools" not in body and body["model"] == "decision/gpt-6-luna"
        questions = json.loads(body["inputs"][0]["text"])["questions"]
        votes = {k: {"choice": "REVIEW" if k == "data" else "SKIP"} for k in questions}
        return BytesIO(json.dumps({
            "metadata": {"in_tokens": 300, "out_tokens": 0, "cost": {"total": 0.00003}},
            "output_text": json.dumps({"answers": votes}),
        }).encode())
    monkeypatch.setattr(urllib.request, "urlopen", request)
    runpy.run_path(str(ROUTE.with_name("shadow.py")), run_name="__main__")
    shadow = json.loads(Path("shadow.json").read_text())
    assert shadow["decision"] == "review" and shadow["sample_astra"]
    assert shadow["usd"] == 0.00003 and shadow["astra_rate"] == 0.25
    assert result == json.loads(Path("decision.json").read_text())
    assert "unreviewed_diff" not in Path("shadow.json").read_text()
    monkeypatch.setenv("ARM", "astra")
    monkeypatch.setenv("TOKEN", "")
    runpy.run_path(str(ROUTE.with_name("shadow.py")), run_name="__main__")
    assert json.loads(Path("shadow.json").read_text())["decision"] == "unavailable"


@pytest.mark.parametrize(("size", "eligible"), [(127000, True), (149000, False)])
def test_large_text_shadow_keeps_production_review(
    history: dict[str, Any], size: int, eligible: bool
):
    history["event"]["pull_request"]["head"]["sha"] = commit("chart.py", "z" * size)
    result = run(history)
    assert result["full"] and result["decision"] == "needs-context"
    assert result["compare"] is eligible
    assert not history["requests"]


def test_reopen_identical_tree_is_free(history: dict[str, Any]):
    history["event"]["action"] = "reopened"
    history["event"]["pull_request"]["head"]["sha"] = history["previous"]["head_sha"]
    result = run(history)
    assert result["decision"] == "unchanged" and not result["compare"]
    assert not history["requests"] and not result["full"]


def test_out_of_order_markers_use_latest_success(history: dict[str, Any]):
    artifact = history["artifacts"][0]
    history["artifacts"] = [
        dict(artifact, id=2, workflow_run={"id": 2}),
        dict(artifact, id=3, created_at="2026-12-31T22:00:00Z"),
    ]
    result = run(history)
    assert result["since"] == history["previous"]["head_sha"]


@pytest.mark.parametrize("timeout", [False, True])
def test_missing_commit_triages_full_diff(
    history: dict[str, Any], monkeypatch: pytest.MonkeyPatch, timeout: bool
):
    history["previous"]["head_sha"] = "f" * 40
    process = subprocess.run
    attempts = []

    def execute(command: list[str], **kwargs: Any) -> Any:
        if "fetch" not in command:
            return process(command, **kwargs)
        attempts.append(command)
        assert command[-2:] == ["https://github.com/org/repo.git", "f" * 40]
        assert set(kwargs["env"]) == {"PATH", "HOME", "GH_TOKEN"}
        if timeout:
            raise subprocess.TimeoutExpired(command, 30)
        return subprocess.CompletedProcess(command, 1)

    monkeypatch.setattr(subprocess, "run", execute)
    result = run(history)
    assert len(attempts) == 1 and result["baseline_error"] == "missing-commit"
    assert result["decision"] == "skip" and result["basis"] == "whole-pr"
    message = json.loads(history["requests"][0]["messages"][0]["content"])
    assert "code.py" in message["unreviewed_diff"]


def test_rewritten_identical_tree_is_free(history: dict[str, Any]):
    git("checkout", "-q", history["previous"]["head_sha"])
    git("commit", "--amend", "-qm", "new title")
    head = git("rev-parse", "HEAD")
    assert head != history["previous"]["head_sha"]
    history["event"]["pull_request"]["head"]["sha"] = head
    result = run(history)
    assert result["decision"] == "unchanged"
    assert not history["requests"] and not result["full"] and not result["compare"]


def test_untrusted_revision_never_reaches_git(history: dict[str, Any]):
    history["previous"]["head_sha"] = "--config"
    assert run(history)["basis"] == "whole-pr"
