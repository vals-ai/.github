import json
import os
import subprocess
from pathlib import Path
from typing import Any, cast

import pytest
import yaml


def test_scanner_and_helper_checkouts_are_pinned_outside_reviewed_tree():
    root = Path(__file__).parents[1]
    workflow = cast(
        dict[str, Any],
        yaml.safe_load((root / ".github/workflows/claude-security-review.yml").read_text()),
    )
    steps = cast(list[dict[str, Any]], workflow["jobs"]["review"]["steps"])
    source = next(step for step in steps if step.get("name") == "Check out the exact PR revision")
    assert source["with"]["path"] == "source"
    assert source["with"]["fetch-depth"] == 0
    assert source["with"]["persist-credentials"] is False
    checkouts = [step for step in steps if step.get("with", {}).get("repository")]
    assert {step["with"]["repository"] for step in checkouts} == {
        "vals-ai/.github",
        "anthropics/claude-code-security-review",
    }
    for checkout in checkouts:
        settings = checkout["with"]
        assert len(settings["ref"]) == 40
        assert settings["path"] in {".security-review-action", ".security-review-tools"}
        assert settings["persist-credentials"] is False
        if settings["repository"] == "vals-ai/.github":
            assert checkout["if"] == "steps.credential.outputs.available == 'true'"
        else:
            assert checkout["if"] == "steps.route.outputs.full == 'true'"
    review = next(step for step in steps if step.get("name") == "Review changes")
    assert review["uses"] == "./.security-review-action"
    assert review["env"]["SECURITY_REVIEW_REPO_PATH"] == "${{ github.workspace }}/source"
    assert review["env"]["SECURITY_REVIEW_HEAD_SHA"] == "${{ github.event.pull_request.head.sha }}"
    assert review["env"]["SECURITY_REVIEW_BASE_SHA"] == "${{ github.event.pull_request.base.sha }}"
    assert any(step.get("name") == "Verify the scanner completed" for step in steps)


def review_steps() -> list[dict[str, Any]]:
    path = Path(__file__).parents[1] / ".github/workflows/claude-security-review.yml"
    return yaml.safe_load(path.read_text())["jobs"]["review"]["steps"]


def test_routing_precedes_review_and_only_verified_runs_can_advance():
    steps = review_steps()
    route = next(step for step in steps if step.get("id") == "route")
    assert "python3 -I .security-review-tools/" in route["run"]
    assert route["if"] == "steps.credential.outputs.available == 'true'"
    scanner = next(step for step in steps if step["name"] == "Review changes")
    assert steps.index(route) < steps.index(scanner)
    assert scanner["if"] == "steps.route.outputs.full == 'true'"
    assert scanner["with"]["run-every-commit"] == "true"
    assert scanner["with"]["claude-model"] == "claude-sonnet-5"
    marker = steps[-1]["with"]["name"]
    assert "steps.verified.outcome == 'success'" in marker
    assert "steps.route.outputs.decision != 'skip'" in marker
    assert "steps.route.outputs.marker" in marker


@pytest.mark.parametrize("outcome", ["success", "skipped", "failure"])
def test_metrics_distinguish_incomplete_from_clean(tmp_path: Path, outcome: str):
    steps = review_steps()
    env = dict(os.environ, GITHUB_STEP_SUMMARY=str(tmp_path / "summary"), VERIFIED=outcome)
    (tmp_path / "decision.json").write_text('{"decision":"review"}')
    if outcome != "skipped":
        (tmp_path / "review-usage.jsonl").write_text('{"estimated_usd":0.42}')
        (tmp_path / "claudecode-results.json").write_text(
            json.dumps(
                {
                    "findings": [],
                    "analysis_summary": {"review_completed": outcome == "success"},
                    "filtering_summary": {},
                }
            )
        )
        check = next(step for step in steps if step.get("id") == "verified")
        verified = subprocess.run(["bash", "-ec", check["run"]], cwd=tmp_path, env=env)
        assert (verified.returncode == 0) is (outcome == "success")
    subprocess.run(["bash", "-ec", steps[-2]["run"]], cwd=tmp_path, env=env, check=True)
    metrics = json.loads((tmp_path / "metrics.json").read_text())
    assert metrics["findings"] == (0 if outcome == "success" else None)
    assert metrics["verification"] == outcome
    assert metrics["reviewer"] == ([] if outcome == "skipped" else [{"estimated_usd": 0.42}])
