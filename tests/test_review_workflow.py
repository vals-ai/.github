import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml


ROOT = Path(__file__).parents[1] / ".github/workflows"


def workflow(name: str) -> dict[str, Any]:
    return yaml.safe_load((ROOT / f"{name}.yml").read_text())


def test_model_and_publisher_are_isolated():
    jobs = workflow("claude-security-review")["jobs"]
    review, publish = jobs["review"], jobs["publish"]
    assert set(review["permissions"].values()) == {"read"}
    assert publish["permissions"]["pull-requests"] == "write"
    assert "needs.review.outputs.comment == 'true'" in publish["if"]
    assert "secrets." not in str(publish)
    assert publish["concurrency"]["cancel-in-progress"] is False
    assert publish["steps"][2]["with"]["path"] == "publication.json"
    assert publish["steps"][0]["with"]["repository"] == "vals-ai/.github"
    assert "publish.py" in publish["steps"][1]["run"]
    for job in [review, publish, workflow("security-routing-shadow")["jobs"]["measure"]]:
        for step in job["steps"]:
            if "uses" in step:
                assert len(step["uses"].split("@")[1]) == 40
            if "checkout@" in step.get("uses", ""):
                settings = step["with"]
                assert settings["persist-credentials"] is False
                if settings["path"] == "source":
                    assert settings["ref"] == "${{ github.event.pull_request.head.sha }}"
                    assert settings["fetch-depth"] == 0
                else:
                    assert len(settings["ref"]) == 40
    verify = next(step for step in review["steps"] if step.get("id") == "verified")
    assert verify["if"] == "steps.route.outputs.full == 'true'"
    assert set(verify["env"]) == {"REVIEW_KEY"}
    assert "python3 -I .security-review-tools/" in verify["run"]
    marker = review["steps"][-1]["with"]["name"]
    assert "steps.verified.outcome == 'success'" in marker
    assert "steps.verified.outputs.manual == '0'" in marker
    assert "steps.route.outputs.decision != 'skip'" in marker


def test_shadows_cannot_write_or_change_primary():
    jobs = workflow("security-review-ruleset")["jobs"]
    assert "needs" not in jobs["security-review"]
    for arm in ("luna", "astra"):
        assert jobs[arm]["permissions"] == {"contents": "read"}
        assert list(jobs[arm]["secrets"]) == ["SHADOW_TOKEN"]
        assert arm.upper() in jobs[arm]["secrets"]["SHADOW_TOKEN"]
    shadow = workflow("security-routing-shadow")
    assert shadow["permissions"] == {"contents": "read"}
    assert shadow["jobs"]["measure"]["continue-on-error"] is True
    assert "needs.luna.outputs.astra" in jobs["astra"]["if"]


def review_steps() -> list[dict[str, Any]]:
    return workflow("claude-security-review")["jobs"]["review"]["steps"]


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
    subprocess.run(["bash", "-ec", steps[-2]["run"]], cwd=tmp_path, env=env, check=True)
    metrics = json.loads((tmp_path / "metrics.json").read_text())
    assert metrics["findings"] == (0 if outcome == "success" else None)
    assert metrics["verification"] == outcome
    assert metrics["reviewer"] == ([] if outcome == "skipped" else [{"estimated_usd": 0.42}])
