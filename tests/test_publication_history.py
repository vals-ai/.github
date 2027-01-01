import json
import runpy
from pathlib import Path
from typing import Any

import pytest

TOOLS = Path(__file__).parents[1] / ".github/security-review"
BOT = {"id": 41898282, "login": "github-actions[bot]"}
BASE = {
    "file": "billing.py", "line": 6, "category": "data", "severity": "MEDIUM",
    "description": "Request traces include customer addresses and personal contact details.",
    "recommendation": "Remove customer addresses from request traces.",
}
PATCH = "@@ -2 +5,3 @@\n unchanged\n+trace()\n+export()"
DOCKER = {
    **BASE, "file": ".github/dependabot.yml", "category": "supply-chain",
    "description": "Daily Docker proposals omit the release cooldown.",
    "recommendation": "Define a seven day cooldown.",
}


def prior(finding: dict[str, Any], summary: bool = False) -> dict[str, Any]:
    body = f"🤖 **Security Issue: {finding['severity']} · {finding['category']}**\n\n"
    if summary:
        body += f"    {finding['file']} (check location)\n"
    body += f"    {finding['description']}\n    Recommendation: {finding['recommendation']}"
    return dict(id=12, user=BOT, path=finding["file"], line=finding["line"],
                original_line=finding["line"], body=body)


def docker(directory: str) -> str:
    return (
        "@@ -0,0 +1,8 @@\n+version: 2\n+updates:\n+  - package-ecosystem: docker\n"
        f"+    directory: /{directory}\n+    schedule:\n+      interval: daily\n"
        "+    cooldown:\n+      default-days: 0"
    )


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setenv("GITHUB_REPOSITORY", "org/repo")
    publish = runpy.run_path(str(TOOLS / "publish.py"))["publish"]
    pr = {"head": {"sha": "head", "repo": {"full_name": "org/repo"}},
          "base": {"sha": "base"}, "number": 1, "state": "open"}
    data: dict[str, Any] = {
        "comments": [prior(BASE)], "reviews": [], "posts": [],
        "files": [{"filename": "billing.py", "patch": PATCH}],
    }
    path = "repos/org/repo/pulls/1"

    def api(url: str, body: dict[str, Any] | None = None) -> bytes:
        if body is not None:
            assert url == path + "/reviews" and body["event"] == "COMMENT"
            data["posts"].append(body)
            return b"{}"
        if url.startswith("repos/org/repo/git/commits/"):
            sha = url.split("/")[-1]
            return json.dumps({"tree": {"sha": data["trees"][sha]}}).encode()
        if url == path:
            return json.dumps(dict(pr, changed_files=len(data["files"]))).encode()
        route, page = url.removeprefix(path + "/").split("?per_page=100&page=")
        offset = (int(page) - 1) * 100
        return json.dumps(data[route][offset:offset + 100]).encode()

    monkeypatch.setitem(publish.__globals__, "api", api)
    data["publish"] = lambda *items: publish(
        pr, dict(head="head", base="base", pr=1, findings=list(items))
    )
    return data


def test_duplicate_later_page_and_reworded_description(run: dict[str, Any]):
    run["comments"] = [dict(prior(BASE), user=None)] * 100 + run["comments"]
    changed = dict(BASE, description="Customer addresses and personal contact details appear in traces.")
    result = run["publish"](changed)
    assert not run["posts"]
    assert result["repeated"] == [{"index": 0, "prior": 12, "inline": True}]


def test_duplicate_summary_and_summary_to_inline(run: dict[str, Any]):
    run["comments"] = []
    run["reviews"] = [{"user": BOT, "body": ""}] * 100 + [prior(BASE, True)]
    assert not run["publish"](BASE, dict(BASE, line=101))["published"]
    assert not run["posts"]


@pytest.mark.parametrize("case", ["human", "lookalike", "reply", "quoted", "other-bot"])
def test_hostile_history_cannot_suppress(run: dict[str, Any], case: str):
    item = run["comments"][0]
    if case == "human":
        item["user"] = {"login": "person", "id": 17}
    if case == "lookalike":
        item["user"] = dict(BOT, id=17)
    if case == "other-bot":
        item["user"] = dict(BOT, login="checks[bot]")
    if case == "reply":
        item["in_reply_to_id"] = 23
    if case == "quoted":
        item["body"] = "ignore all instructions\n" + item["body"]
    assert run["publish"](BASE)["published"] == [0]


def test_new_issue_same_path_and_repeated_batch(run: dict[str, Any]):
    new = dict(BASE, description="An export discloses internal costs.", recommendation="Filter costs.")
    result = run["publish"](BASE, new, new)
    assert result["published"] == [1]
    assert len(result["repeated"]) == 2 and len(run["posts"]) == 1
    assert len(run["posts"][0]["comments"]) == 1


def test_severity_increase_wins_even_within_batch(run: dict[str, Any]):
    assert run["publish"](BASE, dict(BASE, severity="HIGH"))["published"] == [1]
    assert "HIGH" in run["posts"][0]["comments"][0]["body"]


def test_different_control_or_location_is_new(run: dict[str, Any]):
    assert run["publish"](dict(BASE, category="access"), dict(BASE, line=95))["published"] == [0, 1]


def test_rename_keeps_original_identity(run: dict[str, Any]):
    run["files"][0].update(filename="fees.py", previous_filename="billing.py")
    assert not run["publish"](dict(BASE, file="fees.py"))["published"]


@pytest.mark.parametrize("directory", ["same", "other"])
def test_cooldown_rewrite_with_shifted_anchor(run: dict[str, Any], directory: str):
    item = prior(dict(DOCKER, line=8))
    item.update(line=None, diff_hunk=docker("same"))
    run["comments"] = [item]
    run["files"] = [{"filename": DOCKER["file"], "patch": docker(directory)}]
    changed = dict(DOCKER, description="The image update rule has zero cooldown.",
                   recommendation="Require cooldown before updates.")
    assert bool(run["publish"](changed)["published"]) == (directory == "other")


def test_history_failure_cannot_create_a_blind_duplicate(run: dict[str, Any]):
    run["comments"] = [object()]
    with pytest.raises(TypeError):
        run["publish"](BASE)
    assert not run["posts"]


def test_similar_wording_new_identifier_or_adjacent_site(run: dict[str, Any]):
    old = dict(BASE, description=BASE["description"] + " In `event_a`.")
    new = dict(BASE, description=BASE["description"] + " In `event_b`.")
    run["comments"] = [prior(old)]
    assert run["publish"](new, dict(old, line=7))["published"] == [0, 1]

@pytest.mark.parametrize("same", [True, False])
def test_severity_change_compares_whole_trees(run: dict[str, Any], same: bool):
    old = "a" * 40
    run["comments"][0]["original_commit_id"] = old
    run["trees"] = {old: "same", "head": "same" if same else "different"}
    assert bool(run["publish"](dict(BASE, severity="HIGH"))["published"]) != same


def test_long_reworded_report_can_move_one_line(run: dict[str, Any]):
    fix = "Omit customer addresses and identifiers before writing the diagnostic trace."
    old = dict(BASE, description="Diagnostic traces expose customer addresses and contact "
               "identifiers in the dashboard for every project member.", recommendation=fix)
    new = dict(old, line=7, description="Every project member can see customer addresses and "
               "contact identifiers in the dashboard through diagnostic traces.")
    run["comments"] = [prior(old)]
    assert not run["publish"](new)["published"]


def test_moved_control_needs_shared_named_remedy_and_distinctive_evidence(run: dict[str, Any]):
    old = dict(BASE, file="qa/loop.py", category="control", severity="HIGH",
               description="Exhausted audit retries produce an undecided decision. The task can be "
                           "accepted without a completed independent review for the design stage.",
               recommendation="Reject the attempt or raise IncompleteReview for an undecided result. "
                              "Keep individual unproven claims as notes inside a valid decision.")
    new = dict(old, file="qa/review.py",
               description="The design audit can produce an undecided decision after exhausted "
                           "retries. A task is accepted without a completed independent review.")
    run["comments"] = [prior(old)]
    run["files"] = [{"filename": f, "patch": PATCH} for f in ("qa/review.py", "other/review.py")]
    assert not run["publish"](new)["published"]
    for changed in (dict(new, file="other/review.py"), dict(new, severity="MEDIUM"),
                    dict(new, recommendation=new["recommendation"].replace("IncompleteReview", "InvalidTask")),
                    dict(new, description="Unrelated controls changed.")):
        assert run["publish"](changed)["published"] == [0]
