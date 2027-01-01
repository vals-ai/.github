"""Compare structured bot reports from the same pull request."""

import re
from collections.abc import Iterable
from typing import Any

REPORT = re.compile(
    r"🤖 \*\*Security Issue: (HIGH|MEDIUM) · ([a-z-]+)\*\*\n\n"
    r"(?:    ([^\n]+) \(check location\)\n)?"
    r"    ([^\n]+)\n    Recommendation: ([^\n]+)"
)
GENERIC = set(
    "about after again allows also before being change check could default does each "
    "ensure even file from have into issue more must only other should that their there "
    "these they this through using when where which will with without would".split()
)


def parse(item: dict[str, Any], inline: bool) -> Iterable[dict[str, Any]]:
    user = item["user"]
    if (
        not user or user["id"] != 41898282 or user["login"] != "github-actions[bot]"
        or item.get("in_reply_to_id") or not item["body"]
    ):
        return
    body = item["body"].replace("\r\n", "\n")
    parts = [body] if inline else re.split(r"\n\n(?=🤖 \*\*Security Issue: )", body)
    for part in parts:
        match = REPORT.fullmatch(part)
        if not match:
            continue
        severity, category, file, description, recommendation = match.groups()
        if (inline and file) or (not inline and not file):
            continue
        yield {
            "file": item["path"] if inline else file,
            "line": (item["line"] or item["original_line"]) if inline else None,
            "severity": severity, "category": category, "description": description,
            "recommendation": recommendation, "hunk": item.get("diff_hunk", ""),
            "id": item["id"], "inline": inline,
            "commit": item.get("original_commit_id" if inline else "commit_id"),
            "anchored": inline and item["line"] is not None,
        }


def words(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9_]{4,}", text.casefold())) - GENERIC


def entry(hunk: str) -> tuple[str, str] | None:
    ecosystem = directory = ""
    for line in hunk.splitlines():
        if line.startswith(("+", " ")):
            key, _, value = line[1:].strip().removeprefix("- ").partition(":")
            if key == "package-ecosystem":
                ecosystem, directory = value.strip(), ""
            elif key == "directory":
                directory = value.strip()
    return (ecosystem, directory) if ecosystem and directory else None


def moved_control(old: dict[str, Any], new: dict[str, Any]) -> bool:
    if (old["category"] != "control" or old["severity"] != new["severity"]
            or not old.get("id") or "/" not in new["file"]
            or old["file"].rsplit("/", 1)[0] != new["file"].rsplit("/", 1)[0]):
        return False
    for key in ("description", "recommendation"):
        left, right = words(old[key]), words(new[key])
        shared = len(left & right)
        if shared < 10 or 40 * shared < 9 * (len(left) + len(right)):
            return False
    symbols = r"\braise ([A-Z][A-Za-z_0-9]+)\b"
    names = set(re.findall(symbols, old["recommendation"]))
    return (len(names) == 1 and names == set(re.findall(symbols, new["recommendation"]))
            and not names & {"Exception", "RuntimeError", "ValueError", "TypeError", "HTTPException"})


def same_issue(old: dict[str, Any], new: dict[str, Any]) -> bool:
    if old["category"] != new["category"]:
        return False
    if old["file"] != new["file"]:
        return moved_control(old, new)
    before, after = old["description"], new["description"]
    nearby = old["line"] and abs(old["line"] - new["line"]) <= 3
    if new["file"] in {".github/dependabot.yml", ".github/dependabot.yaml"}:
        a, b = entry(old["hunk"]), entry(new["hunk"])
        if a and b:
            if a != b:
                return False
            if (
                new["category"] == "supply-chain"
                and "cooldown" in words(before) & words(after)
                and "cooldown" in words(old["recommendation"]) & words(new["recommendation"])
            ):
                return True
    if old["line"] and not nearby:
        return False
    adjacent = old.get("anchored", True) and old["line"] != new["line"]
    if before.casefold() == after.casefold():
        return not adjacent
    if not nearby:
        return False
    literals = r"`([^`]+)`"
    prior_ids, new_ids = set(re.findall(literals, before)), set(re.findall(literals, after))
    if prior_ids and new_ids and prior_ids != new_ids:
        return False
    left, right = words(before), words(after)
    common = len(left & right)
    shared_fix = words(old["recommendation"]) & words(new["recommendation"])
    if 4 * common < len(left) + len(right):
        return False
    if adjacent:
        return common >= 8 and len(shared_fix) >= 5
    return common >= 4 and len(shared_fix) >= 2
