from __future__ import annotations

import runpy
import subprocess
from pathlib import Path
from typing import Callable

import pytest

module = runpy.run_path(str(Path(__file__).parents[1] / ".github/security-review/local_diff.py"))
evidence: Callable[[Path, str, str, int], str] = module["evidence"]
read_diff: Callable[[Path, str, str], str] = module["read_diff"]


def git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def commit(repo: Path) -> str:
    git(repo, "add", ".")
    git(repo, "commit", "-q", "--no-gpg-sign", "-m", "fixture")
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    git(tmp_path, "init", "--quiet")
    git(tmp_path, "config", "user.name", "Test")
    git(tmp_path, "config", "user.email", "test@example.invalid")
    return tmp_path


@pytest.mark.parametrize("padding", [12, 4000])
def test_gap_budget_preserves_both_changes(repo: Path, padding: int):
    path = repo / "regrade.py"
    between = ("    pass" + " " * padding + "\n") * 13
    body = between + "    providers = load_all()\n" + between
    path.write_text("def regrade():\n" + body + "    validate()\n")
    base = commit(repo)
    path.write_text("def regrade():\n    providers = ()\n" + body + "    validate(providers)\n")
    (repo / "large.txt").write_text("large change\n" * 14000)
    head = commit(repo)
    diff = read_diff(repo, base, head)
    assert "+    providers = ()" in diff and "+    validate(providers)" in diff
    assert diff.count("+large change") == 14000
    assert ("providers = load_all()" in diff) == (padding == 12)


def test_scoped_evidence_at_pinned_head(repo: Path):
    path = repo / "regrade.py"
    function = (
        "@operation\nasync def regrade():\n    providers = ()\n"
        + "    pass\n" * 90
        + "    providers = load_all()\n    validate(providers)\n"
    )
    path.write_text(function + "other = 1\n" * 2000)
    head = commit(repo)
    path.write_text("changed locally\n")
    commit(repo)
    report = evidence(repo, head, path.name, 3)
    assert report.startswith("complete function\n1: @operation\n2: async def regrade():\n")
    assert "94:     providers = load_all()" in report
    assert report.endswith("95:     validate(providers)\n")


def test_diff_retains_logical_git_lines(repo: Path):
    path = repo / "change.txt"
    path.write_bytes(b"old\n")
    base = commit(repo)
    path.write_bytes(b"one\rtwo\r\nthree\n")
    head = commit(repo)
    assert "+one\rtwo\n+three\n" in read_diff(repo, base, head)
    assert evidence(repo, head, path.name, 1) == "unavailable"


def test_literal_blob_only(repo: Path):
    (repo / "file.txt").write_text("original\n")
    (repo / "link.txt").symlink_to("file.txt")
    (repo / "raw").write_bytes(b"\x00test")
    (repo / "control\nname").write_text("hidden\n")
    (repo / "escaped").write_bytes(b"message\x1b[1m\n")
    (repo / "invalid").write_bytes(b"\xff")
    (repo / "bare-cr").write_bytes(b"line1\rline2\n")
    (repo / "crlf").write_bytes(b"one\r\ntwo\r\n")
    (repo / "big").write_bytes(b"x" * 2_000_001)
    (repo / "directory").mkdir()
    (repo / "directory/nested.txt").write_text("nested\n")
    head = commit(repo)
    (repo / "file.txt").write_text("dirty\n")
    assert evidence(repo, head, "file.txt", 1) == "complete file\n1: original\n"
    assert evidence(repo, head, "crlf", 2) == "complete file\n1: one\n2: two\n"
    for path in (
        "link.txt", "raw", "big", "directory", "*.txt", "../file.txt", "/file.txt", "",
        "control\nname", "escaped", "invalid", "bare-cr", "file.txt\0", "x" * 140000,
        ":(glob)*", "--help", "directory/../file.txt",
    ):
        assert evidence(repo, head, path, 1) == "unavailable"
    for line in (0, 2):
        assert evidence(repo, head, "file.txt", line) == "unavailable"
    with pytest.raises(ValueError):
        evidence(repo, "HEAD", "file.txt", 1)


@pytest.mark.parametrize("name", ["file.js", "incomplete.py"])
def test_partial_evidence_bound_in_bytes(repo: Path, name: str):
    (repo / name).write_text(("é" * 75 + "!\n") * 300 + "é" * 9000)
    head = commit(repo)
    result = evidence(repo, head, name, 131)
    assert result.startswith("partial excerpt\n") and "\n131: " in result
    assert len(result.encode()) <= 16000
    assert evidence(repo, head, name, 301) == "unavailable"


def test_innermost_scope_and_no_execution(repo: Path):
    name = "nested.py"
    (repo / name).write_text(
        "raise AssertionError('file executed')\n"
        "def outer():\n"
        "    def inner():\n"
        "        return 2\n"
        "    return inner()\n" + "\n" * 17000
    )
    head = commit(repo)
    report = evidence(repo, head, name, 4)
    assert report == "complete function\n3:     def inner():\n4:         return 2\n"


def test_parser_timeout_returns_partial(repo: Path, monkeypatch: pytest.MonkeyPatch):
    path = repo / "large.py"
    path.write_text("data = 1\n" * 2500)
    head = commit(repo)
    monkeypatch.setenv("REVIEW_KEY", "fixture")
    original = subprocess.run

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        if command[0] == "git":
            return original(command, stdout=subprocess.PIPE, check=True)
        assert command[1:3] == ["-I", "-S"]
        assert kwargs["env"] == {} and kwargs["input"] == path.read_bytes()
        raise subprocess.TimeoutExpired(command, 3)

    monkeypatch.setattr(subprocess, "run", run)
    assert evidence(repo, head, path.name, 123).startswith("partial excerpt\n")
