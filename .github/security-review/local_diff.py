"""Read a complete PR diff from the exact checked-out Git revision."""

from __future__ import annotations

import ast
import re
import subprocess
import sys
from pathlib import Path

EVIDENCE_BYTES = 16000


def _function(source: str, line: int) -> tuple[int, int] | None:
    scopes: list[tuple[int, int]] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.end_lineno:
            start = node.decorator_list[0].lineno if node.decorator_list else node.lineno
            if start <= line <= node.end_lineno:
                scopes.append((start, node.end_lineno))
    return max(scopes) if scopes else None


def _scope(source: str, line: int) -> tuple[int, int] | None:
    try:
        parser = subprocess.run(
            [sys.executable, "-I", "-S", __file__, str(line)],
            input=source.encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={},
            timeout=3,
        )
    except subprocess.TimeoutExpired:
        return None
    if parser.returncode or not parser.stdout:
        return None
    start, end = parser.stdout.split()
    return int(start), int(end)


def evidence(repository: Path, head: str, file: str, line: int) -> str:
    if re.fullmatch(r"[0-9a-f]{40}", head) is None:
        raise ValueError("Evidence requires the full head commit ID")
    if (
        line < 1
        or not file.isprintable()
        or len(file.encode()) > 4096
        or any(part in ("", ".", "..") for part in file.split("/"))
    ):
        return "unavailable"
    git = ["git", "--no-replace-objects", "--literal-pathspecs", "-C", str(repository)]
    entry = subprocess.check_output([*git, "ls-tree", "-l", "-z", head, "--", file])
    metadata, _, path = entry.partition(b"\t")
    if path != file.encode() + b"\0":
        return "unavailable"
    mode, kind, oid, size = metadata.split()
    if mode not in (b"100644", b"100755") or kind != b"blob" or int(size) > 2_000_000:
        return "unavailable"
    blob = subprocess.check_output([*git, "cat-file", "blob", oid.decode()])
    try:
        source = blob.decode().replace("\r\n", "\n")
    except UnicodeDecodeError:
        return "unavailable"
    if not source or re.search(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029]", source):
        return "unavailable"
    lines = source.removesuffix("\n").split("\n")
    if line > len(lines):
        return "unavailable"

    def render(scope: str, start: int, end: int) -> str:
        result = f"{scope}\n" + "".join(
            f"{i}: {lines[i - 1]}\n" for i in range(start, end + 1)
        )
        return result if len(result.encode()) <= EVIDENCE_BYTES else ""

    if len(blob) <= EVIDENCE_BYTES and (whole := render("complete file", 1, len(lines))):
        return whole
    if file.endswith(".py") and len(blob) <= 512000 and (scope := _scope(source, line)):
        if function := render("complete function", *scope):
            return function
    for radius in (80, 40, 20, 10, 5, 2, 1, 0):
        start, end = max(1, line - radius), min(len(lines), line + radius)
        if excerpt := render("partial excerpt", start, end):
            return excerpt
    return "unavailable"


def read_diff(repository: Path, base: str, head: str) -> str:
    for revision in (base, head):
        if re.fullmatch(r"[0-9a-f]{40}", revision) is None:
            raise ValueError("Review requires full base and head commit IDs")

    def git(*arguments: str) -> str:
        raw = subprocess.check_output(
            ["git", "--no-replace-objects", "-C", str(repository), *arguments]
        )
        return raw.decode().replace("\r\n", "\n")

    if git("rev-parse", "HEAD").strip() != head:
        raise ValueError("Checkout does not match the review head")

    if git("rev-parse", "--is-shallow-repository").strip() != "false":
        raise ValueError("Review requires complete Git history")

    git("diff", "--quiet", "HEAD", "--")
    merge_bases = git("merge-base", "--all", base, head).splitlines()
    if len(merge_bases) != 1:
        raise ValueError("Review requires one unambiguous merge base")

    args = (
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "--find-renames",
        "--ignore-submodules=none",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        merge_bases[0],
        head,
        "--",
    )
    expanded = git(*args[:4], "--unified=24", *args[4:])
    if len(expanded.encode()) <= 160000:
        return expanded
    compact = git(*args[:4], "--unified=3", "--inter-hunk-context=0", *args[4:])
    joined = git(*args[:4], "--unified=3", "--inter-hunk-context=24", *args[4:])
    size = len(compact.encode())
    budget = min(64000, max(16000, size * 15 // 100))
    return joined if len(joined.encode()) <= size + budget else compact


if __name__ == "__main__":
    if bounds := _function(sys.stdin.buffer.read().decode(), int(sys.argv[1])):
        print(*bounds)
