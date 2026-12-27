#!/usr/bin/env python3
"""Check the Git index and optionally every tree in a pending push."""

import argparse
from collections.abc import Iterable
import os
from pathlib import Path
import subprocess
import sys

PUBLIC_MARKDOWN = {
    "README.md", "README.zh.md", "deploy/README.md", "docs/brand/BRAND-GUIDE.md",
    "docs/decisions.md", "docs/migration.md", "docs/web-ui.md", "frontend/README.md",
}
PRIVATE_DIRS = {"plans", "rfcs", "reviews", "agent-docs", "archive", "ops"}
PRIVATE_NAMES = {
    "agents.md", "claude.md", "codex.md", "gemini.md", ".cursorrules", ".clinerules", ".env",
}
PRIVATE_SUFFIXES = (".windsurfrules", ".db", ".db-wal", ".db-shm", ".key", ".pem", ".p12")


def check_tracked_paths(paths: Iterable[str]) -> list[str]:
    """Return disallowed Git paths, preserving the original spelling for diagnostics."""
    violations = []
    for path in paths:
        *dirs, name = path.casefold().split("/")
        if (name.endswith(".md") and path not in PUBLIC_MARKDOWN
                or PRIVATE_DIRS.intersection(dirs)
                or ("docs", "architecture") in zip(dirs, dirs[1:])
                or name in PRIVATE_NAMES or name.endswith(PRIVATE_SUFFIXES)
                or name.startswith(".env.") and path != "deploy/.env.solen.example"):
            violations.append(path)
    return violations


def git(root: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", root, *args], env=dict(os.environ, GIT_OPTIONAL_LOCKS="0"),
        stdout=subprocess.PIPE, check=True,
    )
    return result.stdout.decode("utf-8")


def paths_from_git(output: str) -> list[str]:
    if not output.endswith("\0"):
        raise ValueError("empty or unterminated Git path list")
    paths = output[:-1].split("\0")
    if "" in paths:
        raise ValueError("empty Git path")
    return paths


def check_tree(label: str, paths: list[str]) -> None:
    bad = check_tracked_paths(paths)
    if bad:
        raise ValueError(f"{label} contains prohibited paths: {ascii(bad)}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--check-range", "--check-history", metavar="BASE..HEAD")
    args = parser.parse_args()
    try:
        root = args.root.resolve(strict=True)
        top = git(root, "rev-parse", "--show-toplevel").removesuffix("\n")
        if not top or Path(top).resolve(strict=True) != root:
            raise ValueError("--root must be the Git repository root")
        tracked = paths_from_git(git(root, "ls-files", "-z"))
        check_tree("index", tracked)
        commits = []
        if args.check_range is not None:
            base, _, head = args.check_range.partition("..")
            if not base or not head or head.startswith(".") or ".." in head:
                raise ValueError("expected BASE..HEAD")
            commits = git(root, "rev-list", "--end-of-options", args.check_range, "--").splitlines()
            for commit in commits:
                tree = git(root, "ls-tree", "-r", "--name-only", "-z", commit)
                check_tree(commit, paths_from_git(tree) if tree else [])
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"Public repository hygiene failed: {exc}", file=sys.stderr)
        return 1
    print(f"OK: {len(tracked)} tracked paths, {len(commits)} historical trees checked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
