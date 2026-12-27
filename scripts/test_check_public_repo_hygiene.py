#!/usr/bin/env python3
"""Offline public repository policy and history regression tests."""

import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).with_name("check-public-repo-hygiene.py").resolve()
SPEC = importlib.util.spec_from_file_location("hygiene", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
hygiene = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(hygiene)


def guard(*args):
    return subprocess.run([sys.executable, "-B", SCRIPT, *args], capture_output=True, encoding="utf-8")


class PublicPaths(unittest.TestCase):
    def test_repository(self):
        result = guard()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("tracked paths", result.stdout)

    def test_public_paths(self):
        allowed = [
            "README.md", "README.zh.md", "deploy/README.md", "docs/brand/BRAND-GUIDE.md",
            "docs/decisions.md", "docs/migration.md", "docs/web-ui.md", "frontend/README.md", "deploy/.env.solen.example",
            "devops/config", "archive.rs", "docs/architecture-diagram.svg", "assets/plans.png",
        ]
        self.assertEqual(hygiene.check_tracked_paths(allowed), [])

    def test_private_paths(self):
        forbidden = [
            "docs/Decisions.md", "docs/decisions/review.md", "docs/decisions-plan.md",
            "docs/RFC-0001.md", "CI-HARDENING-PLAN-REVIEW.md", "docs/implementation-plan-v2.md",
            "frontend/docs/plans/x.md", "REVIEW.md", "AGENTS.md", "CLAUDE.md", "a/CODEX.md",
            "a/GEMINI.md", "Readme.MD", "docs/Migration.md", "x/.CursorRules", "a/.clinerules",
            ".windsurfrules", "a/tool.WINDSURFRULES", "frontend/docs/PLANS/x.txt", "rFcS/x",
            "a/reviews/b/c", "agent-docs/x", "a/Archive/x", "a/oPs/x", "docs/architecture/x",
            "frontend/DoCs/ARCHITECTURE/file", ".env.local", ".env", "a/.ENV", "a/.env.solen.example",
            "Deploy/.env.solen.example", "deploy/.env.solen.example.bak", "foo.db-wal", "a/foo.DB",
            "a/foo.db-shm", "secret.key", "x/a.PEM", "x/a.p12",
        ]
        for path in forbidden:
            with self.subTest(path=path):
                self.assertEqual(hygiene.check_tracked_paths([path]), [path])

    def test_strict_git_output(self):
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"\xff\0")):
            with self.assertRaises(UnicodeDecodeError):
                hygiene.git(SCRIPT.parents[1], "ls-files", "-z")
        for malformed in ("", "\0", "README.md", "README.md\0\0"):
            with self.subTest(output=malformed), self.assertRaises(ValueError):
                hygiene.paths_from_git(malformed)


class GitHistory(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.git("init", "-q")

    def git(self, *args):
        return subprocess.run([
            "git", "-C", self.root, "-c", "user.name=Fixture", "-c", "user.email=test@example.com",
            "-c", "commit.gpgSign=false", "-c", "core.hooksPath=.disabled-hooks", *args,
        ], check=True, stdout=subprocess.PIPE, encoding="utf-8").stdout.strip()

    def test_non_root_and_empty_index(self):
        result = guard("--root", self.root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("empty", result.stderr)
        child = self.root / "child"
        child.mkdir()
        (child / "file").touch()
        self.git("add", "child")
        self.assertNotEqual(guard("--root", child).returncode, 0)

    def test_added_then_deleted_document(self):
        (self.root / "README.md").touch()
        self.git("add", "README.md")
        self.git("commit", "-qm", "public")
        base = self.git("rev-parse", "HEAD")
        (self.root / "REVIEW.md").touch()
        self.git("add", "REVIEW.md")
        self.assertNotEqual(guard("--root", self.root).returncode, 0)
        self.git("commit", "-qm", "internal")
        dirty = self.git("rev-parse", "HEAD")
        self.git("rm", "-q", "REVIEW.md")
        self.git("commit", "-qm", "remove")
        clean = guard("--root", self.root, "--check-range", f"{dirty}..HEAD")
        self.assertEqual(clean.returncode, 0, clean.stderr)
        self.assertIn("1 historical", clean.stdout)
        result = guard("--root", self.root, "--check-range", f"{base}..HEAD")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(dirty, result.stderr)
        self.assertIn("REVIEW.md", result.stderr)
        for invalid in ("missing..HEAD", "..HEAD", "HEAD...HEAD", "HEAD"):
            with self.subTest(revisions=invalid):
                self.assertNotEqual(guard("--root", self.root, "--check-range", invalid).returncode, 0)


if __name__ == "__main__":
    unittest.main()
