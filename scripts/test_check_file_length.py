#!/usr/bin/env python3
"""Unit and adversarial negative tests for `scripts/check-file-length.py`."""

from __future__ import annotations

import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPT_PATH = pathlib.Path(__file__).resolve().parent / "check-file-length.py"
SPEC = importlib.util.spec_from_file_location("check_file_length", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)

REPO_ROOT = SCRIPT_PATH.resolve().parents[1]


def write_lines(
    path: pathlib.Path,
    count: int,
    *,
    newline: str = "\n",
    trailing_newline: bool = True,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    body = newline.join(f"// synthetic line {index}" for index in range(count))
    if trailing_newline and count:
        body += newline
    path.write_bytes(body.encode("utf-8"))


def seed_legacy_root(root: pathlib.Path) -> None:
    for rel, baseline in MOD.LEGACY_WHITELIST.items():
        write_lines(root / rel, baseline)


def run_guard(root: pathlib.Path | None = None) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, "-B", str(SCRIPT_PATH)]
    if root is not None:
        command.extend(["--root", str(root)])
    return subprocess.run(
        command,
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


class CheckFileLengthTests(unittest.TestCase):
    def test_repository_default_guard_passes(self) -> None:
        result = run_guard()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("OK:", result.stdout)
        self.assertIn(f"hard limit {MOD.MAX_LINES} lines", result.stdout)

    def test_repository_explicit_root_passes(self) -> None:
        result = run_guard(REPO_ROOT)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{len(MOD.LEGACY_WHITELIST)} legacy whitelist files", result.stdout)

    def test_new_file_at_hard_limit_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            seed_legacy_root(root)
            write_lines(root / "crates/solen_core/src/new_ok.rs", MOD.MAX_LINES)
            result = run_guard(root)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_new_file_one_over_hard_limit_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            seed_legacy_root(root)
            write_lines(root / "crates/solen_core/src/new_bad.rs", MOD.MAX_LINES + 1)
            result = run_guard(root)
            self.assertEqual(result.returncode, 1)
            self.assertIn("crates/solen_core/src/new_bad.rs", result.stderr)
            self.assertIn(f"exceeds hard limit {MOD.MAX_LINES}", result.stderr)

    def test_whitelisted_file_at_baseline_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            seed_legacy_root(root)
            result = run_guard(root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("HINT:", result.stdout)

    def test_whitelisted_file_growing_one_line_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            seed_legacy_root(root)
            rel = "crates/solen_engine/src/supervisor.rs"
            baseline = MOD.LEGACY_WHITELIST[rel]
            write_lines(root / rel, baseline + 1)
            result = run_guard(root)
            self.assertEqual(result.returncode, 1)
            self.assertIn(rel, result.stderr)
            self.assertIn(f"exceeds whitelist baseline {baseline}", result.stderr)

    def test_whitelisted_file_shrunk_to_limit_must_be_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            seed_legacy_root(root)
            rel = "crates/solen_engine/src/supervisor.rs"
            write_lines(root / rel, MOD.MAX_LINES)
            result = run_guard(root)
            self.assertEqual(result.returncode, 1)
            self.assertIn(rel, result.stderr)
            self.assertIn("remove it from LEGACY_WHITELIST", result.stderr)

    def test_whitelisted_file_shrunk_below_limit_must_be_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            seed_legacy_root(root)
            rel = "crates/solen_engine/src/supervisor.rs"
            write_lines(root / rel, MOD.MAX_LINES - 1)
            result = run_guard(root)
            self.assertEqual(result.returncode, 1)
            self.assertIn(rel, result.stderr)
            self.assertIn("remove it from LEGACY_WHITELIST", result.stderr)

    def test_whitelisted_file_shrunk_above_limit_passes_with_hint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            seed_legacy_root(root)
            rel = "crates/solen_engine/src/supervisor.rs"
            baseline = MOD.LEGACY_WHITELIST[rel]
            write_lines(root / rel, baseline - 1)
            result = run_guard(root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f"HINT: {rel} shrank to {baseline - 1} lines", result.stdout)
            self.assertIn("tighten LEGACY_WHITELIST", result.stdout)

    def test_whitelist_missing_file_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            seed_legacy_root(root)
            rel = "crates/solen_engine/src/supervisor.rs"
            (root / rel).unlink()
            result = run_guard(root)
            self.assertEqual(result.returncode, 1)
            self.assertIn(rel, result.stderr)
            self.assertIn("missing from the scanned tree", result.stderr)

    def test_non_rust_and_outside_crates_files_are_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            seed_legacy_root(root)
            write_lines(root / "crates/solen_core/README.md", MOD.MAX_LINES + 500)
            write_lines(root / "crates/solen_core/src/notes.txt", MOD.MAX_LINES + 500)
            write_lines(root / "scripts/outside.rs", MOD.MAX_LINES + 500)
            result = run_guard(root)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_invalid_utf8_rust_file_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            seed_legacy_root(root)
            bad = root / "crates/solen_core/src/bad_encoding.rs"
            bad.parent.mkdir(parents=True, exist_ok=True)
            bad.write_bytes(b"\xff\xfe\x00not utf-8\n")
            result = run_guard(root)
            self.assertEqual(result.returncode, 1)
            self.assertIn("unable to read crates/solen_core/src/bad_encoding.rs", result.stderr)

    def test_missing_crates_directory_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            result = MOD.check_root(root, whitelist={})
            self.assertTrue(any("crates/ directory not found" in v for v in result.violations))

    def test_line_count_handles_blank_lines_crlf_and_unterminated_lines(self) -> None:
        cases = [
            ("", 0),
            ("\n", 1),
            ("a", 1),
            ("a\n", 1),
            ("a\nb", 2),
            ("a\nb\n", 2),
            ("a\n\nb\n", 3),
            ("a\r\nb\r\n", 2),
            ("a\r\nb", 2),
            ("a\rb\r", 2),
            ("\r\n\r\n", 2),
        ]
        for source, expected in cases:
            with self.subTest(source=source):
                self.assertEqual(MOD.count_lines(source), expected)

    def test_crlf_and_unterminated_file_hit_exact_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            seed_legacy_root(root)
            crlf = root / "crates/solen_core/src/crlf_ok.rs"
            write_lines(crlf, MOD.MAX_LINES, newline="\r\n", trailing_newline=False)
            result = run_guard(root)
            self.assertEqual(result.returncode, 0, result.stderr)

            write_lines(crlf, MOD.MAX_LINES + 1, newline="\r\n", trailing_newline=False)
            result = run_guard(root)
            self.assertEqual(result.returncode, 1)
            self.assertIn("crlf_ok.rs", result.stderr)
            self.assertIn(f"exceeds hard limit {MOD.MAX_LINES}", result.stderr)

    def test_invalid_whitelist_baseline_at_or_below_limit_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rel = "crates/solen_core/src/tiny.rs"
            write_lines(root / rel, MOD.MAX_LINES)
            result = MOD.check_root(root, whitelist={rel: MOD.MAX_LINES})
            self.assertTrue(any("whitelist baseline" in v for v in result.violations))


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CheckFileLengthTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
