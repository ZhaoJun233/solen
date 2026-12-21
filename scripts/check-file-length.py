#!/usr/bin/env python3
"""Enforce the 1000-line hard cap on crates/**/*.rs with a shrink-only legacy whitelist."""

from __future__ import annotations

import argparse
import pathlib
import sys
from collections.abc import Mapping
from typing import NamedTuple

MAX_LINES = 1000
REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]

# Files already over MAX_LINES at acaefa6732356e7003dac97ac299489e42d7ab96.
# Ratchet only shrinks: growing fails, and entries at or below MAX_LINES must be removed.
LEGACY_WHITELIST: dict[str, int] = {
    "crates/solen_channels/src/feishu/tests.rs": 1012,
    "crates/solen_channels/src/onebot/mod.rs": 1058,
    "crates/solen_channels/src/qq_official/protocol.rs": 1062,
    "crates/solen_channels/src/qq_official/tests.rs": 2151,
    "crates/solen_channels/src/token_cache.rs": 1202,
    "crates/solen_core/src/config.rs": 2156,
    "crates/solen_core/src/ports.rs": 1671,
    "crates/solen_engine/src/lib.rs": 3086,
    "crates/solen_engine/src/supervisor.rs": 2648,
    "crates/solen_engine/src/tests/webhook.rs": 4011,
    "crates/solen_plugins/src/builtin/mod.rs": 1103,
    "crates/solen_plugins/src/mcp_http.rs": 1081,
    "crates/solen_plugins/src/mcp_stdio.rs": 1252,
    "crates/solen_providers/src/lib.rs": 1551,
    "crates/solen_providers/src/wire.rs": 1206,
    "crates/solen_server/src/lib.rs": 1066,
    "crates/solen_server/tests/e2e_phase3_onebot_memory_and_stability.rs": 1615,
    "crates/solen_server/tests/e2e_phase3b_feishu.rs": 1811,
    "crates/solen_storage/src/lib.rs": 2175,
    "crates/solen_storage/src/store.rs": 3077,
}


class ScanResult(NamedTuple):
    scanned: int
    whitelisted: int
    violations: list[str]
    hints: list[str]


def count_lines(source: str) -> int:
    """Count physical lines; CRLF/CR normalize to LF and an unterminated last line counts."""
    normalized = source.replace("\r\n", "\n").replace("\r", "\n")
    if not normalized:
        return 0
    return normalized.count("\n") + (0 if normalized.endswith("\n") else 1)


def _scan_tree(root: pathlib.Path) -> tuple[dict[str, int], list[str]]:
    crates_dir = root / "crates"
    if not crates_dir.is_dir():
        return {}, [f"crates/ directory not found under {root}"]
    counts: dict[str, int] = {}
    violations: list[str] = []
    for path in sorted(crates_dir.rglob("*.rs"), key=lambda p: p.relative_to(root).as_posix()):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        try:
            counts[rel] = count_lines(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError) as exc:
            violations.append(f"unable to read {rel}: {exc}")
    return counts, violations


def check_root(
    root: pathlib.Path,
    whitelist: Mapping[str, int] = LEGACY_WHITELIST,
    max_lines: int = MAX_LINES,
) -> ScanResult:
    """Validate every crates/**/*.rs file against the hard cap and shrink-only whitelist."""
    counts, violations = _scan_tree(root)
    hints: list[str] = []
    whitelisted = 0

    for rel in sorted(counts):
        lines = counts[rel]
        if rel in whitelist:
            baseline = whitelist[rel]
            whitelisted += 1
            if baseline <= max_lines:
                violations.append(
                    f"{rel}: whitelist baseline {baseline} <= hard limit {max_lines}; "
                    "remove it from LEGACY_WHITELIST"
                )
            elif lines > baseline:
                violations.append(
                    f"{rel}: {lines} lines exceeds whitelist baseline {baseline} "
                    "(ratchet may only shrink)"
                )
            elif lines <= max_lines:
                violations.append(
                    f"{rel}: {lines} lines is within hard limit {max_lines}; "
                    "remove it from LEGACY_WHITELIST"
                )
            elif lines < baseline:
                hints.append(
                    f"HINT: {rel} shrank to {lines} lines (baseline {baseline}); "
                    "tighten LEGACY_WHITELIST"
                )
        elif lines > max_lines:
            violations.append(
                f"{rel}: {lines} lines exceeds hard limit {max_lines} and is not whitelisted"
            )

    for rel in sorted(whitelist):
        if rel not in counts:
            violations.append(
                f"whitelist entry {rel} is missing from the scanned tree; "
                "remove it from LEGACY_WHITELIST"
            )

    return ScanResult(len(counts), whitelisted, violations, hints)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=REPO_ROOT,
        help="Repository root containing crates/ (defaults to this script's repository).",
    )
    args = parser.parse_args(argv)
    result = check_root(args.root.resolve())

    for hint in result.hints:
        print(hint)
    if result.violations:
        sys.stderr.write("Solen file length guard violations detected:\n")
        for item in result.violations:
            sys.stderr.write(f"  - {item}\n")
        return 1

    print(
        f"OK: {result.scanned} Rust files under crates/ within hard limit {MAX_LINES} lines; "
        f"{result.whitelisted} legacy whitelist files within ratchet."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
