#!/usr/bin/env python3
"""Enforce Solen's strict acyclic 9-crate layer boundaries and active panic-deny attributes."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from typing import Any

LAYERS: dict[str, int] = {
    "solen_core": 0,
    "solen_storage": 1,
    "solen_providers": 1,
    "solen_channels": 1,
    "solen_plugins": 1,
    "solen_engine": 2,
    "solen_control": 2,
    "solen_server": 3,
    "solen_cli": 3,
}

# Explicit workspace-internal dependency allowlist per crate (RFC 0002).
ALLOWED_DEPS: dict[str, set[str]] = {
    "solen_core": set(),
    "solen_storage": {"solen_core"},
    "solen_providers": {"solen_core"},
    "solen_channels": {"solen_core"},
    "solen_plugins": {"solen_core"},
    "solen_engine": {"solen_core"},
    "solen_control": {"solen_core"},
    "solen_server": {
        "solen_core",
        "solen_storage",
        "solen_providers",
        "solen_channels",
        "solen_plugins",
        "solen_engine",
        "solen_control",
    },
    "solen_cli": {"solen_core", "solen_storage"},
}

REQUIRED_PANIC_DENY_LINTS: tuple[str, ...] = (
    "clippy::unwrap_used",
    "clippy::expect_used",
    "clippy::panic",
    "clippy::unreachable",
    "clippy::unimplemented",
    "clippy::todo",
)

CFG_ATTR_DENY_PATTERN = re.compile(
    r"#!\s*\[\s*cfg_attr\s*\(\s*not\s*\(\s*test\s*\)\s*,\s*deny\s*\(([^)]*)\)\s*\)\s*\]",
    re.DOTALL,
)


def _match_raw_string_prefix(source: str, idx: int) -> tuple[int, int] | None:
    """If a Rust raw string (`r`, `br`, `cr`) starts at `idx`, return (quote_end_idx, hashes)."""
    length = len(source)
    pos = idx
    if source[pos] in ("b", "c") and pos + 1 < length and source[pos + 1] == "r":
        if idx > 0 and (source[idx - 1].isalnum() or source[idx - 1] == "_"):
            return None
        pos += 2
    elif source[pos] == "r":
        if idx > 0 and (source[idx - 1].isalnum() or source[idx - 1] == "_"):
            return None
        pos += 1
    else:
        return None

    hashes = 0
    while pos < length and source[pos] == "#":
        hashes += 1
        pos += 1
    if pos < length and source[pos] == '"':
        return (pos + 1, hashes)
    return None


def _match_char_literal(source: str, idx: int) -> int | None:
    """If a Rust char or byte-char literal starts at `idx` (not a lifetime), return end index."""
    length = len(source)
    pos = idx
    if source[pos] == "b" and pos + 1 < length and source[pos + 1] == "'":
        if idx > 0 and (source[idx - 1].isalnum() or source[idx - 1] == "_"):
            return None
        pos += 1
    elif source[pos] != "'":
        return None

    # Now source[pos] == "'"
    cursor = pos + 1
    if cursor >= length or source[cursor] == "\n":
        return None
    if source[cursor] == "\\":
        cursor += 2
        while cursor < length and source[cursor] not in ("'", "\n"):
            cursor += 1
        if cursor < length and source[cursor] == "'":
            return cursor + 1
        return None
    if cursor + 1 < length and source[cursor + 1] == "'":
        return cursor + 2
    return None


def strip_rust_comments_and_strings(source: str) -> str:
    """Strip Rust line/nested-block comments and normal/raw/char literals from source code."""
    out: list[str] = []
    i = 0
    n = len(source)

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        # Line comment (//, ///, //!)
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue

        # Nested block comment (/* ... */)
        if ch == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if i + 1 < n and source[i] == "/" and source[i + 1] == "*":
                    depth += 1
                    i += 2
                elif i + 1 < n and source[i] == "*" and source[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if source[i] == "\n":
                        out.append("\n")
                    i += 1
            out.append(" ")
            continue

        # Raw string literal (r"...", r#"..."#, br#"..."#, cr#"..."#)
        raw_match = _match_raw_string_prefix(source, i)
        if raw_match is not None:
            cursor, hashes = raw_match
            closing = '"' + ("#" * hashes)
            end = source.find(closing, cursor)
            if end == -1:
                break
            out.append(" ")
            i = end + len(closing)
            continue

        # Normal / byte / c-string literal ("...", b"...", c"...")
        if ch == '"' or (
            ch in ("b", "c")
            and nxt == '"'
            and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_"))
        ):
            i += 2 if ch in ("b", "c") else 1
            while i < n:
                if source[i] == "\\":
                    i += 2
                    continue
                if source[i] == '"':
                    i += 1
                    break
                i += 1
            out.append(" ")
            continue

        # Char or byte-char literal ('x', '\'', b'"') without swallowing lifetimes ('a)
        char_end = _match_char_literal(source, i)
        if char_end is not None:
            out.append(" ")
            i = char_end
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def check_crate_root_source(pkg_name: str, src_path: str, source: str) -> list[str]:
    """Verify active (non-comment, non-string) crate-level non-test panic deny attributes."""
    stripped = strip_rust_comments_and_strings(source)
    found_lints: set[str] = set()
    for match in CFG_ATTR_DENY_PATTERN.finditer(stripped):
        raw_items = match.group(1)
        for item in raw_items.split(","):
            token = "".join(item.split())
            if token:
                found_lints.add(token)

    missing = [lint for lint in REQUIRED_PANIC_DENY_LINTS if lint not in found_lints]
    if missing:
        return [
            f"crate root {pkg_name} ({src_path}) missing active non-test panic deny attributes: "
            f"{', '.join(missing)}"
        ]
    return []


def validate_metadata(meta: dict[str, Any], *, check_sources: bool = True) -> list[str]:
    """Validate workspace layer DAG rules and crate root panic-deny attributes."""
    workspace_packages = {pkg["name"]: pkg for pkg in meta.get("packages", [])}
    violations: list[str] = []

    for pkg_name, pkg in sorted(workspace_packages.items()):
        if pkg_name not in LAYERS:
            violations.append(
                f"unregistered workspace crate '{pkg_name}' (add to LAYERS/ALLOWED_DEPS)"
            )
            continue
        allowed = ALLOWED_DEPS[pkg_name]
        for dep in pkg.get("dependencies", []):
            dep_name = dep["name"]
            if dep_name not in workspace_packages:
                continue
            kind = dep.get("kind")
            # Enforce normal and build dependencies strictly; dev-dependencies may wire test doubles.
            if kind == "dev":
                continue
            if dep_name not in allowed:
                violations.append(
                    f"forbidden workspace dependency: {pkg_name} (L{LAYERS[pkg_name]}) -> "
                    f"{dep_name} (L{LAYERS.get(dep_name, -1)})"
                )

        if not check_sources:
            continue

        for target in pkg.get("targets", []):
            kinds = set(target.get("kind", []))
            if not (kinds & {"lib", "bin"}):
                continue
            src_path = target.get("src_path")
            if not src_path:
                continue
            try:
                with open(src_path, "r", encoding="utf-8") as fh:
                    source = fh.read()
            except OSError as exc:
                violations.append(f"unable to read crate root {src_path}: {exc}")
                continue
            violations.extend(check_crate_root_source(pkg_name, src_path, source))

    return violations


def main() -> int:
    proc = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if proc.returncode != 0:
        sys.stderr.write(f"cargo metadata failed ({proc.returncode}):\n{proc.stderr}\n")
        return proc.returncode

    meta = json.loads(proc.stdout)
    workspace_packages = meta.get("packages", [])
    violations = validate_metadata(meta, check_sources=True)

    if violations:
        sys.stderr.write("Solen crate layer/lint-guard violations detected:\n")
        for item in violations:
            sys.stderr.write(f"  - {item}\n")
        return 1

    print(
        f"OK: {len(workspace_packages)} workspace crates conform to Solen L0->L3 layer and panic-deny rules."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
