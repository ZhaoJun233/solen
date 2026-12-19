#!/usr/bin/env python3
"""Enforce Solen's strict acyclic 9-crate layer boundaries, build-script guards and panic guards."""

from __future__ import annotations

import json
import pathlib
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
    "solen_cli": {
        "solen_core",
        "solen_storage",
        "solen_providers",
        "solen_channels",
        "solen_engine",
    },
}

REQUIRED_PANIC_LINTS: tuple[str, ...] = (
    "clippy::unwrap_used",
    "clippy::expect_used",
    "clippy::panic",
    "clippy::unreachable",
    "clippy::unimplemented",
    "clippy::todo",
)

# Lint names whose manual suppression (`allow`/`expect`/`warn`) is forbidden anywhere under `src/`.
FORBIDDEN_SUPPRESSION_TARGETS: frozenset[str] = frozenset(
    REQUIRED_PANIC_LINTS + ("clippy::restriction", "clippy::all", "warnings")
)

# Explicit narrow allowlist of `(pkg_name, target_kind)` roots permitted to use `deny(...)`
# instead of `forbid(...)` solely because `clap::Parser`/`Subcommand` proc-macros emit
# `#[allow(clippy::restriction)]`. Every file under `src/` is still scanned to ban all manual
# `allow`/`expect`/`warn` suppressions of panic lints.
CLAP_DENY_ALLOWLIST: frozenset[tuple[str, str]] = frozenset(
    {
        ("solen_cli", "lib"),
        ("solen_server", "bin"),
    }
)

CFG_ATTR_GUARD_BODY_PATTERN = re.compile(
    r"^cfg_attr\s*\(\s*not\s*\(\s*test\s*\)\s*,\s*(forbid|deny)\s*\(([^)]*)\)\s*,?\s*\)$",
    re.DOTALL,
)

SUPPRESSION_CALL_PATTERN = re.compile(r"\b(?:r#)?(?:allow|expect|warn)\s*\(")

# Build-script guard constants.
BUILD_SCRIPT_TARGET_KINDS: frozenset[str] = frozenset({"custom-build"})
# `crates/<pkg>` sits two levels below the workspace root; deeper `..` traversal escapes it.
MAX_BUILD_SCRIPT_PARENT_DEPTH = 2
WORKSPACE_CRATE_DIRS: frozenset[str] = frozenset(LAYERS)
PROCESS_SPAWN_PATTERN = re.compile(
    r"\b(?:std\s*::\s*)?process\s*::\s*Command\b"
    r"|\bprocess\s*::\s*\{[^}]*\bCommand\b"
    r"|\bCommand\s*::\s*new\s*\("
)
NETWORK_IO_PATTERN = re.compile(
    r"\bstd\s*::\s*net\b|\btokio\s*::\s*net\b|\b(?:reqwest|ureq)\b"
)
ABSOLUTE_HOST_PATH_PATTERN = re.compile(r"^(?:[A-Za-z]:[\\/]|//)")


def _normalize_lint_path(raw: str) -> str:
    """Normalize whitespace and Rust `r#` raw-identifier prefixes inside a lint path."""
    compact = "".join(raw.split())
    if not compact:
        return ""
    return "::".join(segment.removeprefix("r#") for segment in compact.split("::"))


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
    if source.startswith("\ufeff"):
        source = source[1:]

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


def extract_rust_string_literals(source: str) -> list[str]:
    """Collect normal, byte, c-string and raw literal bodies while skipping comments."""
    if source.startswith("\ufeff"):
        source = source[1:]

    literals: list[str] = []
    i = 0
    n = len(source)

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue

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
                    i += 1
            continue

        raw_match = _match_raw_string_prefix(source, i)
        if raw_match is not None:
            cursor, hashes = raw_match
            closing = '"' + ("#" * hashes)
            end = source.find(closing, cursor)
            if end == -1:
                break
            literals.append(source[cursor:end])
            i = end + len(closing)
            continue

        if ch == '"' or (
            ch in ("b", "c")
            and nxt == '"'
            and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_"))
        ):
            if ch in ("b", "c"):
                i += 1
            i += 1
            buf: list[str] = []
            while i < n:
                current = source[i]
                if current == "\\" and i + 1 < n:
                    buf.append(source[i : i + 2])
                    i += 2
                    continue
                if current == '"':
                    i += 1
                    break
                buf.append(current)
                i += 1
            literals.append("".join(buf))
            continue

        char_end = _match_char_literal(source, i)
        if char_end is not None:
            i = char_end
            continue

        i += 1

    return literals


def extract_crate_prologue_inner_attributes(stripped: str) -> list[str]:
    """Extract only top-level crate `#![...]` attribute bodies before the first item or block."""
    attrs: list[str] = []
    i = 0
    n = len(stripped)

    while i < n:
        while i < n and stripped[i].isspace():
            i += 1
        if i >= n:
            break
        if not stripped.startswith("#!", i):
            # Reached the first non-inner-attribute token (mod/pub/use/fn/outer attr/block).
            break
        cursor = i + 2
        while cursor < n and stripped[cursor].isspace():
            cursor += 1
        if cursor >= n or stripped[cursor] != "[":
            break
        body_start = cursor + 1
        depth = 1
        cursor = body_start
        while cursor < n and depth > 0:
            if stripped[cursor] == "[":
                depth += 1
            elif stripped[cursor] == "]":
                depth -= 1
            cursor += 1
        if depth != 0:
            break
        attrs.append(stripped[body_start : cursor - 1].strip())
        i = cursor

    return attrs


def scan_forbidden_suppressions(pkg_name: str, src_path: str, source: str) -> list[str]:
    """Reject any `allow`/`expect`/`warn` suppression targeting panic lints anywhere in `src/`."""
    stripped = strip_rust_comments_and_strings(source)
    violations: list[str] = []
    n = len(stripped)

    for match in SUPPRESSION_CALL_PATTERN.finditer(stripped):
        start = match.end()
        depth = 1
        cursor = start
        while cursor < n and depth > 0:
            if stripped[cursor] == "(":
                depth += 1
            elif stripped[cursor] == ")":
                depth -= 1
            cursor += 1
        body = stripped[start : cursor - 1] if depth == 0 else stripped[start:]
        normalized_tokens = {_normalize_lint_path(tok) for tok in body.split(",")}
        hits = sorted(FORBIDDEN_SUPPRESSION_TARGETS & normalized_tokens)
        if hits:
            violations.append(
                f"source {pkg_name} ({src_path}) suppresses protected panic lints: "
                f"{', '.join(hits)}"
            )

    return violations


def check_crate_root_source(
    pkg_name: str,
    src_path: str,
    source: str,
    *,
    allow_deny: bool = False,
) -> list[str]:
    """Verify active crate-prologue `#![cfg_attr(not(test), forbid|deny(...))]` and zero suppressions."""
    stripped = strip_rust_comments_and_strings(source)
    prologue_attrs = extract_crate_prologue_inner_attributes(stripped)

    found_lints: set[str] = set()
    allowed_levels = {"forbid", "deny"} if allow_deny else {"forbid"}

    for body in prologue_attrs:
        match = CFG_ATTR_GUARD_BODY_PATTERN.match(body)
        if match is None:
            continue
        level = match.group(1)
        if level not in allowed_levels:
            continue
        for item in match.group(2).split(","):
            token = "".join(item.split())
            if token:
                found_lints.add(token)

    violations = scan_forbidden_suppressions(pkg_name, src_path, source)
    missing = [lint for lint in REQUIRED_PANIC_LINTS if lint not in found_lints]
    if missing:
        expected = "forbid/deny" if allow_deny else "forbid"
        violations.append(
            f"crate root {pkg_name} ({src_path}) missing crate-prologue non-test panic {expected} attributes: "
            f"{', '.join(missing)}"
        )

    return violations


def scan_build_script_path_literal(
    pkg_name: str, build_path: str, literal: str
) -> list[str]:
    """Reject absolute host paths, workspace-root escapes, and sibling crate path references."""
    normalized = literal.replace("\\", "/")
    if ABSOLUTE_HOST_PATH_PATTERN.match(normalized):
        return [
            f"build script {pkg_name} ({build_path}) embeds absolute host path literal: "
            f"{literal!r}"
        ]

    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    violations: list[str] = []
    if ".." in parts:
        parent_steps = sum(1 for part in parts if part == "..")
        if parent_steps > MAX_BUILD_SCRIPT_PARENT_DEPTH:
            violations.append(
                f"build script {pkg_name} ({build_path}) path literal escapes workspace root: "
                f"{literal!r}"
            )
    if len(parts) > 1 or ".." in parts:
        for part in parts:
            if part in WORKSPACE_CRATE_DIRS and part != pkg_name:
                violations.append(
                    f"build script {pkg_name} ({build_path}) path literal references another "
                    f"workspace crate directory '{part}': {literal!r}"
                )
                break
    return violations


def check_build_script_source(pkg_name: str, build_path: str, source: str) -> list[str]:
    """Audit a crate build script against layer, process/network and path boundaries."""
    if pkg_name not in LAYERS:
        return []
    violations: list[str] = []

    # L0 crates are pure DTO/port definitions and must not carry build-time codegen or IO.
    if LAYERS[pkg_name] == 0:
        return [f"layer 0 crate {pkg_name} must not define a build script ({build_path})"]

    stripped = strip_rust_comments_and_strings(source)
    violations.extend(scan_forbidden_suppressions(pkg_name, build_path, source))

    if PROCESS_SPAWN_PATTERN.search(stripped):
        violations.append(
            f"build script {pkg_name} ({build_path}) must not spawn external processes or "
            "package managers (npm/node)"
        )
    if NETWORK_IO_PATTERN.search(stripped):
        violations.append(f"build script {pkg_name} ({build_path}) must not use network APIs")

    allowed = ALLOWED_DEPS[pkg_name]
    for dep_name in sorted(LAYERS):
        if dep_name == pkg_name or dep_name in allowed:
            continue
        if re.search(rf"\b{re.escape(dep_name)}\b", stripped):
            violations.append(
                f"build script {pkg_name} ({build_path}) references forbidden workspace crate "
                f"'{dep_name}' (L{LAYERS[dep_name]})"
            )

    seen_literals: set[str] = set()
    for literal in extract_rust_string_literals(source):
        if literal in seen_literals:
            continue
        seen_literals.add(literal)
        violations.extend(scan_build_script_path_literal(pkg_name, build_path, literal))
    return violations


def validate_metadata(meta: dict[str, Any], *, check_sources: bool = True) -> list[str]:
    """Validate workspace layer DAG rules, build scripts, panic guards, and src/ suppressions."""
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

        checked_paths: set[pathlib.Path] = set()
        for target in pkg.get("targets", []):
            kinds = set(target.get("kind", []))
            matched_kinds = kinds & {"lib", "bin"}
            if not matched_kinds:
                continue
            src_path = target.get("src_path")
            if not src_path:
                continue
            resolved = pathlib.Path(src_path).resolve()
            checked_paths.add(resolved)
            try:
                source = resolved.read_text(encoding="utf-8")
            except OSError as exc:
                violations.append(f"unable to read crate root {src_path}: {exc}")
                continue
            allow_deny = any((pkg_name, kind) in CLAP_DENY_ALLOWLIST for kind in matched_kinds)
            violations.extend(
                check_crate_root_source(pkg_name, src_path, source, allow_deny=allow_deny)
            )

        # Scan every remaining `.rs` file under the package's `src/` directory for suppressions.
        manifest_path = pkg.get("manifest_path")
        if manifest_path:
            src_dir = pathlib.Path(manifest_path).resolve().parent / "src"
            if src_dir.is_dir():
                for rs_file in sorted(src_dir.rglob("*.rs")):
                    resolved = rs_file.resolve()
                    if resolved in checked_paths:
                        continue
                    try:
                        source = resolved.read_text(encoding="utf-8")
                    except OSError as exc:
                        violations.append(f"unable to read source file {rs_file}: {exc}")
                        continue
                    violations.extend(
                        scan_forbidden_suppressions(pkg_name, str(rs_file), source)
                    )

        # Audit build scripts, which live at the crate root rather than under `src/`.
        build_script_paths: list[pathlib.Path] = []
        for target in pkg.get("targets", []):
            kinds = set(target.get("kind", []))
            if not (kinds & BUILD_SCRIPT_TARGET_KINDS):
                continue
            src_path = target.get("src_path")
            if not src_path:
                continue
            resolved_build = pathlib.Path(src_path).resolve()
            if resolved_build not in build_script_paths:
                build_script_paths.append(resolved_build)
        if manifest_path:
            default_build = (pathlib.Path(manifest_path).resolve().parent / "build.rs").resolve()
            if default_build.is_file() and default_build not in build_script_paths:
                build_script_paths.append(default_build)
        for resolved_build in build_script_paths:
            try:
                build_source = resolved_build.read_text(encoding="utf-8")
            except OSError as exc:
                violations.append(f"unable to read build script {resolved_build}: {exc}")
                continue
            violations.extend(
                check_build_script_source(pkg_name, str(resolved_build), build_source)
            )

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
        f"OK: {len(workspace_packages)} workspace crates conform to Solen L0->L3 layer and panic-forbid/no-suppression rules."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
