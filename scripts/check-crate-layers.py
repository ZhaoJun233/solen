#!/usr/bin/env python3
"""Enforce Solen's strict acyclic crate layer boundaries via `cargo metadata`."""

from __future__ import annotations

import json
import subprocess
import sys

LAYERS: dict[str, int] = {
    "solen_core": 0,
    "solen_storage": 1,
    "solen_channels": 1,
    "solen_plugins": 1,
    "solen_engine": 2,
    "solen_control": 2,
    "solen_server": 3,
    "solen_cli": 3,
    "solen_node": 3,
}

# Explicit workspace-internal dependency allowlist per crate.
ALLOWED_DEPS: dict[str, set[str]] = {
    "solen_core": set(),
    "solen_storage": {"solen_core"},
    "solen_channels": {"solen_core"},
    "solen_plugins": {"solen_core"},
    "solen_engine": {"solen_core"},
    "solen_control": {"solen_core"},
    "solen_server": {
        "solen_core",
        "solen_storage",
        "solen_channels",
        "solen_plugins",
        "solen_engine",
        "solen_control",
    },
    "solen_cli": {"solen_core", "solen_storage"},
    "solen_node": {"solen_core"},
}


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
    workspace_packages = {pkg["name"]: pkg for pkg in meta.get("packages", [])}
    violations: list[str] = []

    for pkg_name, pkg in sorted(workspace_packages.items()):
        if pkg_name not in LAYERS:
            violations.append(f"unregistered workspace crate '{pkg_name}' (add to LAYERS/ALLOWED_DEPS)")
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

        # Ensure every library/binary crate root enforces non-test panic-prevention lints.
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
            required_tokens = (
                "cfg_attr",
                "not(test)",
                "clippy::unwrap_used",
                "clippy::expect_used",
                "clippy::panic",
                "clippy::unreachable",
                "clippy::unimplemented",
                "clippy::todo",
            )
            missing = [tok for tok in required_tokens if tok not in source]
            if missing:
                violations.append(
                    f"crate root {pkg_name} ({src_path}) missing non-test panic deny attributes: {', '.join(missing)}"
                )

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
