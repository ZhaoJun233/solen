#!/usr/bin/env python3
"""Unit and negative security tests for `scripts/check-crate-layers.py`."""

from __future__ import annotations

import importlib.util
import pathlib
import sys
import unittest

SCRIPT_PATH = pathlib.Path(__file__).resolve().parent / "check-crate-layers.py"
SPEC = importlib.util.spec_from_file_location("check_crate_layers", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)

VALID_HEADER = """
//! Crate docs mentioning clippy::panic inside comments.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::unimplemented,
        clippy::todo
    )
)]

pub fn borrow<'a>(input: &'a str) -> &'a str {
    let _raw = r#"not an attribute"#;
    input
}
"""


def make_pkg(name: str, deps: list[tuple[str, str | None]]) -> dict[str, object]:
    return {
        "name": name,
        "dependencies": [{"name": dep, "kind": kind} for dep, kind in deps],
        "targets": [],
    }


class CheckCrateLayersTests(unittest.TestCase):
    def test_valid_nine_crate_dag_passes(self) -> None:
        meta = {
            "packages": [
                make_pkg("solen_core", []),
                make_pkg("solen_storage", [("solen_core", None)]),
                make_pkg("solen_providers", [("solen_core", None)]),
                make_pkg("solen_channels", [("solen_core", None)]),
                make_pkg("solen_plugins", [("solen_core", None)]),
                make_pkg("solen_engine", [("solen_core", None)]),
                make_pkg("solen_control", [("solen_core", None)]),
                make_pkg(
                    "solen_server",
                    [
                        ("solen_core", None),
                        ("solen_storage", None),
                        ("solen_providers", None),
                        ("solen_channels", None),
                        ("solen_plugins", None),
                        ("solen_engine", None),
                        ("solen_control", None),
                    ],
                ),
                make_pkg("solen_cli", [("solen_core", None), ("solen_storage", None)]),
            ]
        }
        self.assertEqual(MOD.validate_metadata(meta, check_sources=False), [])

    def test_cross_layer_dependency_is_rejected(self) -> None:
        meta = {
            "packages": [
                make_pkg("solen_core", [("solen_storage", None)]),
                make_pkg("solen_storage", [("solen_core", None)]),
            ]
        }
        violations = MOD.validate_metadata(meta, check_sources=False)
        self.assertTrue(any("solen_core (L0) -> solen_storage (L1)" in v for v in violations))

    def test_peer_layer_dependency_is_rejected(self) -> None:
        meta = {
            "packages": [
                make_pkg("solen_core", []),
                make_pkg("solen_storage", [("solen_core", None)]),
                make_pkg("solen_providers", [("solen_core", None), ("solen_storage", None)]),
                make_pkg("solen_engine", [("solen_core", None), ("solen_control", None)]),
                make_pkg("solen_control", [("solen_core", None)]),
            ]
        }
        violations = MOD.validate_metadata(meta, check_sources=False)
        self.assertTrue(
            any("solen_providers (L1) -> solen_storage (L1)" in v for v in violations)
        )
        self.assertTrue(any("solen_engine (L2) -> solen_control (L2)" in v for v in violations))

    def test_retired_solen_node_crate_is_rejected_as_unregistered(self) -> None:
        meta = {"packages": [make_pkg("solen_node", [])]}
        violations = MOD.validate_metadata(meta, check_sources=False)
        self.assertTrue(any("unregistered workspace crate 'solen_node'" in v for v in violations))

    def test_active_panic_deny_attribute_passes(self) -> None:
        violations = MOD.check_crate_root_source("solen_core", "src/lib.rs", VALID_HEADER)
        self.assertEqual(violations, [])

    def test_line_commented_cfg_attr_is_rejected(self) -> None:
        spoofed = """
// #![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable, clippy::unimplemented, clippy::todo))]
pub fn noop() {}
"""
        violations = MOD.check_crate_root_source("solen_core", "src/lib.rs", spoofed)
        self.assertEqual(len(violations), 1)
        self.assertIn("clippy::unwrap_used", violations[0])

    def test_nested_block_comment_cfg_attr_is_rejected(self) -> None:
        spoofed = """
/* outer comment /* nested comment */
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::unimplemented,
        clippy::todo
    )
)]
still inside outer comment */
pub fn noop() {}
"""
        violations = MOD.check_crate_root_source("solen_core", "src/lib.rs", spoofed)
        self.assertEqual(len(violations), 1)
        self.assertIn("clippy::panic", violations[0])

    def test_string_and_raw_string_spoofed_cfg_attr_is_rejected(self) -> None:
        spoofed_normal = r'''
const FAKE: &str = "#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable, clippy::unimplemented, clippy::todo))]";
'''
        violations_normal = MOD.check_crate_root_source(
            "solen_core", "src/lib.rs", spoofed_normal
        )
        self.assertEqual(len(violations_normal), 1)

        spoofed_raw = r'''
const FAKE_RAW: &str = r##"#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable, clippy::unimplemented, clippy::todo))]"##;
'''
        violations_raw = MOD.check_crate_root_source("solen_core", "src/lib.rs", spoofed_raw)
        self.assertEqual(len(violations_raw), 1)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CheckCrateLayersTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
