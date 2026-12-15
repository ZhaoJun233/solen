#!/usr/bin/env python3
"""Unit and adversarial negative security tests for `scripts/check-crate-layers.py`."""

from __future__ import annotations

import importlib.util
import pathlib
import unittest

SCRIPT_PATH = pathlib.Path(__file__).resolve().parent / "check-crate-layers.py"
SPEC = importlib.util.spec_from_file_location("check_crate_layers", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)

VALID_FORBID_HEADER = """
//! Crate docs mentioning clippy::panic inside comments.
#![cfg_attr(
    not(test),
    forbid(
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

VALID_DENY_HEADER = VALID_FORBID_HEADER.replace("forbid(", "deny(")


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
                make_pkg(
                    "solen_cli",
                    [
                        ("solen_core", None),
                        ("solen_storage", None),
                        ("solen_providers", None),
                        ("solen_channels", None),
                        ("solen_engine", None),
                    ],
                ),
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

    def test_active_crate_prologue_forbid_and_allowlisted_deny_pass(self) -> None:
        self.assertEqual(
            MOD.check_crate_root_source("solen_core", "src/lib.rs", VALID_FORBID_HEADER),
            [],
        )
        self.assertEqual(
            MOD.check_crate_root_source(
                "solen_cli", "src/lib.rs", VALID_DENY_HEADER, allow_deny=True
            ),
            [],
        )

    def test_deny_instead_of_forbid_is_rejected_for_non_allowlisted_crates(self) -> None:
        violations = MOD.check_crate_root_source("solen_core", "src/lib.rs", VALID_DENY_HEADER)
        self.assertEqual(len(violations), 1)
        self.assertIn("forbid", violations[0])

    def test_submodule_decoy_bypass_is_rejected(self) -> None:
        decoy = """
mod decoy {
    #![cfg_attr(
        not(test),
        forbid(
            clippy::unwrap_used,
            clippy::expect_used,
            clippy::panic,
            clippy::unreachable,
            clippy::unimplemented,
            clippy::todo
        )
    )]
}
pub fn boom(x: Option<i32>) -> i32 { x.unwrap() }
"""
        violations = MOD.check_crate_root_source("solen_core", "src/lib.rs", decoy)
        self.assertEqual(len(violations), 1)
        self.assertIn("clippy::unwrap_used", violations[0])

    def test_post_item_inner_attribute_is_rejected(self) -> None:
        post_item = """
use std::fmt;
#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::unimplemented,
        clippy::todo
    )
)]
"""
        violations = MOD.check_crate_root_source("solen_core", "src/lib.rs", post_item)
        self.assertEqual(len(violations), 1)

    def test_followup_expect_allow_warn_and_restriction_suppressions_are_rejected(self) -> None:
        # PoC 2b: inner cfg_attr(not(test), expect(...))
        inner_expect = VALID_DENY_HEADER.replace(
            "pub fn borrow",
            '#! [cfg_attr(not(test), expect(clippy::unwrap_used, clippy::panic, reason = "bypass"))]\npub fn borrow',
        )
        violations_expect = MOD.check_crate_root_source(
            "solen_cli", "src/lib.rs", inner_expect, allow_deny=True
        )
        self.assertTrue(any("suppresses protected panic lints" in v for v in violations_expect))

        # PoC 2c: inner allow(clippy::allow_attributes, clippy::unwrap_used, ...)
        inner_allow = VALID_DENY_HEADER.replace(
            "pub fn borrow",
            '#! [allow(clippy::allow_attributes, clippy::unwrap_used, reason = "bypass")]\npub fn borrow',
        )
        violations_allow = MOD.check_crate_root_source(
            "solen_cli", "src/lib.rs", inner_allow, allow_deny=True
        )
        self.assertTrue(any("suppresses protected panic lints" in v for v in violations_allow))

        # Function-level #[expect(...)] or #[warn(...)] or blanket #[allow(clippy::restriction)] in any submodule file.
        sub_fn_expect = """
#[expect(clippy :: unwrap_used, reason = "sneaky(paren)")]
pub fn bad(x: Option<i32>) -> i32 { x.unwrap() }
"""
        self.assertEqual(
            len(MOD.scan_forbidden_suppressions("solen_cli", "src/sub.rs", sub_fn_expect)), 1
        )

        sub_restriction = """
#[allow(clippy::restriction, reason = "blanket")]
pub fn bad() {}
"""
        self.assertEqual(
            len(MOD.scan_forbidden_suppressions("solen_cli", "src/sub.rs", sub_restriction)), 1
        )

        sub_warn = """
#[warn(clippy::panic)]
pub fn bad() { panic!("boom"); }
"""
        self.assertEqual(
            len(MOD.scan_forbidden_suppressions("solen_cli", "src/sub.rs", sub_warn)), 1
        )

    def test_raw_identifier_suppressions_are_rejected_on_clap_allowlisted_roots(self) -> None:
        raw_cases = [
            '#[r#allow(clippy::r#unwrap_used, reason = "raw bypass")]\npub fn f(x: Option<i32>) -> i32 { x.unwrap() }',
            '#! [r#expect(r#clippy :: r#panic, reason = "raw inner bypass")]\npub fn f() {}',
            '#[cfg_attr(not(test), r#warn(clippy::r#expect_used))]\npub fn f() {}',
            '#[r#allow(r#clippy::r#restriction, reason = "raw blanket")]\npub fn f() {}',
            '#[r#expect(r#warnings, reason = "raw warnings")]\npub fn f() {}',
        ]
        for pkg_name, src_path in (("solen_cli", "src/lib.rs"), ("solen_server", "src/main.rs")):
            for snippet in raw_cases:
                source = VALID_DENY_HEADER.replace("pub fn borrow", f"{snippet}\npub fn borrow")
                violations = MOD.check_crate_root_source(
                    pkg_name, src_path, source, allow_deny=True
                )
                self.assertTrue(
                    any("suppresses protected panic lints" in v for v in violations),
                    f"expected raw-ident suppression rejection for {pkg_name} ({src_path}): {snippet}",
                )

    def test_outer_attribute_cfg_attr_is_rejected(self) -> None:
        outer = """
#[cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::unimplemented,
        clippy::todo
    )
)]
pub fn noop() {}
"""
        violations = MOD.check_crate_root_source("solen_core", "src/lib.rs", outer)
        self.assertEqual(len(violations), 1)

    def test_line_commented_cfg_attr_is_rejected(self) -> None:
        spoofed = """
// #![cfg_attr(not(test), forbid(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable, clippy::unimplemented, clippy::todo))]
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
    forbid(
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
const FAKE: &str = "#![cfg_attr(not(test), forbid(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable, clippy::unimplemented, clippy::todo))]";
'''
        violations_normal = MOD.check_crate_root_source(
            "solen_core", "src/lib.rs", spoofed_normal
        )
        self.assertEqual(len(violations_normal), 1)

        spoofed_raw = r'''
const FAKE_RAW: &str = r##"#![cfg_attr(not(test), forbid(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable, clippy::unimplemented, clippy::todo))]"##;
'''
        violations_raw = MOD.check_crate_root_source("solen_core", "src/lib.rs", spoofed_raw)
        self.assertEqual(len(violations_raw), 1)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CheckCrateLayersTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
