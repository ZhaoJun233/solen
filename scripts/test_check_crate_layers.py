#!/usr/bin/env python3
"""Unit and adversarial negative security tests for `scripts/check-crate-layers.py`."""

from __future__ import annotations

import importlib.util
import pathlib
import tempfile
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

    def test_build_dependency_on_forbidden_layer_is_rejected(self) -> None:
        meta = {
            "packages": [
                make_pkg("solen_core", []),
                make_pkg("solen_storage", [("solen_core", None)]),
                make_pkg("solen_control", [("solen_core", None), ("solen_storage", "build")]),
            ]
        }
        violations = MOD.validate_metadata(meta, check_sources=False)
        self.assertTrue(any("solen_control (L2) -> solen_storage (L1)" in v for v in violations))

        allowed = {
            "packages": [
                make_pkg("solen_core", []),
                make_pkg("solen_control", [("solen_core", None)]),
                make_pkg(
                    "solen_server",
                    [("solen_core", None), ("solen_control", "build")],
                ),
            ]
        }
        self.assertEqual(MOD.validate_metadata(allowed, check_sources=False), [])

    def test_l2_control_build_script_asset_pipeline_passes(self) -> None:
        build_script = r'''
use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    // Comments may mention npm, std::process::Command or ../../../etc/passwd safely.
    println!("cargo:rerun-if-changed=../../frontend/dist/index.html");
    let manifest = env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    let dist = PathBuf::from(manifest).join("../../frontend/dist");
    let _ = fs::read(dist.join("index.html"));
    let own_manifest = "../../crates/solen_control/build.rs";
    let route = "/web/assets/";
    println!("cargo:warning=run npm run build in frontend if assets are missing");
    let _ = (own_manifest, route);
}
'''
        self.assertEqual(
            MOD.check_build_script_source(
                "solen_control", "crates/solen_control/build.rs", build_script
            ),
            [],
        )

    def test_l0_build_script_is_rejected(self) -> None:
        violations = MOD.check_build_script_source("solen_core", "build.rs", "fn main() {}\n")
        self.assertEqual(len(violations), 1)
        self.assertIn("layer 0 crate solen_core must not define a build script", violations[0])

    def test_build_script_forbidden_workspace_crate_reference_is_rejected(self) -> None:
        cases = [
            ("solen_control", "use solen_storage::Db;\nfn main() {}\n", "solen_storage"),
            ("solen_control", "extern crate solen_engine;\nfn main() {}\n", "solen_engine"),
            ("solen_engine", "use solen_control::api;\nfn main() {}\n", "solen_control"),
            ("solen_storage", "use solen_providers::client;\nfn main() {}\n", "solen_providers"),
            ("solen_control", "use solen_core::error;\nfn main() {}\n", None),
        ]
        for pkg_name, source, forbidden in cases:
            violations = MOD.check_build_script_source(pkg_name, "build.rs", source)
            if forbidden is None:
                self.assertEqual(violations, [])
            else:
                self.assertTrue(
                    any(
                        f"references forbidden workspace crate '{forbidden}'" in v
                        for v in violations
                    ),
                    f"expected forbidden crate rejection for {pkg_name}: {source}",
                )

    def test_build_script_process_and_package_manager_spawn_is_rejected(self) -> None:
        cases = [
            'use std::process::Command;\nfn main() { let _ = Command::new("npm"); }\n',
            'fn main() { let _ = std::process::Command::new("node"); }\n',
            (
                "use std::process::{self, Command};\n"
                'fn main() { let _ = process::Command::new("pnpm"); }\n'
            ),
            (
                "use std::process::{self, Command as C};\n"
                'fn main() { let _ = C::new("yarn"); }\n'
            ),
        ]
        for source in cases:
            violations = MOD.check_build_script_source("solen_control", "build.rs", source)
            self.assertTrue(
                any("must not spawn external processes" in v for v in violations),
                f"expected process spawn rejection: {source}",
            )

    def test_build_script_network_and_path_boundary_violations_are_rejected(self) -> None:
        network_source = "use std::net::TcpStream;\nfn main() { let _ = TcpStream::connect; }\n"
        network_violations = MOD.check_build_script_source(
            "solen_control", "build.rs", network_source
        )
        self.assertTrue(any("must not use network APIs" in v for v in network_violations))

        cases = [
            (
                r'fn main() { let _ = "../../../etc/passwd"; }',
                "path literal escapes workspace root",
            ),
            (
                r'fn main() { let _ = "../solen_storage/src/lib.rs"; }',
                "references another workspace crate directory 'solen_storage'",
            ),
            (
                r'fn main() { let _ = "crates/solen_engine/src/lib.rs"; }',
                "references another workspace crate directory 'solen_engine'",
            ),
            (
                r'fn main() { let _ = r"C:\tools\asset.bin"; }',
                "absolute host path literal",
            ),
            (
                r'fn main() { let _ = "//server/share/assets"; }',
                "absolute host path literal",
            ),
            (
                r'fn main() { let _ = r#"../../solen_providers/src/lib.rs"#; }',
                "references another workspace crate directory 'solen_providers'",
            ),
        ]
        for source, expected in cases:
            violations = MOD.check_build_script_source("solen_control", "build.rs", source)
            self.assertTrue(
                any(expected in v for v in violations),
                f"expected {expected!r} for: {source}",
            )

    def test_build_script_comment_and_inert_string_do_not_false_positive(self) -> None:
        source = r'''
// std::process::Command::new("npm"); "../../../etc/passwd"; use solen_storage::Db;
/* std::net::TcpStream; ../solen_engine/src */
const HINT: &str = "run npm install in frontend";
fn main() { let _ = HINT; }
'''
        self.assertEqual(
            MOD.check_build_script_source("solen_control", "build.rs", source),
            [],
        )

    def test_validate_metadata_scans_custom_build_target_and_default_build_rs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            crate_dir = pathlib.Path(tmp) / "crates" / "solen_control"
            src_dir = crate_dir / "src"
            src_dir.mkdir(parents=True)
            lib_rs = src_dir / "lib.rs"
            lib_rs.write_text(VALID_FORBID_HEADER, encoding="utf-8")
            manifest = crate_dir / "Cargo.toml"
            manifest.write_text('[package]\nname = "solen_control"\n', encoding="utf-8")
            build_rs = crate_dir / "build.rs"
            build_rs.write_text(
                'fn main() { println!("cargo:rerun-if-changed=../../frontend/dist/index.html"); }\n',
                encoding="utf-8",
            )
            meta = {
                "packages": [
                    {
                        "name": "solen_control",
                        "dependencies": [{"name": "solen_core", "kind": None}],
                        "targets": [
                            {"kind": ["lib"], "src_path": str(lib_rs)},
                            {"kind": ["custom-build"], "src_path": str(build_rs)},
                        ],
                        "manifest_path": str(manifest),
                    }
                ]
            }
            self.assertEqual(MOD.validate_metadata(meta, check_sources=True), [])

            build_rs.write_text(
                'fn main() { let _ = std::process::Command::new("npm"); }\n',
                encoding="utf-8",
            )
            violations = MOD.validate_metadata(meta, check_sources=True)
            self.assertTrue(any("must not spawn external processes" in v for v in violations))

            # Fallback discovery still catches build.rs when metadata omits a custom-build target.
            meta["packages"][0]["targets"] = [{"kind": ["lib"], "src_path": str(lib_rs)}]
            fallback_violations = MOD.validate_metadata(meta, check_sources=True)
            self.assertTrue(
                any("must not spawn external processes" in v for v in fallback_violations)
            )

            build_rs.write_text(
                '#[allow(clippy::unwrap_used, reason = "bypass")]\nfn main() {}\n',
                encoding="utf-8",
            )
            suppression_violations = MOD.validate_metadata(meta, check_sources=True)
            self.assertTrue(
                any("suppresses protected panic lints" in v for v in suppression_violations)
            )


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CheckCrateLayersTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
