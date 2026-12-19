//! Embeds validated `frontend/dist` assets only when the `web-ui` feature is enabled.
//!
//! The script never launches Node or any package manager. With the feature disabled it does not
//! read or probe `frontend/dist` at all, keeping headless builds independent of frontend inputs.
#[path = "tests/build_support/web_manifest.rs"]
mod web_manifest;

use std::path::PathBuf;

fn main() -> Result<(), web_manifest::BuildFailure> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=tests/build_support/web_manifest.rs");
    println!("cargo:rerun-if-env-changed=SOLEN_WEB_DIST");
    if std::env::var_os("CARGO_FEATURE_WEB_UI").is_none() {
        return Ok(());
    }
    let manifest_dir = PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR")
            .ok_or_else(|| web_manifest::BuildFailure::new("CARGO_MANIFEST_DIR unset"))?,
    );
    let out_dir = PathBuf::from(
        std::env::var_os("OUT_DIR")
            .ok_or_else(|| web_manifest::BuildFailure::new("OUT_DIR unset"))?,
    );
    let dist = std::env::var_os("SOLEN_WEB_DIST")
        .map_or_else(|| manifest_dir.join("../../frontend/dist"), PathBuf::from);
    println!("cargo:rerun-if-changed={}", dist.display());
    println!(
        "cargo:rerun-if-changed={}",
        dist.join(web_manifest::MANIFEST_FILE).display()
    );
    let generated = web_manifest::generate(&dist, &out_dir)?;
    for entry in &generated.entries {
        println!(
            "cargo:rerun-if-changed={}",
            dist.join(&entry.relative_path).display()
        );
    }
    println!(
        "cargo:rustc-env=SOLEN_WEB_UI_ASSETS={}",
        generated.entries.len()
    );
    println!(
        "cargo:rustc-env=SOLEN_WEB_UI_BYTES={}",
        generated.total_bytes
    );
    println!(
        "cargo:rustc-env=SOLEN_WEB_UI_GZIP_BYTES={}",
        generated.total_gzip_bytes
    );
    Ok(())
}
