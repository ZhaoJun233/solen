//! Isolated build-time validation tests for `web-ui` asset embedding (positive and negative).
mod gzip_decode {
    include!("build_support/gzip_decode.rs");
}
mod manifest {
    include!("build_support/web_manifest.rs");
}

use gzip_decode::decode_gzip;
use manifest::{MANIFEST_FILE, generate, gzip_encode, validate_dist};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "solen-web-fixture-{}-{tag}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        if fs::remove_dir_all(&self.0).is_err() {
            // Best-effort cleanup of synthetic temp files.
        }
    }
}

fn fixture_dist() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/web-dist")
}

fn copy_directory(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("create dir");
    for entry in fs::read_dir(from).expect("read dir") {
        let entry = entry.expect("entry");
        let source = entry.path();
        let target = to.join(entry.file_name());
        if entry.file_type().expect("type").is_dir() {
            copy_directory(&source, &target);
        } else {
            fs::copy(&source, &target).expect("copy");
        }
    }
}

fn fixture_copy() -> (TestDir, PathBuf) {
    let dir = TestDir::new("fixture");
    let root = dir.path().join("web-dist");
    copy_directory(&fixture_dist(), &root);
    (dir, root)
}

fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::new();
    for byte in digest {
        for nibble in [byte >> 4, byte & 0x0f] {
            out.push(char::from(
                HEX.get(usize::from(nibble)).copied().unwrap_or(b'0'),
            ));
        }
    }
    out
}

fn write_manifest(root: &Path, files: &[&str]) {
    let mut sorted: Vec<&str> = files.to_vec();
    sorted.sort_unstable();
    let mut text = String::from("# solen web assets manifest v1\n");
    for relative in sorted {
        let bytes = fs::read(root.join(relative)).expect("manifest source file");
        text.push_str(&sha256_hex(&bytes));
        text.push_str("  ");
        text.push_str(relative);
        text.push('\n');
    }
    fs::write(root.join(MANIFEST_FILE), text).expect("write manifest");
}

const FIXTURE_FILES: &[&str] = &[
    "index.html",
    "assets/app-7d1e4b2a.js",
    "assets/app-2f6c1a9b.css",
    "assets/theme-init.js",
    "assets/logo-4c8d2e1f.webp",
];

fn fixture_files() -> Vec<String> {
    FIXTURE_FILES
        .iter()
        .map(|path| (*path).to_owned())
        .collect()
}

fn write_manifest_owned(root: &Path, files: &[String]) {
    let refs: Vec<&str> = files.iter().map(String::as_str).collect();
    write_manifest(root, &refs);
}

fn failure_message(root: &Path) -> String {
    match validate_dist(root) {
        Ok(_generated) => String::from("<unexpected success>"),
        Err(failure) => failure.to_string(),
    }
}

fn assert_failure(root: &Path, needle: &str) {
    let message = failure_message(root);
    assert!(
        message.contains(needle),
        "expected failure containing {needle:?}, got {message:?}"
    );
}

fn entry<'a>(generated: &'a manifest::Generated, url_path: &str) -> &'a manifest::Embedding {
    generated
        .entries
        .iter()
        .find(|candidate| candidate.url_path == url_path)
        .expect("entry")
}

#[test]
fn positive_fixture_embeds_sorted_gzip_assets_deterministically() {
    let (dir, root) = fixture_copy();
    let generated = validate_dist(&root).expect("valid fixture");
    let paths: Vec<&str> = generated
        .entries
        .iter()
        .map(|candidate| candidate.url_path.as_str())
        .collect();
    let mut sorted = paths.clone();
    sorted.sort_unstable();
    assert_eq!(paths, sorted);
    assert_eq!(generated.entries.len(), 5);
    assert_eq!(
        generated.entries.first().map(|e| e.url_path.as_str()),
        Some("/ui/")
    );

    let index = entry(&generated, "/ui/");
    assert_eq!(index.content_type, "text/html; charset=utf-8");
    assert!(!index.immutable);
    let index_gzip = index.gzip.as_ref().expect("index gzip");
    assert_eq!(decode_gzip(index_gzip).expect("decode index"), index.bytes);

    let script = entry(&generated, "/web/assets/app-7d1e4b2a.js");
    assert_eq!(script.content_type, "text/javascript; charset=utf-8");
    assert!(script.immutable);
    let script_gzip = script.gzip.as_ref().expect("js gzip");
    assert_eq!(decode_gzip(script_gzip).expect("decode js"), script.bytes);
    assert!(script_gzip.len() < script.bytes.len());

    let style = entry(&generated, "/web/assets/app-2f6c1a9b.css");
    assert_eq!(style.content_type, "text/css; charset=utf-8");
    assert!(style.immutable);
    assert!(style.gzip.is_some());

    let theme = entry(&generated, "/web/assets/theme-init.js");
    assert!(!theme.immutable, "unhashed asset must not be immutable");
    assert!(theme.gzip.is_some());

    let image = entry(&generated, "/web/assets/logo-4c8d2e1f.webp");
    assert_eq!(image.content_type, "image/webp");
    assert!(image.immutable);
    assert!(image.gzip.is_none(), "binary image stays identity-only");
    assert_eq!(
        generated.total_bytes,
        generated
            .entries
            .iter()
            .map(|candidate| candidate.bytes.len())
            .sum::<usize>()
    );
    assert!(generated.total_gzip_bytes > 0);

    let out_one = dir.path().join("out-one");
    let out_two = dir.path().join("out-two");
    let first = generate(&root, &out_one).expect("generate one");
    let second = generate(&root, &out_two).expect("generate two");
    assert_eq!(first.entries.len(), second.entries.len());
    assert_eq!(
        fs::read(out_one.join("web_assets.rs")).expect("source one"),
        fs::read(out_two.join("web_assets.rs")).expect("source two")
    );
    for position in 0..first.entries.len() {
        let name = format!("web-ui/asset-{position}.bin");
        assert_eq!(
            fs::read(out_one.join(&name)).expect("bin one"),
            fs::read(out_two.join(&name)).expect("bin two")
        );
    }
    let source = fs::read_to_string(out_one.join("web_assets.rs")).expect("source text");
    assert!(source.contains("INDEX_HTML"));
    assert!(source.contains("static ASSETS"));
    assert!(source.contains("/web/assets/app-7d1e4b2a.js"));
    assert!(source.contains("include_bytes!"));
}

#[test]
fn rejects_missing_dist_manifest_and_index_entries() {
    let dir = TestDir::new("fixture");
    assert_failure(&dir.path().join("absent"), "missing web dist directory");

    let (_guard, root) = fixture_copy();
    fs::remove_file(root.join(MANIFEST_FILE)).expect("remove manifest");
    assert_failure(&root, "missing web asset manifest");

    let (_guard, root) = fixture_copy();
    fs::write(root.join(MANIFEST_FILE), "bogus header\n").expect("bad header");
    assert_failure(&root, "invalid web asset manifest header");

    let (_guard, root) = fixture_copy();
    let without_index: Vec<String> = fixture_files()
        .into_iter()
        .filter(|path| path != "index.html")
        .collect();
    write_manifest_owned(&root, &without_index);
    assert_failure(&root, "missing index.html in web asset manifest");

    let (_guard, root) = fixture_copy();
    fs::remove_file(root.join("index.html")).expect("remove index");
    assert_failure(&root, "missing listed web asset: index.html");
}

#[test]
fn rejects_missing_listed_asset_and_hash_mismatch() {
    let (_guard, root) = fixture_copy();
    fs::write(
        root.join("assets/gone-12345678.js"),
        b"export const gone = true;\n",
    )
    .expect("seed");
    let mut files = fixture_files();
    files.push("assets/gone-12345678.js".to_owned());
    write_manifest_owned(&root, &files);
    fs::remove_file(root.join("assets/gone-12345678.js")).expect("remove");
    assert_failure(&root, "missing listed web asset: assets/gone-12345678.js");

    let (_guard, root) = fixture_copy();
    let script = root.join("assets/app-7d1e4b2a.js");
    let mut bytes = fs::read(&script).expect("read");
    bytes.extend_from_slice(b"// tampered\n");
    fs::write(&script, bytes).expect("tamper");
    assert_failure(
        &root,
        "sha256 mismatch for web asset: assets/app-7d1e4b2a.js",
    );
}

#[test]
fn rejects_orphan_files_source_maps_and_bad_extensions() {
    let (_guard, root) = fixture_copy();
    fs::write(root.join("assets/extra-12345678.js"), b"orphan").expect("orphan");
    assert_failure(&root, "unlisted file in web dist: assets/extra-12345678.js");

    let (_guard, root) = fixture_copy();
    fs::write(root.join("assets/app-7d1e4b2a.js.map"), b"{}").expect("map");
    assert_failure(&root, "source map file forbidden in web dist");

    let (_guard, root) = fixture_copy();
    fs::write(root.join("assets/app-7d1e4b2a.js.map"), b"{}").expect("map");
    let mut files = fixture_files();
    files.push("assets/app-7d1e4b2a.js.map".to_owned());
    write_manifest_owned(&root, &files);
    assert_failure(&root, "source map file forbidden in web dist");

    let (_guard, root) = fixture_copy();
    fs::write(root.join("assets/data-12345678.txt"), b"text").expect("text");
    assert_failure(&root, "unsupported asset extension");

    let (_guard, root) = fixture_copy();
    fs::create_dir(root.join("other")).expect("dir");
    assert_failure(&root, "unexpected directory in web dist: other");
}

#[test]
fn rejects_traversal_absolute_and_malformed_manifest_paths() {
    let (_guard, root) = fixture_copy();
    let manifest = format!(
        "# solen web assets manifest v1\n{}  ../escape.js\n{}  index.html\n",
        "a".repeat(64),
        sha256_hex(&fs::read(root.join("index.html")).expect("index"))
    );
    fs::write(root.join(MANIFEST_FILE), manifest).expect("write");
    assert_failure(&root, "invalid asset path: ../escape.js");

    let (_guard, root) = fixture_copy();
    let manifest = format!(
        "# solen web assets manifest v1\n{}  assets/../escape.js\n{}  index.html\n",
        "a".repeat(64),
        sha256_hex(&fs::read(root.join("index.html")).expect("index"))
    );
    fs::write(root.join(MANIFEST_FILE), manifest).expect("write");
    assert_failure(&root, "invalid asset path: assets/../escape.js");

    let (_guard, root) = fixture_copy();
    let manifest = format!(
        "# solen web assets manifest v1\n{}  /abs.js\n{}  index.html\n",
        "a".repeat(64),
        sha256_hex(&fs::read(root.join("index.html")).expect("index"))
    );
    fs::write(root.join(MANIFEST_FILE), manifest).expect("write");
    assert_failure(&root, "invalid asset path: /abs.js");

    let (_guard, root) = fixture_copy();
    let manifest = format!(
        "# solen web assets manifest v1\n{}  index.html\nnot-a-hash  assets/app-7d1e4b2a.js\n",
        sha256_hex(&fs::read(root.join("index.html")).expect("index"))
    );
    fs::write(root.join(MANIFEST_FILE), manifest).expect("write");
    assert_failure(&root, "invalid sha256 in web asset manifest");

    let (_guard, root) = fixture_copy();
    let duplicate = format!(
        "# solen web assets manifest v1\n{}  index.html\n{}  index.html\n",
        sha256_hex(&fs::read(root.join("index.html")).expect("index")),
        sha256_hex(&fs::read(root.join("index.html")).expect("index"))
    );
    fs::write(root.join(MANIFEST_FILE), duplicate).expect("write");
    assert_failure(&root, "duplicate web asset manifest entry: index.html");
}

#[cfg(unix)]
fn create_file_symlink(target: &Path, link: &Path) {
    std::os::unix::fs::symlink(target, link).expect("symlink");
}

#[cfg(windows)]
fn create_file_symlink(target: &Path, link: &Path) {
    // Restricted Windows test processes may need a pre-created relative symlink fixture.
    if let Some(fixture) = std::env::var_os("SOLEN_TEST_WEB_SYMLINK") {
        fs::hard_link(fixture, link).expect("link symlink fixture");
    } else {
        std::os::windows::fs::symlink_file(target, link).expect("symlink");
    }
    assert!(link.is_symlink());
    assert_eq!(
        fs::canonicalize(link).expect("link"),
        fs::canonicalize(target).expect("target")
    );
}

#[test]
fn rejects_symlinks_inside_dist() {
    let (_guard, root) = fixture_copy();
    let link = root.join("assets/link-12345678.js");
    create_file_symlink(&root.join("index.html"), &link);
    assert_failure(
        &root,
        "symlink forbidden in web dist: assets/link-12345678.js",
    );
}

#[test]
fn index_references_are_resolved_and_traversal_is_rejected() {
    let (_guard, root) = fixture_copy();
    let html = fs::read_to_string(root.join("index.html")).expect("read index");
    let broken = html.replace(
        "/web/assets/app-7d1e4b2a.js",
        "/web/assets/gone-12345678.js",
    );
    fs::write(root.join("index.html"), &broken).expect("write index");
    write_manifest_owned(&root, &fixture_files());
    assert_failure(
        &root,
        "index.html references missing web asset: assets/gone-12345678.js",
    );

    let (_guard, root) = fixture_copy();
    fs::write(
        root.join("index.html"),
        "<!doctype html><html><body><div id=\"app\"></div></body></html>\n",
    )
    .expect("write index");
    write_manifest_owned(&root, &fixture_files());
    assert_failure(&root, "index.html references no /web/assets/ files");

    let (_guard, root) = fixture_copy();
    let html = fs::read_to_string(root.join("index.html")).expect("read index");
    let traversed = html.replace(
        "/web/assets/app-7d1e4b2a.js",
        "/web/assets/../secret-12345678.js",
    );
    fs::write(root.join("index.html"), &traversed).expect("write index");
    write_manifest_owned(&root, &fixture_files());
    assert_failure(&root, "invalid asset path: assets/../secret-12345678.js");

    let (_guard, root) = fixture_copy();
    let html = fs::read_to_string(root.join("index.html")).expect("read index");
    let query = html.replace(
        "/web/assets/app-7d1e4b2a.js",
        "/web/assets/app-7d1e4b2a.js?cache=1",
    );
    fs::write(root.join("index.html"), &query).expect("write index");
    write_manifest_owned(&root, &fixture_files());
    assert_failure(&root, "invalid /web/assets/ reference in index.html");
}

#[test]
fn gzip_encoder_round_trips_compressible_and_incompressible_payloads() {
    let cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"abc".to_vec(),
        b"hello hello hello hello hello hello".to_vec(),
        b"synthetic-repeating-segment-".repeat(2_000),
        {
            let mut state = 0x1234_5678_u32;
            let mut bytes = Vec::with_capacity(70_000);
            for _ in 0..70_000 {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                bytes.push(u8::try_from(state & 0xFF).unwrap_or(0));
            }
            bytes
        },
    ];
    for input in cases {
        let first = gzip_encode(&input);
        let second = gzip_encode(&input);
        assert_eq!(first, second, "gzip output must be deterministic");
        let decoded = decode_gzip(&first).expect("decode gzip");
        assert_eq!(decoded, input);
    }
    let repeated = b"the quick brown fox jumps over the lazy dog ".repeat(64);
    let compressed = gzip_encode(&repeated);
    assert!(compressed.len() < repeated.len());
}
