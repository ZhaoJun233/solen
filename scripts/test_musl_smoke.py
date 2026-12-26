"""Offline contract tests for release-dryrun.yml and deploy/scripts/musl-smoke.sh."""
import ast
import base64
import hashlib
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

if __package__:
    from . import test_ci_workflow as guards
else:
    import test_ci_workflow as guards

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "deploy/scripts"
WORKFLOW = ROOT / ".github/workflows/release-dryrun.yml"
CI_WORKFLOW = ROOT / ".github/workflows/ci.yml"
WINDOWS = os.name == "nt"


def _resolve_bash():
    """Locate Git Bash on Windows regardless of whether git resolves from cmd/ or mingw64/bin/."""
    if not WINDOWS:
        return shutil.which("bash")
    candidates = []
    git = shutil.which("git")
    if git:
        resolved = Path(git).resolve()
        candidates.extend(base / "bin/bash.exe" for base in resolved.parents)
        candidates.append(resolved.parent / "bash.exe")
    found = shutil.which("bash")
    if found:
        candidates.append(Path(found))
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return "bash"


BASH = _resolve_bash()
PINNED_ACTION = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^@\s]+)?@[0-9a-f]{40}$")

READELF = r"""flag=$1
target=$2
name=${target##*/}
machine='Advanced Micro Devices X86-64'
if [[ -f "case/machine-$name" ]]; then
    machine=$(cat "case/machine-$name")
fi
case "$flag" in
    -h)
        printf 'ELF Header:\n  Machine:                           %s\n' "$machine"
        ;;
    -l)
        printf 'Program Headers:\n'
        printf '  LOAD           0x0000000000000000 0x0000000000000000 0x0000000000000000\n'
        if [[ -f "case/interp-$name" ]]; then
            printf '  INTERP         0x0000000000000318 0x0000000000000318 0x0000000000000318\n'
        fi
        ;;
    -d)
        printf 'Dynamic section at offset 0x0 contains 1 entries:\n'
        if [[ -f "case/needed-$name" ]]; then
            printf ' 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]\n'
        else
            printf 'There is no dynamic section in this file.\n'
        fi
        ;;
    *)
        exit 3
        ;;
esac
"""


def top_level_block(lines, key):
    start = lines.index(f"{key}:")
    body = []
    for line in lines[start + 1:]:
        if line and not line[0].isspace():
            break
        body.append(line)
    return [line for line in body if line.strip()]


def action_refs(text):
    refs = {}
    for match in re.finditer(r"(?m)^\s*(?:-\s*)?uses:\s*([^\s#]+)", text):
        ref = match.group(1)
        if "@" in ref:
            name, sha = ref.rsplit("@", 1)
            refs.setdefault(name, set()).add(sha)
    return refs


class ReleaseDryRunWorkflow(unittest.TestCase):
    def setUp(self):
        self.raw = WORKFLOW.read_text(encoding="utf-8")
        self.lines = self.raw.splitlines()

    def test_lf_and_manual_dispatch_only(self):
        self.assertNotIn(b"\r", WORKFLOW.read_bytes())
        events = [line.strip() for line in top_level_block(self.lines, "on")]
        self.assertEqual(events, ["workflow_dispatch:"])
        for trigger in ("push", "pull_request", "schedule", "tags", "release"):
            self.assertNotIn(f"{trigger}:", events)

    def test_read_only_permissions_and_no_continue_on_error(self):
        doc = guards.parse_workflow(guards.read_yaml(WORKFLOW))
        self.assertEqual(doc['permissions'], {})
        self.assertEqual(doc['concurrency'], guards.CONCURRENCY['release-dryrun'])
        job = doc['jobs']['musl-static']
        self.assertEqual(job['permissions'], {'contents': 'read'})
        cache, = guards.actions(job, guards.CACHE)
        self.assertEqual(cache['with']['shared-key'], guards.MUSL_KEY)
        self.assertEqual(cache['with']['save-if'], 'false')
        self.assertNotIn('key', cache['with'])
        self.assertNotIn("continue-on-error", self.raw)
        self.assertNotRegex(self.raw, r"(?m)^\s*\w+:\s*write\s*$")

    def test_all_actions_pinned_to_matching_sha(self):
        docs = guards.workflows()
        pins = guards.action_pins(docs.values())
        job = docs['release-dryrun']['jobs']['musl-static']
        for action, sha, comment in (
            (guards.CACHE, 'd1527c8f67ef9af357290475d4af4b0fab8f12e0', '# v2.9.3'),
            ('actions/upload-artifact', 'cf430e030ddbb5b0abf93d22962f4752f3646cd9', '# v7.0.2'),
        ):
            step, = guards.actions(job, action)
            self.assertEqual(step['uses'].comment, comment)
            self.assertEqual(pins[action.lower()], sha)
        refs = action_refs(self.raw)
        self.assertGreaterEqual(len(refs), 5)
        self.assertIn("actions/upload-artifact", refs)
        for name, shas in refs.items():
            self.assertEqual(len(shas), 1, f"{name} uses multiple SHAs: {shas}")
            sha = next(iter(shas))
            self.assertRegex(f"{name}@{sha}", PINNED_ACTION, f"unpinned action {name}")
        ci_refs = action_refs(CI_WORKFLOW.read_text(encoding="utf-8"))
        shared = set(refs) & set(ci_refs)
        self.assertTrue({"actions/checkout", "dtolnay/rust-toolchain",
                         "Swatinem/rust-cache", "actions/setup-python"} <= shared)
        for name in shared:
            self.assertEqual(refs[name], ci_refs[name], f"SHA drift for {name}")

    def test_dual_native_architecture_matrix(self):
        self.assertIn("runs-on: ${{ matrix.runner }}", self.raw)
        entries = dict()
        for target, runner, machine in re.findall(
                r"(?m)^\s*- target:\s*(\S+)\s*\n\s*runner:\s*(\S+)\s*\n\s*expected_machine:\s*(.+?)\s*$",
                self.raw):
            entries[target] = (runner, machine)
        self.assertEqual(entries, {
            "x86_64-unknown-linux-musl": ("ubuntu-24.04", "Advanced Micro Devices X86-64"),
            "aarch64-unknown-linux-musl": ("ubuntu-24.04-arm", "AArch64"),
        })
        self.assertIn("toolchain: 1.95.0", self.raw)
        self.assertIn("targets: ${{ matrix.target }}", self.raw)

    def test_target_isolated_musl_toolchain_env(self):
        self.assertIn("musl-tools", self.raw)
        self.assertIn('target_env="${TARGET//-/_}"', self.raw)
        self.assertIn("CC_${target_env}=musl-gcc", self.raw)
        self.assertIn("AR_${target_env}=ar", self.raw)
        self.assertIn("CFLAGS_${target_env}=-O2", self.raw)
        self.assertIn("CARGO_TARGET_${target_env_upper}_LINKER=musl-gcc", self.raw)
        self.assertIn("CARGO_TARGET_${target_env_upper}_RUSTFLAGS=-C target-feature=+crt-static", self.raw)
        self.assertNotRegex(self.raw, r"(?m)^\s*(CC|AR|CFLAGS)\s*[=:]")

    def test_dependency_preflight_build_smoke_and_packaging(self):
        self.assertIn('cargo tree --workspace --locked --offline --target "$TARGET" -e features', self.raw)
        self.assertIn("for crate in libsqlite3-sys aws-lc-sys rustls; do", self.raw)
        self.assertIn("if grep -F web-ui features.txt; then", self.raw)
        self.assertIn('libsqlite3-sys feature "bundled"', self.raw)
        probe = "Probe target-isolated musl C static linking"
        build = "cargo build --locked --release --target \"$TARGET\" --bin solend --bin solen"
        self.assertIn(probe, self.raw)
        self.assertIn(build, self.raw)
        self.assertLess(self.raw.index(probe), self.raw.index(build))
        self.assertIn('cc_var="CC_${target_env}"', self.raw)
        self.assertIn('cc="${!cc_var:-}"', self.raw)
        self.assertIn('"$cc" -static -O2', self.raw)
        self.assertIn("C_STATIC_PROBE_OK", self.raw)
        self.assertIn("readelf --version", self.raw)
        self.assertIn("bash deploy/scripts/musl-smoke.sh", self.raw)
        self.assertIn("--solend \"target/$TARGET/release/solend\"", self.raw)
        self.assertIn("--solen \"target/$TARGET/release/solen\"", self.raw)
        self.assertIn("smoke-summary.txt", self.raw)
        self.assertIn("sha256sum solend solen > SHA256SUMS", self.raw)
        self.assertIn("chmod 0755", self.raw)
        self.assertIn("tar --sort=name", self.raw)
        self.assertIn('"dist/solen-musl-dryrun-${TARGET}.tar.gz"', self.raw)
        self.assertIn("name: solen-musl-dryrun-${{ matrix.target }}", self.raw)
        self.assertIn("dist/solen-musl-dryrun-${{ matrix.target }}/", self.raw)
        self.assertIn("dist/solen-musl-dryrun-${{ matrix.target }}.tar.gz", self.raw)
        self.assertIn("dist/solen-musl-dryrun-${{ matrix.target }}.tar.gz.sha256", self.raw)

    def test_no_release_or_registry_write_steps(self):
        forbidden = [
            r"ghcr\.io",
            r"docker/login-action",
            r"docker/build-push-action",
            r"push:\s*true",
            r"action-gh-release",
            r"softprops/",
            r"gh\s+release",
            r"packages:\s*write",
            r"contents:\s*write",
            r"id-token:\s*write",
        ]
        for pattern in forbidden:
            self.assertNotRegex(self.raw, pattern)


class WssPongFrameContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        script = (SCRIPTS / "musl-smoke.sh").read_text(encoding="utf-8")
        marker = 'cat > "$tmp/wss_server.py" <<\'PY\'\n'
        start = script.index(marker) + len(marker)
        end = script.index("\nPY\n", start)
        tree = ast.parse(script[start:end])
        wanted = {"recv_exact", "recv_headers", "handle"}
        body = [node for node in tree.body
                if isinstance(node, ast.FunctionDef) and node.name in wanted]
        assert {node.name for node in body} == wanted
        cls.namespace = {
            "base64": base64,
            "hashlib": hashlib,
            "socket": socket,
            "time": time,
            "expected_token": "synthetic",
        }
        exec(compile(ast.Module(body=body, type_ignores=[]), "<wss_server>", "exec"),
             cls.namespace)

    def run_handle(self, frames):
        parts = [
            b"GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Key: placeholder\r\n"
            b"Authorization: Bearer synthetic\r\n\r\n",
            *frames,
        ]
        markers = []

        class FakeSocket:
            def __init__(self):
                self.parts = iter(parts)

            def wrap_socket(self, raw, server_side):
                return self

            def recv(self, _count):
                return next(self.parts, b"")

            def sendall(self, _data):
                pass

            def settimeout(self, _timeout):
                pass

            def close(self):
                pass

        namespace = self.namespace
        namespace["ctx"] = FakeSocket()
        namespace["write_marker"] = markers.append
        namespace["handle"](None)
        self.assertTrue(markers, "handle did not write a marker")
        return markers[-1]

    def test_valid_masked_empty_pong_is_accepted(self):
        marker = self.run_handle([b"\x8a\x80", b"\x00\x00\x00\x00"])
        self.assertIn("pong=ok", marker)
        self.assertNotIn("pong_error", marker)

    def test_valid_pong_with_split_mask_bytes_is_accepted(self):
        marker = self.run_handle([b"\x8a\x80", b"\x00\x00", b"\x12\x34"])
        self.assertIn("pong=ok", marker)
        self.assertNotIn("pong_error", marker)

    def test_truncated_masked_pong_is_rejected(self):
        marker = self.run_handle([b"\x8a\x80"])
        self.assertIn("pong=missing", marker)
        self.assertNotIn("pong=ok", marker)
        self.assertIn("truncated_mask", marker)

    def test_unmasked_pong_is_rejected(self):
        marker = self.run_handle([b"\x8a\x00"])
        self.assertIn("pong=missing", marker)
        self.assertNotIn("pong=ok", marker)
        self.assertIn("invalid_second_byte=0x00", marker)

    def test_nonzero_rsv_pong_is_rejected(self):
        for first in (b"\x9a\x80", b"\xca\x80", b"\xaa\x80"):
            with self.subTest(first=first.hex()):
                marker = self.run_handle([first, b"\x00\x00\x00\x00"])
                self.assertIn("pong=missing", marker)
                self.assertNotIn("pong=ok", marker)
                self.assertIn(f"invalid_first_byte=0x{first[0]:02x}", marker)

    def test_nonzero_payload_length_pong_is_rejected(self):
        marker = self.run_handle([b"\x8a\x81", b"\x00\x00\x00\x00", b"\x00"])
        self.assertIn("pong=missing", marker)
        self.assertNotIn("pong=ok", marker)
        self.assertIn("invalid_second_byte=0x81", marker)

    def test_missing_pong_header_is_rejected(self):
        marker = self.run_handle([])
        self.assertIn("pong=missing", marker)
        self.assertNotIn("pong=ok", marker)
        self.assertIn("truncated_header", marker)


class MuslSmokeScript(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        (self.root / "deploy/scripts").mkdir(parents=True)
        shutil.copy2(SCRIPTS / "musl-smoke.sh", self.root / "deploy/scripts/musl-smoke.sh")
        (self.root / "case").mkdir()
        (self.root / "mock").mkdir()
        (self.root / "bin").mkdir()
        self.shim("mock/readelf", READELF)
        for name in ("solend", "solen"):
            self.binary(name)
        self.env = {key: value for key, value in os.environ.items() if key.upper() in
                    {"SYSTEMROOT", "TEMP", "TMP", "WINDIR", "COMSPEC", "PATH"}}

    def write(self, path, text):
        path.write_bytes(text.encode("utf-8"))

    def shim(self, name, text):
        path = self.root / name
        self.write(path, "#!/usr/bin/env bash\nset -euo pipefail\n" + text + "\n")
        path.chmod(0o755)

    def binary(self, name):
        path = self.root / "bin" / name
        self.write(path, "#!/usr/bin/env bash\nexit 0\n")
        path.chmod(0o755)

    def machine(self, name, value):
        self.write(self.root / "case" / f"machine-{name}", value)

    def flag(self, kind, name):
        (self.root / "case" / f"{kind}-{name}").touch()

    def invoke(self, *args):
        command = 'export PATH="$PWD/mock:$PWD/bin:/usr/bin:/bin"; exec bash "deploy/scripts/musl-smoke.sh" "$@"'
        return subprocess.run([BASH, "-c", command, "test", *args], cwd=self.root, env=self.env,
                              capture_output=True, timeout=30, encoding="utf-8")

    def run_ok(self, *args):
        result = self.invoke(*args)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def test_script_is_lf_and_parses(self):
        data = (SCRIPTS / "musl-smoke.sh").read_bytes()
        self.assertNotIn(b"\r", data)
        self.assertTrue(data.endswith(b"\n"))
        subprocess.run([BASH, "-n", str(SCRIPTS / "musl-smoke.sh")], check=True)

    def test_positive_static_x86_64(self):
        result = self.run_ok("--target", "x86_64-unknown-linux-musl",
                             "--solend", "bin/solend", "--solen", "bin/solen", "--skip-runtime")
        self.assertIn("ELF_OK binary=solend machine=Advanced Micro Devices X86-64 interp=0 needed=0",
                      result.stdout)
        self.assertIn("ELF_OK binary=solen machine=Advanced Micro Devices X86-64 interp=0 needed=0",
                      result.stdout)
        summaries = [line for line in result.stdout.splitlines() if line.startswith("SOLEN_MUSL_SMOKE ")]
        self.assertEqual(len(summaries), 1)
        self.assertIn("target=x86_64-unknown-linux-musl", summaries[0])
        self.assertIn("solend_interp=0", summaries[0])
        self.assertIn("solen_needed=0", summaries[0])
        self.assertIn("runtime=skipped", summaries[0])
        self.assertIn("status=ok", summaries[0])

    def test_positive_static_aarch64(self):
        self.machine("solend", "AArch64")
        self.machine("solen", "AArch64")
        result = self.run_ok("--target", "aarch64-unknown-linux-musl",
                             "--solend", "bin/solend", "--solen", "bin/solen", "--skip-runtime")
        self.assertIn("ELF_OK binary=solend machine=AArch64 interp=0 needed=0", result.stdout)
        self.assertIn("ELF_OK binary=solen machine=AArch64 interp=0 needed=0", result.stdout)
        self.assertIn("target=aarch64-unknown-linux-musl", result.stdout)

    def test_rejects_wrong_architecture(self):
        for target, name, wrong in [
            ("x86_64-unknown-linux-musl", "solend", "AArch64"),
            ("aarch64-unknown-linux-musl", "solen", "Advanced Micro Devices X86-64"),
        ]:
            with self.subTest(name=name):
                self.machine(name, wrong)
                result = self.invoke("--target", target, "--solend", "bin/solend",
                                     "--solen", "bin/solen", "--skip-runtime")
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("expected machine", result.stderr)
                self.assertNotIn("SOLEN_MUSL_SMOKE", result.stdout)

    def test_rejects_interp_segment(self):
        for name in ("solend", "solen"):
            with self.subTest(name=name):
                self.flag("interp", name)
                result = self.invoke("--target", "x86_64-unknown-linux-musl",
                                     "--solend", "bin/solend", "--solen", "bin/solen",
                                     "--skip-runtime")
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(f"{name}: expected 0 INTERP segments, found 1", result.stderr)
                self.assertNotIn("SOLEN_MUSL_SMOKE", result.stdout)
                (self.root / "case" / f"interp-{name}").unlink()

    def test_rejects_needed_entry(self):
        for name in ("solen", "solend"):
            with self.subTest(name=name):
                self.flag("needed", name)
                result = self.invoke("--target", "x86_64-unknown-linux-musl",
                                     "--solend", "bin/solend", "--solen", "bin/solen",
                                     "--skip-runtime")
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(f"{name}: expected 0 NEEDED entries, found 1", result.stderr)
                self.assertNotIn("SOLEN_MUSL_SMOKE", result.stdout)
                (self.root / "case" / f"needed-{name}").unlink()

    def test_rejects_missing_or_invalid_arguments(self):
        cases = [
            ([], 2, "usage:"),
            (["--target", "x86_64-unknown-linux-musl"], 2, "usage:"),
            (["--target", "x86_64-unknown-linux-musl", "--solend", "bin/solend"], 2, "usage:"),
            (["--target", "x86_64-unknown-linux-musl", "--solen", "bin/solen"], 2, "usage:"),
            (["--target"], 2, "usage:"),
            (["--target", "armv7-unknown-linux-musleabihf", "--solend", "bin/solend",
              "--solen", "bin/solen", "--skip-runtime"], 2, "unsupported target"),
            (["--target", "x86_64-unknown-linux-musl", "--solend", "bin/solend",
              "--solen", "bin/solen", "--unknown"], 2, "unknown argument"),
        ]
        for args, code, message in cases:
            with self.subTest(args=args):
                result = self.invoke(*args)
                self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                self.assertIn(message, result.stderr)

    def test_rejects_missing_binary(self):
        result = self.invoke("--target", "x86_64-unknown-linux-musl",
                             "--solend", "bin/missing", "--solen", "bin/solen", "--skip-runtime")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("missing binary: bin/missing", result.stderr)


if __name__ == "__main__":
    unittest.main()
