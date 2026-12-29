"""Offline contract tests for release.yml, multi-arch Dockerfile, ci.yml and ci-smoke.sh.

These tests never contact GitHub, GHCR or a Docker daemon; workflow structure is
checked with the repository's line-oriented contract style (no PyYAML dependency).
"""
import json
import sys
import textwrap
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest

if __package__:
    from . import test_ci_workflow as guards
else:
    import test_ci_workflow as guards

OCI_LABELS = {
    'org.opencontainers.image.title': 'Solen',
    'org.opencontainers.image.description': 'Lightweight self-hosted AI messaging bot daemon (solend) and CLI (solen)',
    'org.opencontainers.image.source': 'https://github.com/ZhaoJun233/solen',
    'org.opencontainers.image.licenses': 'MIT OR Apache-2.0',
}
PACKAGES = ['solen-static-x86_64', 'solen-static-aarch64']
CHECKSUMS = 'solen-release-checksums'

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github/workflows"
RELEASE = WORKFLOWS / "release.yml"
CI = WORKFLOWS / "ci.yml"
DRYRUN = WORKFLOWS / "release-dryrun.yml"
DOCKERFILE = ROOT / "Dockerfile"
SCRIPTS = ROOT / "deploy/scripts"
WINDOWS = os.name == "nt"
PINNED_ACTION = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^@\s]+)?@[0-9a-f]{40}$")
PUSH_GUARD = "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')"


def _resolve_bash():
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


def indent_of(line):
    return len(line) - len(line.lstrip(" "))


def mapping_block(lines, header, indent):
    """Return the lines under an exact header line until the next line at <= indent."""
    try:
        start = lines.index(header)
    except ValueError as exc:
        raise AssertionError(f"missing header: {header!r}") from exc
    body = []
    for line in lines[start + 1:]:
        if line.strip() and indent_of(line) <= indent:
            break
        body.append(line)
    return body


def parse_jobs(lines):
    body = mapping_block(lines, "jobs:", 0)
    jobs = {}
    current = None
    for line in body:
        match = re.match(r"^  ([A-Za-z0-9_-]+):$", line)
        if match:
            current = match.group(1)
            jobs[current] = []
        elif current is not None:
            jobs[current].append(line)
    return jobs


def job_properties(job_lines):
    return guards.parse_yaml(textwrap.dedent('\n'.join(job_lines)))


def job_permissions(job_lines):
    return job_properties(job_lines)['permissions']


def job_steps(job_lines):
    return job_properties(job_lines)['steps']


def action_refs(text):
    refs = {}
    for match in re.finditer(r"(?m)^\s*(?:-\s*)?uses:\s*([^\s#]+)", text):
        ref = match.group(1)
        if "@" in ref:
            name, sha = ref.rsplit("@", 1)
            refs.setdefault(name, set()).add(sha)
    return refs


class ReleaseWorkflowContract(unittest.TestCase):
    def setUp(self):
        data = RELEASE.read_bytes()
        self.assertNotIn(b"\r", data)
        self.assertFalse(data.startswith(b"\xef\xbb\xbf"))
        self.raw = data.decode("utf-8")
        self.lines = self.raw.splitlines()
        self.jobs = parse_jobs(self.lines)

    def test_triggers_and_top_level_permissions(self):
        on_lines = mapping_block(self.lines, "on:", 0)
        events = {}
        current = None
        for line in on_lines:
            match = re.match(r"^  ([A-Za-z0-9_-]+):(.*)$", line)
            if match:
                current = match.group(1)
                events[current] = []
            elif current is not None and line.strip():
                events[current].append(line.strip())
        self.assertEqual(set(events), {"push", "workflow_dispatch"})
        self.assertIn("tags:", events["push"])
        self.assertIn("- 'v*'", events["push"])
        self.assertEqual(events["workflow_dispatch"], [])
        self.assertEqual(guards.parse_workflow(self.raw)['permissions'], {})
        self.assertNotIn("continue-on-error", self.raw)

    def test_job_permissions_are_least_privilege(self):
        self.assertEqual(set(self.jobs),
                         {"validate", "build-static", "publish-release", "verify-ghcr",
                          "publish-ghcr", "ghcr-manifest", "verify-release-bundle"})
        self.assertEqual(job_permissions(self.jobs['verify-release-bundle']), {})
        self.assertEqual(job_permissions(self.jobs["validate"]),
                         {"contents": "read", "actions": "read"})
        self.assertEqual(job_permissions(self.jobs["build-static"]), {"contents": "read"})
        self.assertEqual(job_permissions(self.jobs["publish-release"]), {"contents": "write"})
        self.assertEqual(job_permissions(self.jobs["verify-ghcr"]), {"contents": "read"})
        self.assertEqual(job_permissions(self.jobs["publish-ghcr"]),
                         {"contents": "read", "packages": "write"})
        self.assertEqual(job_permissions(self.jobs["ghcr-manifest"]),
                         {"contents": "read", "packages": "write"})
        self.assertNotIn("id-token", self.raw)
        for job_name in ("validate", "build-static", "verify-ghcr"):
            self.assertNotIn("write", job_permissions(self.jobs[job_name]).values())
        writers = {
            job_name for job_name, job_lines in self.jobs.items()
            if "write" in job_permissions(job_lines).values()
        }
        self.assertEqual(writers, {"publish-release", "publish-ghcr", "ghcr-manifest"})

    def test_publish_jobs_are_push_tag_only(self):
        for job_name in ("publish-release", "publish-ghcr", "ghcr-manifest"):
            self.assertEqual(job_properties(self.jobs[job_name]).get("if"), PUSH_GUARD)
        for step in job_steps(self.jobs["publish-ghcr"]):
            self.assertNotIn("if", step, step.get("name", ""))
        self.assertEqual(self.raw.count("if: " + PUSH_GUARD), 3)
        for job_name in ("publish-release", "publish-ghcr", "ghcr-manifest"):
            self.assertNotIn("workflow_dispatch", "\n".join(self.jobs[job_name]))
        self.assertEqual(self.raw.count("gh release create"), 1)

    def test_bundle_failure_blocks_every_writer(self):
        jobs = guards.parse_workflow(self.raw)['jobs']
        self.assertEqual(jobs['build-static']['needs'], 'validate')
        self.assertEqual(jobs['verify-release-bundle']['needs'], ['validate', 'build-static'])
        writers = {
            'publish-ghcr': ['validate', 'verify-release-bundle'],
            'ghcr-manifest': ['validate', 'publish-ghcr'],
            'publish-release': ['validate', 'verify-release-bundle', 'ghcr-manifest'],
        }
        for name, needs in writers.items():
            self.assertEqual(jobs[name]['needs'], needs)
            self.assertEqual(jobs[name]['if'], PUSH_GUARD)
            self.assertNotRegex('\n'.join(self.jobs[name]), r'(?i)always\s*\(')
        for failed in (False, True):
            succeeded = {'validate', 'build-static'}
            if not failed:
                succeeded.add('verify-release-bundle')
            for name in writers:
                if set(jobs[name]['needs']) <= succeeded:
                    succeeded.add(name)
            self.assertEqual(writers.keys() & succeeded, set() if failed else set(writers))

    def test_verify_ghcr_is_dispatch_only_without_packages_write(self):
        props = job_properties(self.jobs["verify-ghcr"])
        self.assertEqual(props.get("if"), "github.event_name == 'workflow_dispatch'")
        self.assertEqual(props.get("needs"), "validate")
        raw = "\n".join(self.jobs["verify-ghcr"])
        for forbidden in ("packages:", "write", "docker login", "push=true",
                          "ghcr-digest-", "upload-artifact"):
            self.assertNotIn(forbidden, raw)
        for step in job_steps(self.jobs["verify-ghcr"]):
            self.assertNotIn("if", step, step.get("name", ""))

    def test_all_actions_pinned_to_matching_sha(self):
        refs = action_refs(self.raw)
        self.assertGreaterEqual(len(refs), 7)
        self.assertTrue({"actions/checkout", "actions/download-artifact",
                         "actions/setup-python", "actions/upload-artifact",
                         "docker/setup-buildx-action", "dtolnay/rust-toolchain",
                         "Swatinem/rust-cache"} <= set(refs))
        for name, shas in refs.items():
            self.assertEqual(len(shas), 1, f"{name} uses multiple SHAs: {shas}")
            sha = next(iter(shas))
            self.assertRegex(f"{name}@{sha}", PINNED_ACTION, f"unpinned action {name}")
        shared_with = CI.read_text(encoding="utf-8") + "\n" + DRYRUN.read_text(encoding="utf-8")
        for name, sha in action_refs(shared_with).items():
            if name in refs:
                self.assertEqual(refs[name], sha, f"SHA drift for {name}")

    def test_validate_enforces_four_way_contract_and_ci_green(self):
        raw = "\n".join(self.jobs["validate"])
        self.assertIn("fetch-depth: 0", raw)
        self.assertIn("tomllib.loads", raw)
        self.assertIn('["workspace"]["package"]["version"]', raw)
        self.assertIn("tomllib", raw)
        self.assertIn(r'r"^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"', raw)
        self.assertIn("if tag[1:] != version:", raw)
        self.assertIn("invalid release tag format", raw)
        self.assertIn('["git", "rev-parse", "HEAD"]', raw)
        self.assertIn("if head != sha:", raw)
        self.assertIn('f"refs/tags/{tag}^{{commit}}"', raw)
        self.assertIn("if tagged != head:", raw)
        self.assertIn('"prerelease": "true" if prerelease else "false"', raw)
        self.assertIn('"latest": "false" if prerelease else "true"', raw)
        self.assertIn("/actions/workflows/ci.yml/runs", raw)
        self.assertIn("head_sha=${SHA}&branch=main&event=push&per_page=100", raw)
        self.assertIn('run.get("head_branch") == "main"', raw)
        self.assertIn('latest.get("conclusion") != "success"', raw)
        props = job_properties(self.jobs["validate"])
        self.assertIn("tag: ${{ steps.contract.outputs.tag }}", raw)
        self.assertIn("version: ${{ steps.contract.outputs.version }}", raw)
        self.assertIn("prerelease: ${{ steps.contract.outputs.prerelease }}", raw)
        self.assertIn("latest: ${{ steps.contract.outputs.latest }}", raw)
        self.assertNotIn("if", props)

    def test_compose_security_and_volumes(self):
        compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertNotIn("botagent", compose.lower())
        init, daemon = compose.split(chr(10) + "  solen:" + chr(10))
        for service in (init, daemon):
            for line in ('user: "65532:65532"', 'read_only: true', 'cap_drop: ["ALL"]',
                         'security_opt: ["no-new-privileges:true"]', 'mem_limit: 128m',
                         '- solen-data:/data', 'SOLEN_CONFIG: /etc/solen/config.toml',
                         'image: ghcr.io/zhaojun233/solen:${SOLEN_VERSION:-v0.1.0}'):
                self.assertIn(line, [row.strip() for row in service.splitlines()])
        self.assertIn('entrypoint: ["/usr/local/bin/solen"]', init)
        self.assertIn('      - solen-config:/etc/solen' + chr(10), init)
        self.assertIn('      - solen-config:/etc/solen:ro', daemon)
        self.assertEqual(daemon.split('    ports:')[1].split('    volumes:')[0].strip(),
                         '- "127.0.0.1:${SOLEN_PORT:-18245}:18245"')

    def test_bilingual_assets(self):
        image = 'ghcr.io/zhaojun233/solen'
        self.assertIn('GHCR_IMAGE: ' + image, self.raw)
        self.assertIn('top="solen-${TAG}-linux-${ARCH}-musl"', self.raw)
        for name in ('README.md', 'README.zh.md'):
            doc = (ROOT / name).read_text(encoding='utf-8')
            top = 'solen-v0.1.0-linux-${ARCH}-musl'
            for item in ('curl -fLO "$base/' + top + '.tar.gz"', 'curl -fLO "$base/SHA256SUMS"',
                         'awk -v asset="' + top + '.tar.gz"', 'SHA256SUMS | sha256sum -c - || exit 1',
                         'tar -xzf "' + top + '.tar.gz"', 'cd "' + top + '"',
                         image + ':${SOLEN_VERSION:-v0.1.0}', 'docker compose run --rm solen-init',
                         'docker compose up -d --wait'):
                self.assertIn(item, doc, name)

    def run_validator(self, marker, payload, *args):
        body = self.raw.split(marker, 1)[1].split("<<'PY'", 1)[1].split(chr(10) + '          PY', 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'input.json'
            path.write_text(json.dumps(payload), encoding='utf-8')
            return subprocess.run([sys.executable, '-B', '-c', textwrap.dedent(body), str(path), *args],
                                  capture_output=True, text=True, check=False)

    def test_latest_push_across_pages(self):
        self.assertIn('gh api --paginate --slurp', self.raw)
        self.assertIn('release already exists', self.raw)
        good = dict(id=1, head_sha='abc', head_branch='main', event='push',
                    status='completed', conclusion='success')
        for change, ok in [({}, True), (dict(status='queued'), False), (dict(conclusion='failure'), False),
                           (dict(head_sha='other', conclusion='failure'), True)]:
            pages = [dict(workflow_runs=[good]), dict(workflow_runs=[dict(good, id=2, **change)])]
            result = self.run_validator('python3 - "$RUNS_FILE"', pages, 'abc')
            self.assertEqual(result.returncode == 0, ok, result.stderr)

    def test_manifest_rejects_duplicate_platform(self):
        entries = [dict(platform=dict(os='linux', architecture=arch), digest=arch)
                   for arch in ('amd64', 'arm64')]
        for extra in ([], entries[:1]):
            data = dict(mediaType='application/vnd.oci.image.index.v1+json', manifests=entries + extra)
            result = self.run_validator('python3 - "$work/index.json"', data, 'amd64', 'arm64', 'v0.1.0')
            self.assertEqual(result.returncode == 0, not extra, result.stderr)

    def test_packaged_readme_pins_unbundled_links(self):
        marker = """python3 - "$dest/README.md" "$GITHUB_SHA" <<'PY'"""
        body = self.raw.split(marker, 1)[1].split("\n          PY", 1)[0]
        sha = "a1" * 20
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "README.md"
            subprocess.run([sys.executable, "-", str(output), sha], cwd=ROOT,
                           input=textwrap.dedent(body), encoding="utf-8", check=True)
            packaged = output.read_text(encoding="utf-8")
        links = set(re.findall(r'(?:\]\(|(?:href|src|srcset)=")([^"\s)]+)', packaged))
        blob = f"https://github.com/ZhaoJun233/solen/blob/{sha}/"
        raw = f"https://raw.githubusercontent.com/ZhaoJun233/solen/{sha}/"
        self.assertEqual({url for url in links if not url.startswith("https://")},
                         {"LICENSE-MIT", "LICENSE-APACHE", "config.example.toml"})
        for path in ("README.zh.md", "deploy/README.md", "docs/web-ui.md",
                     "docs/decisions.md", "docs/migration.md", "docs/brand/BRAND-GUIDE.md"):
            self.assertIn(blob + path, links)
        for theme in ("light", "dark"):
            self.assertIn(raw + f"assets/brand/solen-{theme}.svg", links)

    def test_static_builds_reuse_dual_native_musl_pipeline(self):
        raw = "\n".join(self.jobs["build-static"])
        entries = {}
        for target, arch, runner in re.findall(
                r"(?m)^\s*- target:\s*(\S+)\s*\n\s*arch:\s*(\S+)\s*\n\s*runner:\s*(\S+)\s*$",
                raw):
            entries[target] = (arch, runner)
        self.assertEqual(entries, {
            "x86_64-unknown-linux-musl": ("x86_64", "ubuntu-24.04"),
            "aarch64-unknown-linux-musl": ("aarch64", "ubuntu-24.04-arm"),
        })
        self.assertIn("runs-on: ${{ matrix.runner }}", raw)
        self.assertIn("toolchain: 1.95.0", raw)
        self.assertIn("targets: ${{ matrix.target }}", raw)
        self.assertIn("musl-tools", raw)
        self.assertIn('target_env="${TARGET//-/_}"', raw)
        self.assertIn("CC_${target_env}=musl-gcc", raw)
        self.assertIn("AR_${target_env}=ar", raw)
        self.assertIn("CFLAGS_${target_env}=-O2", raw)
        self.assertIn("CARGO_TARGET_${target_env_upper}_LINKER=musl-gcc", raw)
        self.assertIn("CARGO_TARGET_${target_env_upper}_RUSTFLAGS=-C target-feature=+crt-static", raw)
        self.assertIn("libsqlite3-sys aws-lc-sys rustls", raw)
        self.assertIn("if grep -F web-ui features.txt; then", raw)
        self.assertIn("C_STATIC_PROBE_OK", raw)
        self.assertIn('cargo build --locked --release --target "$TARGET" --bin solend --bin solen', raw)
        self.assertIn("bash deploy/scripts/musl-smoke.sh", raw)
        self.assertIn('[[ $solend_version == "$VERSION" ]]', raw)
        self.assertIn('[[ $solen_version == "$VERSION" ]]', raw)
        self.assertIn("solend version mismatch: expected $VERSION", raw)
        self.assertIn("solen version mismatch: expected $VERSION", raw)
        self.assertIn("--solend \"$solend_bin\"", raw)
        self.assertIn("--solen \"$solen_bin\"", raw)
        self.assertIn("VERSION: ${{ needs.validate.outputs.version }}", raw)
        for filename in ("config.example.toml", "README.md", "LICENSE-MIT", "LICENSE-APACHE"):
            self.assertIn(filename, raw)
        self.assertIn('top="solen-${TAG}-linux-${ARCH}-musl"', raw)
        self.assertIn('-czf "dist/${top}.tar.gz"', raw)
        self.assertIn("tar --sort=name --mtime='UTC 2020-01-01'", raw)
        self.assertIn("chmod 0755", raw)
        self.assertIn("name: solen-static-${{ matrix.arch }}", raw)
        self.assertIn("path: dist/solen-${{ needs.validate.outputs.tag }}-linux-${{ matrix.arch }}-musl.tar.gz", raw)

    def test_archive_validator_rejects_duplicate_members_and_bad_roots(self):
        job = job_properties(self.jobs['build-static'])
        cache, = guards.actions(job, guards.CACHE)
        self.assertEqual(cache['with']['shared-key'], guards.MUSL_KEY)
        self.assertEqual(cache['with']['save-if'],
                         "${{ github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' }}")
        self.assertNotIn('key', cache['with'])
        marker = '''python3 - "$ARCH" "dist/${top}.tar.gz" "$top" <<'PY'\n'''
        validator = guards.scripts(job).split(marker, 1)[1].split('\nPY', 1)[0]
        files = ['solend', 'solen', 'README.md', 'LICENSE-MIT', 'LICENSE-APACHE', 'config.example.toml']
        for roots, extra, valid in [(['top'], [], True), (['top'], ['solen'], False),
                                    ([], [], False), (['top', 'top'], [], False), (['top', 'other'], [], False)]:
            with self.subTest(roots=roots, extra=extra), tempfile.TemporaryDirectory() as tmp:
                archive = Path(tmp) / 'test.tar.gz'
                with tarfile.open(archive, 'w:gz') as tar:
                    for root in roots:
                        info = tarfile.TarInfo(root)
                        info.type = tarfile.DIRTYPE
                        tar.addfile(info)
                    for name in files + extra:
                        info = tarfile.TarInfo('top/' + name)
                        info.mode = 0o755 if name in ('solen', 'solend') else 0o644
                        tar.addfile(info)
                result = subprocess.run([sys.executable, '-B', '-c', validator, 'x86_64', str(archive), 'top'],
                                        capture_output=True, encoding='utf-8', timeout=30)
                self.assertEqual(result.returncode == 0, valid, result.stderr)

    def assert_downloads(self, job, names):
        downloads = guards.actions(job, 'actions/download-artifact')
        self.assertCountEqual([s['with']['name'] for s in downloads], names)
        for step in downloads:
            self.assertEqual(step['with']['path'].rstrip('/'), 'dist')
            self.assertNotIn('pattern', step['with'])
            self.assertNotIn('if', step)
            self.assertEqual(step['with'].get('digest-mismatch', 'error'), 'error')
        body = guards.scripts(job)
        self.assertIn('shopt -s dotglob nullglob', body)
        self.assertIn('[[ ${#entries[@]} -eq ' + str(len(names)) + ' ]]', body)
        self.assertIn('[[ -f $f && ! -L $f ]]', body)

    def test_verify_release_bundle_and_readme_checksums(self):
        job = job_properties(self.jobs['verify-release-bundle'])
        self.assertEqual(job['name'], 'Verify static release bundle and checksums')
        self.assertNotIn('if', job)
        self.assert_downloads(job, PACKAGES)
        body = guards.scripts(job)
        for arch in ('x86_64', 'aarch64'):
            self.assertIn('solen-${TAG}-linux-' + arch + '-musl.tar.gz', body)
        generate = 'sha256sum "$x86" "$arm" > SHA256SUMS'
        readme = '''awk -v asset="$f" '$2 == asset {print $1 "  " asset}' SHA256SUMS | sha256sum -c -'''
        self.assertLess(body.index(generate), body.index('sha256sum -c SHA256SUMS'))
        self.assertIn('[[ $(wc -l < SHA256SUMS) -eq 2 ]]', body)
        self.assertIn("awk '{print $2}' SHA256SUMS | sort -u | wc -l) -eq 2", body)
        self.assertIn('for f in "$x86" "$arm"; do\n  ' + readme, body)
        self.assertLess(body.index('if name in seen:'), body.index('tar.extractall(tmp, filter="data")'))
        upload, = guards.actions(job, 'actions/upload-artifact')
        self.assertEqual(upload['with']['name'], CHECKSUMS)
        self.assertEqual(upload['with']['path'], 'dist/SHA256SUMS')
        self.assertEqual(upload['with']['retention-days'], '7')
        self.assertNotIn('if', upload)

    def test_publish_release_requires_both_packages_and_unique_checksums(self):
        props = job_properties(self.jobs['publish-release'])
        self.assertEqual(props['needs'], ['validate', 'verify-release-bundle', 'ghcr-manifest'])
        self.assert_downloads(props, PACKAGES + [CHECKSUMS])
        raw = guards.scripts(props)
        self.assertIn('x86="solen-${TAG}-linux-x86_64-musl.tar.gz"', raw)
        self.assertIn('arm="solen-${TAG}-linux-aarch64-musl.tar.gz"', raw)
        compare = 'sha256sum "$x86" "$arm" | cmp - SHA256SUMS'
        self.assertLess(raw.index(compare), raw.index('sha256sum -c SHA256SUMS'))
        self.assertLess(raw.index('sha256sum -c SHA256SUMS'), raw.index('gh release create'))
        self.assertNotRegex(raw, r'>\s*SHA256SUMS')
        self.assertIn('--title "$TAG"', raw)
        self.assertIn('--generate-notes', raw)
        self.assertIn('"dist/SHA256SUMS"', raw)
        self.assertIn('"dist/solen-${TAG}-linux-x86_64-musl.tar.gz"', raw)
        self.assertIn('"dist/solen-${TAG}-linux-aarch64-musl.tar.gz"', raw)
        self.assertIn('gh release create "$TAG" "${assets[@]}"', raw)
        self.assertIn("--verify-tag", raw)
        self.assertIn("--prerelease", raw)
        self.assertNotIn("--latest", raw)
        self.assertEqual(self.raw.count("> SHA256SUMS"), 1)

    def assert_native_headless_matrix_and_verify(self, job_name):
        raw = "\n".join(self.jobs[job_name])
        entries = {}
        for arch, platform, runner in re.findall(
                r"(?m)^\s*- arch:\s*(\S+)\s*\n\s*platform:\s*(\S+)\s*\n\s*runner:\s*(\S+)\s*$",
                raw):
            entries[arch] = (platform, runner)
        self.assertEqual(entries, {
            "amd64": ("linux/amd64", "ubuntu-24.04"),
            "arm64": ("linux/arm64", "ubuntu-24.04-arm"),
        })
        self.assertIn("runs-on: ${{ matrix.runner }}", raw)
        self.assertIn('--platform "$PLATFORM" --target headless', raw)
        self.assertIn("--load --tag \"$local_tag\"", raw)
        self.assertIn('[[ $identity == "65532:65532 ${PLATFORM}" ]]', raw)
        self.assertIn("(( size > 0 && size < 52428800 ))", raw)
        self.assertIn('--entrypoint "$binary" "$local_tag" --version', raw)
        return raw

    def test_ghcr_builds_native_headless_digests_and_manifest(self):
        raw = self.assert_native_headless_matrix_and_verify("publish-ghcr")
        verify = self.assert_native_headless_matrix_and_verify("verify-ghcr")
        self.assertIn('''docker image inspect -f '{{json .Config.Labels}}' "$local_tag" | jq -e''', verify)
        for key, value in OCI_LABELS.items():
            self.assertIn(f'.["{key}"] == "{value}"', verify)
        self.assertIn("GHCR_IMAGE: ghcr.io/zhaojun233/solen", self.raw)
        self.assertIn("push-by-digest=true,name-canonical=true,push=true", raw)
        self.assertIn("--provenance=false --sbom=false", raw)
        self.assertIn("containerimage.digest", raw)
        self.assertIn('docker buildx imagetools inspect "${GHCR_IMAGE}@${digest}"', raw)
        self.assertIn("name: ghcr-digest-${{ matrix.arch }}", raw)
        self.assertIn("printf '%s' \"$GHCR_TOKEN\" | docker login ghcr.io", raw)

        manifest = "\n".join(self.jobs["ghcr-manifest"])
        self.assertEqual(job_properties(self.jobs["ghcr-manifest"]).get("needs"),
                         ['validate', 'publish-ghcr'])
        self.assertIn("pattern: ghcr-digest-*", manifest)
        self.assertIn("docker buildx imagetools create", manifest)
        self.assertIn('tags=(-t "${GHCR_IMAGE}:${TAG}")', manifest)
        self.assertIn('tags+=(-t "${GHCR_IMAGE}:latest")', manifest)
        self.assertIn('if [[ $LATEST == true ]]; then', manifest)
        self.assertIn('docker buildx imagetools inspect --raw "${GHCR_IMAGE}:${TAG}"', manifest)
        self.assertIn('("linux", "amd64"): amd64_digest', manifest)
        self.assertIn('("linux", "arm64"): arm64_digest', manifest)
        self.assertIn("application/vnd.oci.image.index.v1+json", manifest)
        self.assertIn("application/vnd.docker.distribution.manifest.list.v2+json", manifest)
        self.assertIn('cmp "$work/index.json" "$work/latest.json"', manifest)
        self.assertIn('if platforms != expected:', manifest)


class DockerfileMultiArch(unittest.TestCase):
    def setUp(self):
        data = DOCKERFILE.read_bytes()
        self.assertNotIn(b"\r", data)
        self.assertFalse(data.startswith(b"\xef\xbb\xbf"))
        self.raw = data.decode("utf-8")
        self.lines = self.raw.splitlines()

    def stage(self, name):
        start = next(i for i, line in enumerate(self.lines)
                     if re.match(rf"^FROM\s+\S+\s+AS\s+{re.escape(name)}\s*$", line))
        body = []
        for line in self.lines[start + 1:]:
            if line.startswith("FROM "):
                break
            body.append(line)
        return "\n".join(body)

    def test_targetarch_maps_only_supported_architectures(self):
        self.assertIn("ARG TARGETARCH", self.raw)
        self.assertIn("amd64) target=x86_64-unknown-linux-gnu ;;", self.raw)
        self.assertIn("arm64) target=aarch64-unknown-linux-gnu ;;", self.raw)
        self.assertIn('*) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;;', self.raw)
        self.assertIn('printf \'%s\\n\' "$target" > /build/rust-target', self.raw)
        self.assertEqual(self.raw.count("x86_64-unknown-linux-gnu"), 1)
        self.assertEqual(self.raw.count("aarch64-unknown-linux-gnu"), 1)
        for forbidden in ("target/x86_64-unknown-linux-gnu", "target/aarch64-unknown-linux-gnu",
                          "--target x86_64-unknown-linux-gnu"):
            self.assertNotIn(forbidden, self.raw)

    def test_builds_use_resolved_target_and_unified_output(self):
        sources = self.stage("sources")
        self.assertIn('cargo fetch --locked --target "$target"', sources)
        self.assertNotIn("cargo fetch --locked --target x86_64", sources)
        headless = self.stage("headless-builder")
        self.assertIn('RUN --network=none CARGO_PROFILE_RELEASE_OPT_LEVEL=z cargo build --target',
                      ' '.join(headless.replace('\\\n', ' ').split()))
        self.assertNotIn("CARGO_PROFILE_RELEASE_OPT_LEVEL", self.stage("web-builder"))
        self.assertIn('cargo build --target "$(cat /build/rust-target)"', headless)
        self.assertIn("--bin solend --bin solen", headless)
        self.assertIn("install -m 0755", headless)
        self.assertIn("/out/", headless)
        self.assertNotIn("web-ui", headless)
        web = self.stage("web-builder")
        self.assertIn('cargo build --target "$(cat /build/rust-target)"', web)
        self.assertIn("--features solen_server/web-ui", web)
        self.assertIn("/out/", web)
        self.assertIn("readelf -l", web)
        self.assertIn('cd "target/$(cat /build/rust-target)/release"', web)
        runtime_web = self.stage("web")
        runtime_headless = self.stage("headless")
        self.assertIn("COPY --from=web-builder /out/solend /out/solen /usr/local/bin/", runtime_web)
        self.assertIn("COPY --from=headless-builder /out/solend /out/solen /usr/local/bin/", runtime_headless)
        for runtime in (runtime_web, runtime_headless):
            self.assertIn("USER 65532:65532", runtime)
            self.assertIn('ENTRYPOINT ["/usr/local/bin/solend"]', runtime)
            self.assertIn("EXPOSE 18245", runtime)
            self.assertNotIn("/build/target", runtime)
            labels = runtime[runtime.rindex('COPY '):runtime.index('ENTRYPOINT ')].replace('\\\n', ' ')
            self.assertRegex(labels, r'(?m)^LABEL ')
            self.assertCountEqual(re.findall(r'(org\.opencontainers\.image\.\w+)="([^"]*)"', labels),
                                  OCI_LABELS.items())

    def test_variants_and_locked_base_digests_preserved(self):
        sources = self.stage("sources")
        self.assertIn('ARG SOLEN_CARGO_FLAGS=""', sources)
        self.assertIn('case "$SOLEN_CARGO_FLAGS" in ""|--no-default-features) ;; *) exit 1 ;; esac', sources)
        self.assertIn("--network=none", self.stage("headless-builder"))
        self.assertIn("--network=none", self.stage("web-builder"))
        self.assertIn("COPY --from=web-builder /rootfs/ /", self.stage("web"))
        self.assertIn("COPY --from=headless-builder /rootfs/ /", self.stage("headless"))
        self.assertTrue(self.lines[-1] == "ENTRYPOINT [\"/usr/local/bin/solend\"]")
        self.assertEqual([line for line in self.lines if line.startswith("FROM ")][-1],
                         "FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f AS headless")
        expected_pins = [
            "rust:1.95.0-slim-bookworm@sha256:d7482085ff5b415f84dba5647ae71606650bdef00db7aeb69f4b3d170c3e4082",
            "node:22.22.2-bookworm-slim@sha256:9f6d5975c7dca860947d3915877f85607946403fc55349f39b4bc3688448bb6e",
            "gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab",
            "gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f",
        ]
        for pin in expected_pins:
            self.assertIn(f"FROM {pin} AS ", self.raw)
        self.assertEqual([line.split()[1] for line in self.lines if line.startswith('FROM ') and '@' in line],
                         expected_pins)
        known_stages = set()
        for line in self.lines:
            if line.startswith("FROM ") and " AS " in line:
                image = line.split()[1]
                if image in known_stages:
                    pass
                elif image != "scratch":
                    self.assertRegex(image, r"@sha256:[0-9a-f]{64}$")
                known_stages.add(line.split()[-1])
        self.assertIn("COPY --from=frontend-builder /build/frontend/dist/assets-manifest.sha256 /",
                      self.stage("manifest"))


class CiWorkflowMultiArch(unittest.TestCase):
    def setUp(self):
        data = CI.read_bytes()
        self.assertNotIn(b"\r", data)
        self.raw = data.decode("utf-8")
        self.lines = self.raw.splitlines()
        self.jobs = parse_jobs(self.lines)

    def test_existing_amd64_variants_and_gates_preserved(self):
        deploy = self.jobs["deploy"]
        raw = "\n".join(deploy)
        for variant in ("default", "minimal", "web", "web-minimal"):
            self.assertIn(f"variant: {variant},", raw)
        self.assertIn("target: headless", raw)
        self.assertIn("target: web", raw)
        self.assertIn('bash deploy/scripts/ci-smoke.sh "$MATRIX_VARIANT"', raw)
        self.assertIn('--expect-reminders "$MATRIX_REMINDERS"', raw)
        self.assertIn('--expect-web-ui "$MATRIX_WEB"', raw)
        smoke, = [s for s in job_steps(deploy) if s.get('id') == 'smoke']
        for key, value in [('VARIANT', 'matrix.variant'), ('WEB', 'toJSON(matrix.web)'),
                           ('REMINDERS', 'toJSON(matrix.reminders)')]:
            self.assertEqual(smoke['env']['MATRIX_' + key], '${{ ' + value + ' }}')
        self.assertIn("--expect-arch amd64", raw)
        self.assertEqual(len(job_steps(deploy)), 4)
        self.assertNotIn("continue-on-error", self.raw)
        self.assertEqual(guards.parse_workflow(self.raw)['permissions'], {})

    def test_native_arm64_image_build_and_smoke_job(self):
        self.assertIn("deploy-arm64", self.jobs)
        arm = self.jobs["deploy-arm64"]
        props = job_properties(arm)
        self.assertEqual(props.get("runs-on"), "ubuntu-24.04-arm")
        raw = "\n".join(arm)
        self.assertIn("docker build --platform linux/arm64 --target headless -t solen:ci-smoke .", raw)
        self.assertIn("bash deploy/scripts/ci-smoke.sh default --expect-arch arm64", raw)
        self.assertEqual(job_permissions(arm), {'contents': 'read'})
        checkout = [step for step in job_steps(arm) if "uses" in step]
        self.assertEqual(len(checkout), 1)
        pin = guards.action_pins(guards.workflows().values())['actions/checkout']
        self.assertRegex(pin, r'^[0-9a-f]{40}$')
        self.assertEqual(checkout[0]['uses'], 'actions/checkout@' + pin)
        for name, shas in action_refs(self.raw).items():
            self.assertEqual(len(shas), 1, f"{name} uses multiple SHAs: {shas}")
            self.assertRegex(f"{name}@{next(iter(shas))}", PINNED_ACTION)


class CiSmokeMultiArch(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        (self.root / "deploy/scripts").mkdir(parents=True)
        shutil.copy2(SCRIPTS / "ci-smoke.sh", self.root / "deploy/scripts/ci-smoke.sh")
        (self.root / "mock").mkdir()
        self.log = self.root / "calls"
        self.log.write_text("", encoding="utf-8")
        mock = self.root / "mock/docker"
        mock.write_bytes(
            b"#!/usr/bin/env bash\n"
            b"set -uo pipefail\n"
            b"printf '%s\\n' \"$*\" >> \"$MOCK_LOG\"\n"
            b"if [[ ${1:-} == run ]]; then exit 0; fi\n"
            b"if [[ ${1:-} == image && ${2:-} == inspect ]]; then\n"
            b"    if [[ $* == *'{{.Size}}'* ]]; then [[ -n $MOCK_SIZE ]] || exit 7; echo $MOCK_SIZE; exit 0; fi\n"
            b"    printf '%s\\n' \"$MOCK_IDENTITY\"\n"
            b"    exit 0\n"
            b"fi\n"
            b"exit 9\n"
        )
        mock.chmod(0o755)
        self.env = {
            "GITHUB_ACTIONS": "true",
            "RUNNER_OS": "Linux",
            "MOCK_LOG": str(self.log).replace("\\", "/"),
            "PATH": os.environ.get("PATH", ""),
        } | {
            key: os.environ.get(key, "")
            for key in ("SYSTEMROOT", "TEMP", "TMP", "WINDIR", "COMSPEC")
        }

    def invoke(self, *args, platform="linux/amd64", user="65532:65532", size=""):
        command = 'export PATH="$PWD/mock:/usr/bin:/bin"; exec bash "deploy/scripts/ci-smoke.sh" "$@"'
        return subprocess.run(
            [BASH, "-c", command, "test", *args],
            cwd=self.root,
            env=self.env | {"MOCK_IDENTITY": f"{user} {platform}", "MOCK_SIZE": size},
            capture_output=True,
            timeout=30,
            encoding="utf-8",
            errors="replace",
        )

    def test_script_keeps_size_and_rss_redlines(self):
        raw = (SCRIPTS / "ci-smoke.sh").read_text(encoding="utf-8")
        self.assertNotIn("\r", raw)
        self.assertIn("(( size > 0 && size < 52428800 ))", raw)
        self.assertIn("(( rss > 0 && rss < 51200 ))", raw)
        self.assertIn("expected_platform=linux/amd64", raw)
        self.assertIn("expected_platform=linux/arm64", raw)

    def test_arm64_accepts_matching_native_platform(self):
        result = self.invoke("default", "--expect-arch", "arm64", platform="linux/arm64")
        self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
        calls = self.log.read_text(encoding="utf-8")
        self.assertIn("image inspect -f {{.Config.User}} {{.Os}}/{{.Architecture}}", calls)
        self.assertIn("{{.Size}}", calls)

    def test_arm64_rejects_root_before_size_check(self):
        result = self.invoke("default", "--expect-arch", "arm64", platform="linux/arm64", user="0:0")
        self.assertEqual(result.returncode, 1)
        self.assertIn("0:0 linux/arm64 (expected 65532:65532 linux/arm64)", result.stderr)
        self.assertNotIn("{{.Size}}", self.log.read_text(encoding="utf-8"))

    def test_arm64_reports_invalid_image_size(self):
        for size in ("0", "52428800", "52428801"):
            with self.subTest(size=size):
                result = self.invoke("default", "--expect-arch", "arm64", platform="linux/arm64", size=size)
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"image size out of range: {size} bytes", result.stderr)

    def test_arm64_rejects_amd64_image_before_size_check(self):
        result = self.invoke("default", "--expect-arch", "arm64", platform="linux/amd64")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        calls = self.log.read_text(encoding="utf-8")
        self.assertIn("image inspect -f {{.Config.User}} {{.Os}}/{{.Architecture}}", calls)
        self.assertNotIn("{{.Size}}", calls)

    def test_default_arch_is_amd64(self):
        result = self.invoke("default", platform="linux/amd64")
        self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
        self.assertIn("{{.Size}}", self.log.read_text(encoding="utf-8"))
        self.log.write_text("", encoding="utf-8")
        result = self.invoke("minimal", platform="linux/arm64")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertNotIn("{{.Size}}", self.log.read_text(encoding="utf-8"))

    def test_rejects_invalid_or_missing_arch_argument(self):
        for args in (("default", "--expect-arch"), ("default", "--expect-arch", "riscv64"),
                     ("default", "--expect-arch", "")):
            with self.subTest(args=args):
                result = self.invoke(*args)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("expected amd64 or arm64", result.stderr)
                self.assertEqual(self.log.read_text(encoding="utf-8"), "")


if __name__ == "__main__":
    unittest.main()
