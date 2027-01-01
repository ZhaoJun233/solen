"""Offline deployment contract tests; no host Docker daemon or HTTP access."""
from contextlib import closing
import gzip
import hashlib
import json
import os
import ci_smoke
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import tomllib

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "deploy/scripts"
WINDOWS = os.name == "nt"


def find_bash(windows=WINDOWS):
    if not windows:
        bash = shutil.which("bash")
        if bash:
            return Path(bash)
        raise RuntimeError("Deployment tests require bash on PATH")

    git = shutil.which("git.exe")
    if git:
        # PATH may point to the WSL launcher, which cannot run the Windows fixtures.
        for parent in Path(git).resolve().parents:
            for relative in ("bin/bash.exe", "usr/bin/bash.exe"):
                candidate = (parent / relative).resolve()
                if candidate.parent.name.casefold() == "system32":
                    continue
                if candidate.is_file() and os.access(candidate, os.X_OK):
                    return candidate
    raise RuntimeError("Deployment tests require Git for Windows with executable Git Bash near git.exe")


BASH = find_bash()
PREP = "prepare-solen-host.sh"
CUT = "cutover-from-botagent.sh"
BACK = "rollback-to-botagent.sh"
OLD = f"{3:064d}"
NEW = f"{1:064d}"


class BashDiscovery(unittest.TestCase):
    def test_missing_tools(self):
        for windows in (True, False):
            with self.subTest(windows=windows), patch.object(shutil, "which", return_value=None):
                with self.assertRaisesRegex(RuntimeError, "[Bb]ash"):
                    find_bash(windows)

    def test_windows_searches_above_nested_git_without_path_fallback(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            git = root / "mingw64/bin/git.exe"
            bash = root / "usr/bin/bash.exe"
            bash.parent.mkdir(parents=True)
            bash.touch(mode=0o755)
            bash.chmod(0o755)
            with patch.object(shutil, "which", return_value=str(git)) as lookup:
                self.assertEqual(find_bash(True), bash)
                lookup.assert_called_once_with("git.exe")

    def test_bash_rejects_invalid_syntax(self):
        result = subprocess.run([BASH, "-n", "-c", "if then"], capture_output=True)
        self.assertNotEqual(result.returncode, 0)


class Smoke(unittest.TestCase):
    def test_backup_volume_and_commands(self):
        compose = (ROOT / 'docker-compose.yml').read_text(encoding='utf-8')
        init, daemon = compose.split('\n  solen:\n')
        self.assertNotIn('/backups', init)
        self.assertEqual(daemon.count('      - solen-backups:/backups\n'), 1)
        self.assertIn('\n  solen-backups:\n', daemon)
        image = (ROOT / 'Dockerfile').read_text(encoding='utf-8')
        self.assertIn('install -d -o 65532 -g 65532 -m 0700 /rootfs/data /rootfs/backups', image)
        smoke = (SCRIPTS / 'ci-smoke.sh').read_text(encoding='utf-8')
        for step in ('docker volume create', '-v "$backup_volume:/backups"', 'docker volume rm "$backup_volume"',
                     '65532:65532:700', '65532:65532:600', 'docker cp "$cid:/backups/$name"',
                     'backup_target_exists', 'sudo cmp', 'backup_target_in_data_dir', 'sudo test ! -e'):
            self.assertIn(step, smoke)
        command = 'solen backup --output "/backups/$name"'
        self.assertEqual(smoke.count('docker exec "$cid" ' + command), 2)
        self.assertIn('docker exec "$cid" solen backup --output "/data/$name"', smoke)
        for file in ('README.md', 'README.zh.md'):
            guide = (ROOT / file).read_text(encoding='utf-8')
            self.assertIn('docker compose exec solen ' + command, guide)
            self.assertIn('docker compose cp "solen:/backups/$name"', guide)

    def test_backup_schema_probe(self):
        smoke = (SCRIPTS / 'ci-smoke.sh').read_text(encoding='utf-8')
        probe = smoke.split("<<'PY'\n", 1)[1].split('\nPY\n', 1)[0]
        self.assertIn('?mode=ro', probe)
        self.assertIn('PRAGMA integrity_check', probe)
        with tempfile.TemporaryDirectory() as tmp:
            tables = ('meta settings secrets model_providers conversations messages conversation_summaries '
                      'memory_facts access_rules inbound_dedup token_budget_attempts assistant_message_ids '
                      'seaql_migrations').split()
            for reminders in ('false', 'true'):
                path = Path(tmp) / f'backup-{reminders}.db'
                with closing(sqlite3.connect(path, isolation_level=None)) as db:
                    db.execute('CREATE VIRTUAL TABLE memory_facts_fts USING fts5(content)')
                    for name in tables:
                        db.execute(f'CREATE TABLE {name}(id INTEGER)')
                    if reminders == 'true':
                        db.execute('CREATE TABLE scheduled_jobs(id INTEGER)')
                    for expected in ('false', 'true'):
                        result = subprocess.run([sys.executable, '-B', '-c', probe, path, expected],
                                                capture_output=True, encoding='utf-8')
                        with self.subTest(reminders=reminders, expected=expected):
                            self.assertEqual(result.returncode == 0, expected == reminders, result.stderr)
                            if expected != reminders:
                                self.assertIn('unexpected backup schema', result.stderr)
                    # Both a same-count substitution and a missing table must fail.
                    for change in ('ALTER TABLE assistant_message_ids RENAME TO unrelated',
                                   'DROP TABLE unrelated'):
                        db.execute(change)
                        result = subprocess.run([sys.executable, '-B', '-c', probe, path, reminders],
                                                capture_output=True, encoding='utf-8')
                        with self.subTest(reminders=reminders, change=change):
                            self.assertNotEqual(result.returncode, 0)
                            self.assertIn('unexpected backup schema', result.stderr)

    def test_capabilities(self):
        # Stop at the first Docker call so even malformed input cannot touch a daemon.
        script = 'docker() { echo "$reminders $web"; exit 42; }; source deploy/scripts/ci-smoke.sh'
        for variant, expected in [('default', 'true false'), ('minimal', 'false false'),
                                  ('web', 'true true'), ('web-minimal', 'false true'),
                                  ('default --expect-reminders false --expect-web-ui true', 'false true'),
                                  ('web --expect-web-ui false --expect-reminders true', 'true false'),
                                  ('minimal --expect-reminders 1', None), ('default --expect-web-ui', None),
                                  ('default --unknown false', None), ('other', None)]:
            with self.subTest(variant=variant):
                run = subprocess.run([BASH, '-c', script, 'smoke', *variant.split()], cwd=ROOT,
                                     capture_output=True, encoding='utf-8',
                                     env=dict(os.environ, GITHUB_ACTIONS='true', RUNNER_OS='Linux'))
                self.assertEqual(run.returncode, 42 if expected else 2, run.stderr)
                if expected:
                    self.assertEqual(run.stdout.strip(), expected)

    def test_reminders(self):
        def response(status, data):
            def get(path, expected):
                self.assertEqual(status, expected)
                self.assertEqual(path, '/api/v1/reminders?conversation_key=group%3A10001')
                return {}, json.dumps(data).encode()
            return get
        valid = {'conversation_key_masked': '<redacted chars=11 bytes=11>', 'items': []}
        ci_smoke.check_reminders(response(200, valid), True)
        ci_smoke.check_reminders(response(501, {'error': {'code': 'feature_disabled'}}), False)
        for change in [{'payload_text': 'synthetic'}, {'created_by': '10001'},
                       {'conversation_key_masked': 'group:10001'}, {'items': [{'payload_text': 'synthetic'}]}]:
            with self.assertRaises(ValueError):
                ci_smoke.check_reminders(response(200, valid | change), True)
        with self.assertRaises(ValueError):
            ci_smoke.check_reminders(response(501, {'error': {'code': 'other'}}), False)

    def test_ui(self):
        name = 'assets/app-12345678.js'
        index = f'<script src="/web/{name}"></script>'.encode()
        js = b'export {}'
        manifest = chr(10).join(f'{hashlib.sha256(body).hexdigest()}  {path}'
                                for path, body in [('index.html', index), (name, js)])
        headers = {'content-security-policy': ci_smoke.CSP, 'referrer-policy': 'no-referrer',
                   'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
                   'permissions-policy': 'camera=(), microphone=(), geolocation=()'}
        responses = {('/ui', 'identity'): (308, {'location': '/ui/', 'cache-control': 'no-store'}, b''),
                     ('/ui/', 'identity'): (200, headers, index),
                     ('/web/' + name, 'gzip;q=0, identity'): (200, {'cache-control': ci_smoke.IMMUTABLE}, js),
                     ('/web/' + name, 'gzip, identity;q=0'): (200, {'cache-control': ci_smoke.IMMUTABLE,
                         'vary': 'Accept-Encoding', 'content-encoding': 'gzip'}, gzip.compress(js))}

        def get(path, expected, encoding='identity'):
            status, fields, body = responses[path, encoding]
            self.assertEqual(status, expected)
            return fields, body

        ci_smoke.check_ui(get, True, manifest)
        with self.assertRaises(AssertionError):
            ci_smoke.check_ui(get, False, '')
        for _, fields, _ in responses.values():
            for key in list(fields):
                saved = fields.pop(key)
                with self.assertRaises(ValueError):
                    ci_smoke.check_ui(get, True, manifest)
                fields[key] = saved
        for bad in ['', manifest.replace('app-', '../app-'), manifest.replace('  index.html', '  invalid')]:
            with self.assertRaises(ValueError):
                ci_smoke.check_ui(get, True, bad)
        for path in ['/ui', '/ui/']:
            responses[path, 'identity'] = (404, {}, b'')
        ci_smoke.check_ui(get, False, '')


class WebhookTemplates(unittest.TestCase):
    def test_disabled_channels_and_optional_references(self):
        deploy = ROOT / "deploy"
        configs = [p.read_text(encoding="utf-8") for p in
                   (ROOT / "config.example.toml", deploy / "config.solen.example.toml")]
        channels = [tomllib.loads(text)["channels"] for text in configs]
        for name in ("feishu", "qq_official"):
            self.assertEqual(channels[0][name], channels[1][name])
            self.assertFalse(channels[0][name]["enabled"])
            self.assertFalse(channels[0][name]["allow_custom_endpoints"])
        env = (deploy / ".env.solen.example").read_text(encoding="utf-8").splitlines()
        compose = (deploy / "docker-compose.solen.yml").read_text(encoding="utf-8").splitlines()
        for key in ("FEISHU_APP_SECRET", "FEISHU_ENCRYPT_KEY",
                    "FEISHU_VERIFICATION_TOKEN", "QQ_OFFICIAL_CLIENT_SECRET"):
            self.assertIn(key + "=", env)
            self.assertIn(f'      {key}: "${{{key}:-}}"', compose)
            for text in configs:
                self.assertIn("${" + key + "}", text)


DOCKER = r"""echo "$*" >> calls
case $1 in
    image) exit 0 ;;
    ps)
        if [[ -e created || -e active ]]; then
            if [[ $* == *name=* && -e renamed || $* == *label=* && -e drift ]]; then exit 0; fi
            if [[ -e swapped ]]; then printf "%064d\n" 5; else printf "%064d\n" 1; fi
            if [[ $* == *label=* && -e duplicate ]]; then printf "%064d\n" 6; fi
        fi ;;
    inspect)
        image=sha256:$(printf "%064d" 2)
        status=running
        if [[ -e stopped ]]; then status=exited; fi
        if [[ $6 == "$(printf "%064d" 1)" ]]; then
            status=created
            if [[ -e active ]]; then status=running; elif [[ -e exited ]]; then status=exited; fi
        fi
        case $5 in
            "{{.Id}}") if [[ -e replaced ]]; then printf "%064d\n" 4; else printf "%064d\n" 3; fi ;;
            "{{.Image}}") echo "$image" ;;
            "{{.State.Status}}") echo "$status" ;;
            *Image*) echo "/legacy $image $status" ;;
            *) echo /legacy running ;;
        esac ;;
    run|create)
        if [[ $2 == --rm ]]; then
            [[ $* == *:/legacy:ro* && $* == *--apply* ]] || exit 3
            [[ ! -e fail-migration ]] || exit 4
            while [[ $1 != --output-dir ]]; do shift; done
            release=work/staging/${2##*/}
            mkdir "$release" "$release/data"
            printf "[channels.onebot_v11]\nenabled = true\n" > "$release/config.toml"
        else
            [[ $* == *:/data* && $* == *:/etc/solen/config.toml:ro* ]] || exit 5
            if [[ $1 == create ]]; then touch created; else touch active; fi
            printf "%064d\n" 1
        fi ;;
    exec) if [[ -e timeout && $* == *readyz* ]]; then exit 1; fi ;;
    top) echo "${RSS:-8200} solend" ;;
    stop)
        if [[ $2 == "$(printf "%064d" 3)" ]]; then
            touch stopped
            if [[ -e stop-error ]]; then exit 2; fi
        else
            rm -f active
            touch exited
        fi ;;
    start)
        if [[ $2 == "$(printf "%064d" 3)" ]]; then rm -f stopped
        elif [[ $2 == "$(printf "%064d" 1)" && -e created ]]; then touch active
        else exit 7; fi ;;
    rm) exit 0 ;;
    *) exit 6 ;;
esac
"""


class Deployment(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        shutil.copytree(SCRIPTS, self.root / "scripts")
        self.log = self.root / "calls"
        self.log.touch()
        self.state = self.root / "work/deploy-rollback-state.env"
        self.db = self.root / "data/botagent.db"
        self.db.parent.mkdir()
        self.db.write_bytes(b"synthetic")
        (self.root / "legacy.env").touch()
        (self.root / "offline").mkdir()
        (self.root / "offline/copy.db").write_bytes(b"backup")
        (self.root / "mock").mkdir()
        self.shim("docker", DOCKER)
        self.shim("curl", 'echo "$*" >> calls; echo 200')
        self.shim("sha256sum", 'exec /usr/bin/sha256sum "$@"')
        self.shim("id", 'echo "${MOCK_ID:-1001}"')
        if WINDOWS:
            # Git Bash has no flock or POSIX modes; exercise actual checks on Linux.
            self.shim("install", 'mkdir "${!#}"')
            self.shim("chmod", "exit 0")
            self.shim("flock", "exit 0")
            self.shim("stat", r"""case $2 in
                %a) echo 700 ;;
                %u:%g) echo 1001:1001 ;;
                %a:%u:%h) echo "${MODE:-600}:1001:1" ;;
                %s) /usr/bin/stat -c %s work/deploy-rollback-state.env ;;
                *) exit 1 ;;
            esac""")
            for script in (CUT, BACK):
                file = self.root / "scripts" / script
                self.write(file, file.read_text(encoding="utf-8").replace(
                    'exec 9<"$work"', "exec 9</dev/null"))
        else:
            self.shim("stat", r"""case $2 in
                %u:%g) echo 1001:1001 ;;
                %a:%u:%h) /usr/bin/stat -Lc %a:1001:%h /dev/fd/8 ;;
                *) exec /usr/bin/stat "$@" ;;
            esac""")
        self.env = {k: v for k, v in os.environ.items() if k.upper() in
                    {"SYSTEMROOT", "TEMP", "TMP", "WINDIR", "COMSPEC", "PATH"}}
        self.env.update(SOLEN_WORK_DIR="work", LEGACY_APP_CONTAINER="legacy",
                        LEGACY_ENV="legacy.env", SOLEN_UID_GID="1001:1001",
                        SOLEN_CONTROL_TOKEN=secrets.token_hex(24), SOLEN_GRACE_SECONDS="1")

    @staticmethod
    def write(path, text):
        path.write_bytes(text.encode("utf-8"))

    def shim(self, name, text):
        path = self.root / "mock" / name
        self.write(path, "#!/usr/bin/env bash\nset -euo pipefail\n" + text + "\n")
        path.chmod(0o755)

    def invoke(self, file, *args, ok=True, **env):
        command = 'export PATH="$PWD/mock:/usr/bin:/bin"; [[ $(type -P docker) == "$PWD/mock/docker" ]] || exit 99; exec bash "scripts/$@"'
        result = subprocess.run([BASH, "-c", command, "test", file, *args],
                                cwd=self.root, env=self.env | env, capture_output=True,
                                timeout=30, encoding="utf-8")
        self.assertNotEqual(result.returncode, 99)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        self.assertNotIn("napcat", self.calls.lower())
        self.assertNotIn(self.env["SOLEN_CONTROL_TOKEN"], self.calls + result.stdout + result.stderr)
        return result

    @property
    def calls(self):
        return self.log.read_text(encoding="utf-8")

    def cut(self, **kwargs):
        self.invoke(CUT, "--stage", "cutover", **kwargs)

    def test_files(self):
        for path in [ROOT / "Dockerfile", ROOT / ".dockerignore", *(ROOT / "deploy").rglob("*")]:
            if path.is_file():
                self.assertNotIn(b"\r", path.read_bytes())
                self.assertNotRegex(path.read_text(encoding="utf-8"), r"(?i)(?:[a-z]:[\\/]users[\\/]|github_pat_|BEGIN PRIVATE KEY|ghp_[a-z0-9]{30})")
                if path.suffix == ".sh":
                    subprocess.run([BASH, "-n", str(path)], check=True)

    def test_preparation(self):
        for pair in ("0:0", "0:1", "1:0", "1002:1002"):
            self.invoke(PREP, SOLEN_UID_GID=pair, ok=False)
        self.invoke(PREP, SOLEN_WORK_DIR="data", ok=False)
        self.shim("install", 'echo "$*" >> calls; mkdir "${!#}"')
        self.invoke(PREP, MOCK_ID="0")
        self.assertIn("-m 0700 -o 1001 -g 1001", self.calls)

    def test_shadow(self):
        self.invoke(PREP)
        self.invoke(CUT, "--stage", "shadow-dryrun", "--snapshot-db", "data/botagent.db", ok=False)
        self.assertFalse(self.calls)
        self.invoke(CUT, "--stage", "shadow-dryrun", "--snapshot-db", "offline/copy.db")
        self.assertNotIn("stop ", self.calls)
        self.assertIn("SOLEN_PORT=18246", self.calls)
        self.assertIn("rm -f", self.calls)
        shadow = next(self.root.glob("work/staging/shadow-*/shadow.toml"))
        self.assertIn("enabled = false", shadow.read_text(encoding="utf-8"))
        self.assertFalse(self.state.exists())

    def test_cut_and_restore(self):
        self.invoke(PREP)
        self.cut()
        self.assertIn(f"stop {OLD}", self.calls)
        self.assertIn("--probe status", self.calls)
        original = self.state.read_bytes()
        self.cut(ok=False)
        self.assertEqual(original, self.state.read_bytes())
        self.invoke(BACK)
        self.assertIn(f"start {OLD}", self.calls)
        self.assertIn("/healthz", self.calls)
        self.assertEqual(self.db.read_bytes(), b"synthetic")
        self.assertTrue(list(self.root.glob("work/staging/solen-data-*/data")))

    def test_restart_during_legacy_start(self):
        self.check_restart(during_start=True)

    def test_restart_during_legacy_health(self):
        self.check_restart(during_start=False)

    def check_restart(self, *, during_start):
        self.invoke(PREP)
        self.cut()
        before = self.calls
        if during_start:
            self.shim("docker", DOCKER.replace("then rm -f stopped", "then touch active; rm -f stopped"))
        else:
            self.shim("curl", 'echo "$*" >> calls; touch active; echo 200')
        result = self.invoke(BACK, ok=False)
        self.assertNotIn("Legacy service healthy", result.stdout)
        recovery = self.calls.removeprefix(before)
        actions = [cmd for cmd in recovery.splitlines() if cmd.startswith(("start ", "stop "))]
        self.assertEqual(actions, [f"stop {NEW}", f"start {OLD}", f"stop {NEW}"])
        window, verified = recovery.split(f"start {OLD}\n")[1].split(f"stop {NEW}\n")
        self.assertEqual(window.count("/healthz"), 0 if during_start else 1)
        for checks in (window.split("/healthz")[-1], verified):
            self.assertIn("name=^/solen$", checks)
            self.assertIn("label=solen.release=", checks)
            self.assertIn(f"{{{{.State.Status}}}} {NEW}", checks)
        self.assertIn(f"{{{{.Image}}}} {{{{.State.Status}}}} {OLD}", verified)
        self.assertIn("{{.Id}} legacy", verified)
        self.assertFalse((self.root / "active").exists())
        self.assertFalse((self.root / "stopped").exists())

    def test_restart_with_failed_isolation_stops_legacy(self):
        self.invoke(PREP)
        self.cut()
        self.shim("curl", 'echo "$*" >> calls; touch active refuse-stop; echo 503')
        self.shim("docker", DOCKER.replace("rm -f active", "[[ ! -e refuse-stop ]] || exit 2; rm -f active"))
        before = self.calls
        result = self.invoke(BACK, ok=False)
        self.assertIn("manual recovery", result.stderr)
        self.assertIn(f"stop {OLD}", self.calls.removeprefix(before))
        self.assertTrue((self.root / "stopped").exists())
        self.assertTrue((self.root / "active").exists())

    def test_identity_change_during_legacy_health(self):
        self.invoke(PREP)
        self.cut()
        self.shim("curl", 'echo "$*" >> calls; touch replaced; echo 200')
        before = self.calls
        self.invoke(BACK, ok=False)
        self.assertNotIn(f"stop {OLD}", self.calls.removeprefix(before))
        self.assertFalse((self.root / "active").exists())

    def test_renamed_restart_during_legacy_health(self):
        self.invoke(PREP)
        self.cut()
        self.shim("curl", 'echo "$*" >> calls; touch active renamed; echo 200')
        before = self.calls
        self.invoke(BACK, ok=False)
        recovery = self.calls.removeprefix(before)
        self.assertEqual(recovery.count(f"stop {NEW}"), 1)
        self.assertIn(f"stop {OLD}", recovery)
        self.assertTrue((self.root / "stopped").exists())
        self.assertTrue((self.root / "active").exists())

    def test_active_wal(self):
        self.invoke(PREP)
        Path(str(self.db) + "-wal").write_bytes(b"uncommitted")
        self.cut(ok=False)
        self.assertNotIn("migrate-from-botagent", self.calls)
        self.assertIn(f"start {OLD}", self.calls)

    def test_timeout(self):
        self.invoke(PREP)
        (self.root / "timeout").touch()
        self.cut(ok=False)
        self.assertIn("--probe readyz", self.calls)
        self.assertIn(f"start {OLD}", self.calls)

    def test_migration_failure(self):
        self.invoke(PREP)
        (self.root / "fail-migration").touch()
        self.cut(ok=False)
        self.assertIn(f"start {OLD}", self.calls)

    def test_rss_limit(self):
        self.invoke(PREP)
        self.cut(ok=False, RSS="51200")
        self.assertIn(f"start {OLD}", self.calls)

    def test_publish_failure(self):
        self.invoke(PREP)
        self.shim("mv", r"""if [[ $2 == *.pending ]]; then echo failed-publish >> calls; exit 2; fi
            exec /usr/bin/mv "$@"
            """)
        self.cut(ok=False)
        self.assertIn("failed-publish", self.calls)
        self.assertEqual(self.calls.count(f"start {OLD}"), 1)
        self.assertIn("/healthz", self.calls)
        self.assertFalse(self.state.exists())
        self.assertTrue(Path(str(self.state) + ".pending").is_file())

    def test_stop_error_after_exit(self):
        self.invoke(PREP)
        (self.root / "stop-error").touch()
        self.cut(ok=False)
        self.assertEqual(self.calls.count(f"start {OLD}"), 1)
        self.assertNotIn("migrate-from-botagent", self.calls)

    def test_release_identity_drift(self):
        self.invoke(PREP)
        self.cut()
        (self.root / "drift").touch()
        before = self.calls
        self.invoke(BACK, ok=False)
        recovery = self.calls.removeprefix(before).splitlines()
        self.assertFalse(any(cmd.startswith(("start ", "stop ")) for cmd in recovery))
        self.assertTrue((self.root / "active").exists())
        self.assertTrue((self.root / "stopped").exists())

    def test_renamed_destination_blocks_rollback(self):
        self.invoke(PREP)
        self.cut()
        self.assertIn(f"SOLEN_CONTAINER_ID={NEW}\n", self.state.read_text(encoding="utf-8"))
        for flag in ("renamed", "swapped", "duplicate"):
            with self.subTest(flag=flag):
                marker = self.root / flag
                marker.touch()
                self.invoke(BACK, ok=False)
                self.assertNotIn(f"start {OLD}", self.calls)
                self.assertNotIn(f"stop {NEW}", self.calls)
                self.assertTrue((self.root / "stopped").exists())
                self.assertTrue((self.root / "active").exists())
                marker.unlink()
        (self.root / "active").unlink()
        (self.root / "created").unlink()
        self.invoke(BACK, ok=False)
        self.assertNotIn(f"start {OLD}", self.calls)

    def test_migration_restarts_legacy(self):
        self.check_migration_drift("rm -f stopped")

    def test_migration_replaces_legacy(self):
        self.check_migration_drift("rm -f stopped; touch replaced")

    def check_migration_drift(self, action):
        self.invoke(PREP)
        self.shim("docker", DOCKER.replace("release=work/", action + "\n            release=work/"))
        self.cut(ok=False)
        self.assertIn("migrate-from-botagent", self.calls)
        self.assertFalse(self.state.exists())
        self.assertNotIn(f"start {NEW}", self.calls)
        self.assertFalse((self.root / "active").exists())
        self.assertFalse((self.root / "stopped").exists())

    def test_drift_during_publication_prevents_start(self):
        self.invoke(PREP)
        self.shim("mv", r'if [[ $2 == *.pending ]]; then rm -f stopped; fi' + '\nexec /usr/bin/mv "$@"')
        self.cut(ok=False)
        self.assertTrue(self.state.exists())
        self.assertNotIn(f"start {NEW}", self.calls)
        self.assertFalse((self.root / "active").exists())

    def test_drift_during_probes_stops_new_writer(self):
        self.invoke(PREP)
        self.shim("docker", DOCKER.replace("top) echo", "top) rm -f stopped; echo"))
        self.cut(ok=False)
        self.assertIn(f"stop {NEW}", self.calls)
        self.assertNotIn(f"start {OLD}", self.calls)
        self.assertFalse((self.root / "active").exists())

    def test_legacy_replaced(self):
        self.invoke(PREP)
        self.cut()
        (self.root / "replaced").touch()
        self.invoke(BACK, ok=False)
        self.assertNotIn(f"start {OLD}", self.calls)

    def test_frozen_tamper_during_migration(self):
        self.invoke(PREP)
        self.shim("docker", DOCKER.replace("release=work/", "echo changed >> data/botagent.db\n            release=work/"))
        self.cut(ok=False)
        self.assertNotIn(f"start {OLD}", self.calls)
        self.assertIn("migrate-from-botagent", self.calls)

    def test_changed_database(self):
        self.invoke(PREP)
        self.cut()
        self.db.write_bytes(b"changed")
        self.invoke(BACK, ok=False)
        self.assertNotIn(f"start {OLD}", self.calls)

    def test_state_validation(self):
        self.invoke(PREP)
        self.cut()
        before = self.calls
        valid = self.state.read_bytes()
        for bad in [valid + b"EXTRA=$(touch injected)\n", valid + valid,
                    valid.replace(b"legacy\n", b"NaPCat-old\n"),
                    valid.replace(b"legacy\n", b"$(touch injected)\n"), valid + b"\x00"]:
            self.state.write_bytes(bad)
            self.invoke(BACK, ok=False)
        self.state.write_bytes(valid)
        self.state.chmod(0o644)
        self.invoke(BACK, ok=False, MODE="644")
        if not WINDOWS:
            self.state.rename(self.root / "other")
            (self.root / "other").chmod(0o600)
            self.state.symlink_to(self.root / "other")
            self.invoke(BACK, ok=False)
        self.assertEqual(before, self.calls)
        self.assertFalse((self.root / "injected").exists())

    def test_protected_container(self):
        self.invoke(PREP)
        self.cut(LEGACY_APP_CONTAINER="old-NaPcAt-app", ok=False)
        self.assertFalse(self.calls)


if __name__ == "__main__":
    unittest.main()
