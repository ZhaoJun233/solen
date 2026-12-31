#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_OS:-} == Linux ]] || exit 1
variant=${1:-default}
if (( $# )); then shift; fi
case "$variant" in
    default|web) reminders=true ;;
    minimal|web-minimal) reminders=false ;;
    *) echo 'unknown variant' >&2; exit 2 ;;
esac
web=false
if [[ $variant == web* ]]; then web=true; fi
expected_arch=amd64
while (( $# )); do
    case "$1" in
        --expect-reminders|--expect-web-ui)
            [[ ${2:-} == true || ${2:-} == false ]] || { echo 'expected true or false' >&2; exit 2; }
            if [[ $1 == --expect-reminders ]]; then reminders=$2; else web=$2; fi
            ;;
        --expect-arch)
            case "${2:-}" in
                amd64) expected_arch=amd64 ;;
                arm64) expected_arch=arm64 ;;
                *) echo 'expected amd64 or arm64' >&2; exit 2 ;;
            esac
            ;;
        *) echo 'unknown capability' >&2; exit 2 ;;
    esac
    shift 2
done
case "$expected_arch" in
    amd64) expected_platform=linux/amd64 ;;
    arm64) expected_platform=linux/arm64 ;;
esac
image=solen:ci-smoke
cli=/usr/local/bin/solen
for arg in --version --help; do docker run --rm --entrypoint "$cli" "$image" "$arg"; done
docker run --rm --entrypoint /usr/local/bin/solend "$image" --version
identity=$(docker image inspect -f "{{.Config.User}} {{.Os}}/{{.Architecture}}" "$image")
[[ $identity == "65532:65532 $expected_platform" ]] || {
    echo "unexpected image identity: $identity (expected 65532:65532 $expected_platform)" >&2
    exit 1
}
size=$(docker image inspect -f "{{.Size}}" "$image")
(( size > 0 && size < 52428800 )) || { echo "image size out of range: $size bytes (expected 0 < size < 52428800)" >&2; exit 1; }
export SOLEN_CONTROL_TOKEN
SOLEN_CONTROL_TOKEN=$(openssl rand -hex 32)
root=$(mktemp -d)
cid=
backup_volume=
cleanup() {
    if [[ -n $cid ]]; then docker rm -f "$cid" >/dev/null; fi
    if [[ -n $backup_volume ]]; then docker volume rm "$backup_volume" >/dev/null; fi
    sudo rm -rf -- "$root"
}
trap cleanup EXIT
backup_volume=$(docker volume create "solen-backups-${root##*/}")
sudo install -d -m 0700 -o 65532 -g 65532 "$root/data"
awk -v enabled="$reminders" '
    /^\[/ { reminders = ($0 == "[tools.reminders]") }
    reminders && /^enabled = false$/ { $0 = "enabled = " enabled; changed++ }
    { print }
    END { if (changed != 1) exit 1 }
' deploy/config.solen.example.toml > "$root/fixture"
sudo install -m 0600 -o 65532 -g 65532 "$root/fixture" "$root/config.toml"
cid=$(docker run -d --memory 128m --read-only --pids-limit 128 --cap-drop ALL --security-opt no-new-privileges:true \
    --tmpfs /tmp:size=16m,noexec,nosuid -e SOLEN_CONTROL_TOKEN -p 127.0.0.1::18245 \
    -v "$root/data:/data" -v "$backup_volume:/backups" -v "$root/config.toml:/etc/solen/config.toml:ro" "$image")
port=$(docker port "$cid" 18245/tcp)
base=http://$port
curl -fsS --retry 15 --retry-delay 1 --retry-all-errors "$base/healthz" -o /dev/null
curl -fsS "$base/readyz" -o /dev/null
for probe in healthz readyz status; do docker exec "$cid" "$cli" status --probe "$probe" >/dev/null; done
# Inspect the local runner's Docker volume without adding a shell to the image.
backup_dir=$(docker volume inspect -f '{{.Mountpoint}}' "$backup_volume")
[[ $(sudo stat -c '%u:%g:%a' "$backup_dir") == 65532:65532:700 ]]
name="solen-backup-$(date +%s).db"
docker exec "$cid" solen backup --output "/backups/$name"
[[ $(sudo stat -c '%u:%g:%a' "$backup_dir/$name") == 65532:65532:600 ]]
docker cp "$cid:/backups/$name" "$root/$name"
python3 -B - "$root/$name" "$reminders" <<'PY'
from pathlib import Path
import sqlite3
import sys

with sqlite3.connect(Path(sys.argv[1]).as_uri() + '?mode=ro', uri=True) as db:
    if db.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
        raise SystemExit('invalid SQLite backup')
    # FTS5 virtual and shadow tables are not product tables.
    tables = {row[0] for row in db.execute("SELECT name FROM pragma_table_list WHERE schema='main' AND type='table'")}
    core = set('meta settings secrets model_providers conversations messages conversation_summaries '
               'memory_facts access_rules inbound_dedup token_budget_attempts assistant_message_ids'.split())
    if sys.argv[2] == 'true':
        core.add('scheduled_jobs')
    metadata = {'seaql_migrations', 'aster_forge_migrations'}
    product = {name for name in tables if not name.startswith('sqlite_')} - metadata
    if product != core:
        raise SystemExit(f'unexpected backup schema ({len(product)} product tables)')
PY
if docker exec "$cid" solen backup --output "/backups/$name" 2>"$root/exists"; then exit 1; fi
grep -q backup_target_exists "$root/exists"
sudo cmp "$root/$name" "$backup_dir/$name"
if docker exec "$cid" solen backup --output "/data/$name" 2>"$root/in-data"; then exit 1; fi
grep -q backup_target_in_data_dir "$root/in-data"
sudo test ! -e "$root/data/$name"
if docker exec "$cid" /bin/sh -c true 2>/dev/null; then exit 1; fi
[[ $(curl -sS -D "$root/headers" -o /dev/null -w "%{http_code}" "$base/web/assets/missing.js") == 404 ]]
grep -iq "^cache-control: no-store" "$root/headers"
python3 -B scripts/ci_smoke.py "${port##*:}" "$reminders" "$web" "${SOLEN_MANIFEST:-frontend/dist/assets-manifest.sha256}"
for path in api/v1/status api/v1/openapi.json metrics; do
    [[ $(curl -sS -o /dev/null -w "%{http_code}" "$base/$path") == 401 ]]
    printf "Authorization: Bearer %s\n" "$SOLEN_CONTROL_TOKEN" | curl -fsS -H @- "$base/$path" -o "$root/${path##*/}"
done
jq -e --argjson reminders "$reminders" '.service == "solend" and .ready and (.runtime.reminders_compiled == $reminders)' "$root/status"
jq -e '.openapi == "3.1.0"' "$root/openapi.json"
pid=$(docker inspect -f "{{.State.Pid}}" "$cid")
peak=0
for sample in 1 2 3; do
    sleep 1
    rss=$(awk '/^VmRSS:/ {print $2}' "/proc/$pid/status")
    (( rss > 0 && rss < 51200 )) || { echo "idle RSS sample $sample out of range: $rss KiB (expected 0 < RSS < 51200)" >&2; exit 1; }
    if (( rss > peak )); then peak=$rss; fi
done
docker cp "$cid:/usr/local/bin/solend" "$root/solend"
binary=$(stat -c %s "$root/solend")
echo "SOLEN_SMOKE features=$variant image_bytes=$size solend_bytes=$binary samples=$sample idle_peak_kib=$peak" | tee -a "$GITHUB_STEP_SUMMARY"
if [[ -n ${GITHUB_OUTPUT:-} ]]; then
    echo "${variant//-/_}=$size $binary $peak" >> "$GITHUB_OUTPUT"
fi
