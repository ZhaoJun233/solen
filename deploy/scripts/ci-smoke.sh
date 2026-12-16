#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_OS:-} == Linux ]] || exit 1
image=solen:ci-smoke
cli=/usr/local/bin/solen
for arg in --version --help; do docker run --rm --entrypoint "$cli" "$image" "$arg"; done
docker run --rm --entrypoint /usr/local/bin/solend "$image" --version
[[ $(docker image inspect -f "{{.Config.User}} {{.Os}}/{{.Architecture}}" "$image") == "65532:65532 linux/amd64" ]]
size=$(docker image inspect -f "{{.Size}}" "$image")
export SOLEN_CONTROL_TOKEN
SOLEN_CONTROL_TOKEN=$(openssl rand -hex 32)
root=$(mktemp -d)
cid=
cleanup() {
    if [[ -n $cid ]]; then docker rm -f "$cid" >/dev/null; fi
    sudo rm -rf -- "$root"
}
trap cleanup EXIT
sudo install -d -m 0700 -o 65532 -g 65532 "$root/data"
sudo install -m 0600 -o 65532 -g 65532 deploy/config.solen.example.toml "$root/config.toml"
cid=$(docker run -d --memory 128m --read-only --pids-limit 128 --cap-drop ALL --security-opt no-new-privileges:true \
    --tmpfs /tmp:size=16m,noexec,nosuid -e SOLEN_CONTROL_TOKEN -p 127.0.0.1::18245 \
    -v "$root/data:/data" -v "$root/config.toml:/etc/solen/config.toml:ro" "$image")
port=$(docker port "$cid" 18245/tcp)
base=http://$port
curl -fsS --retry 15 --retry-delay 1 --retry-all-errors "$base/healthz" -o /dev/null
curl -fsS "$base/readyz" -o /dev/null
for probe in healthz readyz status; do docker exec "$cid" "$cli" status --probe "$probe" >/dev/null; done
if docker exec "$cid" /bin/sh -c true 2>/dev/null; then exit 1; fi
[[ $(curl -sS -D "$root/headers" -o /dev/null -w "%{http_code}" "$base/web/assets/missing.js") == 404 ]]
grep -iq "^cache-control: no-store" "$root/headers"
for path in api/v1/status api/v1/openapi.json metrics; do
    [[ $(curl -sS -o /dev/null -w "%{http_code}" "$base/$path") == 401 ]]
    printf "Authorization: Bearer %s\n" "$SOLEN_CONTROL_TOKEN" | curl -fsS -H @- "$base/$path" -o "$root/${path##*/}"
done
jq -e --arg features "$1" '.service == "solend" and .ready and (.runtime.reminders_compiled == ($features == "default"))' "$root/status"
jq -e '.openapi == "3.1.0"' "$root/openapi.json"
pid=$(docker inspect -f "{{.State.Pid}}" "$cid")
peak=0
for sample in 1 2 3; do
    sleep 1
    rss=$(awk '/^VmRSS:/ {print $2}' "/proc/$pid/status")
    (( rss > 0 && rss < 51200 ))
    if (( rss > peak )); then peak=$rss; fi
done
echo "SOLEN_SMOKE features=$1 image_bytes=$size idle_peak_kib=$peak" | tee -a "$GITHUB_STEP_SUMMARY"
