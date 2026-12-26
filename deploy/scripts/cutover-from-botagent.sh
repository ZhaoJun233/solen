#!/usr/bin/env bash
set -euo pipefail
here=$(dirname "$0")
. "$here/common.sh"
require_work
[[ ${1:-} == --stage ]] || fail "Specify --stage shadow-dryrun or cutover"
stage=${2:-}
image=${SOLEN_IMAGE:-solen:local}
[[ $image =~ ^[a-zA-Z0-9][a-zA-Z0-9_./:@-]*$ ]] || fail "Invalid image"
token=${SOLEN_CONTROL_TOKEN:-}
[[ $token =~ ^[[:graph:]]+$ ]] && (( ${#token} >= 16 && ${#token} <= 1024 )) || fail "Export a fresh SOLEN_CONTROL_TOKEN"
health=${LEGACY_HEALTH_PORT:-18245}
port "$health"
stamp=$(date +%s)-$$
case $stage in
    shadow-dryrun)
        [[ $# == 4 && $3 == --snapshot-db ]] || fail "Supply --snapshot-db offline copy"
        db=$(absolute "$4")
        [[ ! $db -ef $legacy && $db != "$old_dir/"* && $db != "$work/"* ]] || fail "Use an isolated offline snapshot"
        release=shadow-$stamp
        name=solen-shadow
        network=none
        listen=18246
        ;;
    cutover)
        [[ $# == 2 ]] || fail "Unexpected cutover arguments"
        app=${LEGACY_APP_CONTAINER:?Set LEGACY_APP_CONTAINER}
        container_name "$app"
        db=$legacy
        release=solen-data-$stamp
        name=solen
        network=${SOLEN_DOCKER_NETWORK:-botagent}
        listen=${SOLEN_PORT:-18245}
        port "$listen"
        [[ ! -e $state && ! -L $state && ! -e $state.pending && ! -L $state.pending ]] || fail "Archive prior rollback state first"
        [[ -n ${LEGACY_ENV:-} ]] || fail "Set LEGACY_ENV with OneBot configuration"
        ;;
    *) fail "Unknown stage" ;;
esac
out=$work/staging/$release
[[ -f $db && ! -e $out && ! -L $out ]] || fail "Invalid source or occupied target"
exec 9<"$work"
flock -n 9 || fail "Deployment in progress"
[[ -d $work/staging && ! -L $work/staging && $(stat -c %a "$work/staging") == 700 ]] || fail "Invalid staging directory"
if [[ $stage == cutover ]]; then [[ ! -e $state && ! -L $state && ! -e $state.pending && ! -L $state.pending ]] || fail "Prior state present"; fi
base=(--pull never --user "$identity" --read-only --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 128)
mounts=(-v "${db%/*}:/legacy:ro" -v "$work/staging:/solen-work")
args=(--source-db "/legacy/${db##*/}" --output-dir "/solen-work/$release" --apply --format json)
if [[ -n ${LEGACY_ENV:-} ]]; then
    env_file=$(absolute "$LEGACY_ENV")
    [[ -f $env_file && $env_file != "$work/"* ]] || fail "Expected a readable legacy env file"
    mounts+=(-v "$env_file:/legacy.env:ro")
    args+=(--source-env /legacy.env)
fi
occupied=$(docker ps -aq --filter "name=^/$name$")
[[ -z $occupied ]] || fail "Destination name in use"
docker image inspect "$image" >/dev/null
phase=idle
cid=
cleanup() {
    local rc=$?
    trap - EXIT
    if [[ $stage == shadow-dryrun && -n $cid ]]; then
        docker rm -f "$cid" >/dev/null
    elif [[ $phase == published ]]; then
        bash "$here/rollback-to-botagent.sh" --auto || fail "Automatic rollback failed; inspect frozen state"
    elif [[ $phase == stopping ]]; then
        # The stop or either state rename can fail after taking effect. Use the
        # locked in-memory record, never depend on another rename for recovery.
        restore_legacy "$app" "$old_id" "$old_image" "$db" "$frozen" "$health" "$release" "$cid"
    fi
    exit "$rc"
}
trap cleanup EXIT
trap "exit 1" INT TERM HUP
if [[ $stage == cutover ]]; then
    old_id=$(docker inspect --type container -f "{{.Id}}" "$app")
    [[ $old_id =~ ^[a-f0-9]{64}$ ]] || fail "Invalid legacy identity"
    old_image=$(docker inspect --type container -f "{{.Image}}" "$app")
    [[ $old_image =~ ^sha256:[a-f0-9]{64}$ && $(docker inspect --type container -f "{{.Name}} {{.State.Status}}" "$app") == "/$app running" ]] || fail "Expected running legacy container"
    frozen=
    phase=stopping
    require_legacy "$app" "$old_id" "$old_image" running
    docker stop "$old_id" >/dev/null
    require_legacy "$app" "$old_id" "$old_image" exited
fi
quiet_db "$db"
frozen=$(hash_db "$db")
if [[ $stage == cutover ]]; then
    pending=$state.pending
    [[ ! -e $pending && ! -L $pending ]] || fail "Pending rollback state"
    tmp=$state.tmp.$$
    ( set -C; printf "%s\n" "LEGACY_APP_CONTAINER=$app" "LEGACY_CONTAINER_ID=$old_id" "LEGACY_IMAGE_ID=$old_image" "LEGACY_DB=$db" \
        "LEGACY_SHA256_FROZEN=$frozen" "LEGACY_HEALTH_PORT=$health" "SOLEN_RELEASE=$release" >"$tmp" )
    chmod 600 "$tmp"
    mv -nT "$tmp" "$pending"
    [[ ! -e $tmp ]] || fail "State already exists"
    require_legacy "$app" "$old_id" "$old_image" exited
fi
docker run --rm "${base[@]}" --network none --tmpfs /tmp:noexec,nosuid "${mounts[@]}" \
    --entrypoint /usr/local/bin/solen "$image" migrate-from-botagent "${args[@]}" >/dev/null
quiet_db "$db"
[[ $(hash_db "$db") == "$frozen" ]] || fail "Source changed"
if [[ $stage == cutover ]]; then
    require_legacy "$app" "$old_id" "$old_image" exited
    require_destination "$release" ""
fi
config=$out/config.toml
[[ -d $out/data && ! -L $out/data && -f $config && ! -L $config && ! -L $out ]] || fail "Invalid release"
options=()
if [[ $stage == shadow-dryrun ]]; then
    config=$out/shadow.toml
    # Never connect to production gateways or run scheduled deliveries in shadow.
    ( set -C; awk '/^\[/ {off=($0=="[channels.onebot_v11]" || $0=="[tools.reminders]" || $0=="[[tools.mcp_servers]]")} off && /^enabled = / {$0="enabled = false"} {print}' "$out/config.toml" >"$config" )
    grep -Fxq "[channels.onebot_v11]" "$config" || fail "Missing OneBot section"
    if [[ $(id -u) == 0 ]]; then chown "$identity" "$config"; fi
else
    awk '/^\[/ {channel=($0=="[channels.onebot_v11]")} channel && /^enabled = true$/ {found=1} END {exit !found}' "$config" || fail "OneBot must be enabled by migration"
    options+=(--restart unless-stopped -p "127.0.0.1:$listen:$listen" -e ONEBOT_ACCESS_TOKEN -e BOTAGENT_API_KEY -e OPENAI_API_KEY)
fi
launch=(run -d)
if [[ $stage == cutover ]]; then launch=(create); fi
cid=$(docker "${launch[@]}" "${base[@]}" --memory 128m --tmpfs /tmp:size=16m,noexec,nosuid --name "$name" \
    --label "solen.release=$release" --network "$network" -e SOLEN_CONTROL_TOKEN -e "SOLEN_PORT=$listen" \
    -v "$out/data:/data" -v "$config:/etc/solen/config.toml:ro" "${options[@]}" "$image")
[[ $cid =~ ^[a-f0-9]{64}$ ]] || fail "Invalid destination ID"
if [[ $stage == cutover ]]; then
    [[ $cid != "$old_id" ]] || fail "Destination ID collision"
    require_destination "$release" "$cid"
    require_legacy "$app" "$old_id" "$old_image" exited
    # A created container cannot serve before its immutable ID is published.
    printf '%s\n' "SOLEN_CONTAINER_ID=$cid" >>"$pending"
    mv -nT "$pending" "$state"
    [[ ! -e $pending ]] || fail "State already exists"
    phase=published
    require_frozen "$db" "$frozen"
    require_destination "$release" "$cid"
    require_legacy "$app" "$old_id" "$old_image" exited
    docker start "$cid" >/dev/null
fi
deadline=$((SECONDS+grace))
for probe in healthz readyz status; do
    until docker exec "$cid" /usr/local/bin/solen status --probe "$probe" --timeout-ms 1000 >/dev/null 2>&1; do
        (( SECONDS < deadline )) || fail "Solen probe failed: $probe"
        sleep 1
    done
done
rss=$(docker top "$cid" -eo rss,comm | awk '$2=="solend" {print $1}')
[[ $rss =~ ^[1-9][0-9]*$ ]] && (( rss < 51200 )) || fail "RSS missing or excessive"
if [[ $stage == cutover ]]; then
    require_frozen "$db" "$frozen"
    require_destination "$release" "$cid"
    [[ $(docker inspect --type container -f "{{.State.Status}}" "$cid") == running ]] || fail "Destination no longer running"
    require_legacy "$app" "$old_id" "$old_image" exited
fi
phase='done'
echo "$release healthy: $rss KiB RSS"
