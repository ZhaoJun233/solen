#!/usr/bin/env bash
set -euo pipefail
umask 077
export LC_ALL=C
fail() { echo "$1" >&2; exit 1; }
container_name() {
    [[ $1 =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]+$ && ${1,,} != *napcat* && ${1,,} != solen && ${1,,} != solen-shadow ]] || fail "Unsafe legacy container name"
}
absolute() {
    local path
    path=$(realpath -m -- "$1") || fail "Invalid path"
    [[ $path =~ ^/[a-zA-Z0-9_./-]+$ && $path == "$(realpath -ms -- "$1")" && $path != / ]] || fail "Use a plain path without links"
    echo "$path"
}
port() { [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && (( $1 <= 65535 )) || fail "Invalid port"; }
work=$(absolute "${SOLEN_WORK_DIR:-./solen-work}")
legacy=$(absolute "${LEGACY_DB:-./data/botagent.db}")
old_dir=${legacy%/*}
[[ -n $old_dir && $work != "$old_dir" && $work != "$old_dir/"* && $legacy != "$work/"* && $work != "$PWD/data" && $work != "$PWD/data/"* ]] || fail "Keep work and legacy data separate"
state=$work/deploy-rollback-state.env
grace=${SOLEN_GRACE_SECONDS:-30}
[[ $grace =~ ^[1-9][0-9]{0,2}$ ]] || fail "Invalid grace period"
identity=${SOLEN_UID_GID:-65532:65532}
[[ $identity =~ ^[1-9][0-9]{0,8}:[1-9][0-9]{0,8}$ ]] || fail "Expected non-root UID:GID"
if [[ -n ${LEGACY_APP_CONTAINER:-} ]]; then container_name "$LEGACY_APP_CONTAINER"; fi
require_work() {
    [[ -d $work && $(stat -c %a -- "$work") == 700 && $(stat -c %u:%g -- "$work") == "$identity" ]] || fail "Run prepare-solen-host.sh first"
}
hash_db() {
    local digest
    [[ -f $1 && ! -L $1 ]] || fail "Missing regular database"
    digest=$(sha256sum -- "$1") || fail "Cannot hash database"
    digest=${digest%% *}
    [[ $digest =~ ^[a-f0-9]{64}$ ]] || fail "Invalid digest"
    echo "$digest"
}
quiet_db() {
    local side
    for side in "$1-wal" "$1-journal"; do
        [[ ! -L $side && ( ! -e $side || ( -f $side && ! -s $side ) ) ]] || fail "Active journal or WAL"
    done
    [[ ! -e $1-shm && ! -L $1-shm ]] || fail "Active shared memory"
}
# Name and release are independent selectors: neither may hide a renamed writer.
destination_matches() {
    local release=$1 expected=$2 named tagged
    named=$(docker ps -aq --no-trunc --filter 'name=^/solen$') || return 1
    tagged=$(docker ps -aq --no-trunc --filter "label=solen.release=$release") || return 1
    [[ $named == "$expected" && $tagged == "$expected" ]]
}
require_destination() {
    destination_matches "$@" || fail "Destination identity changed; manual recovery required"
}
legacy_matches() {
    local app=$1 old_id=$2 image=$3 status=$4 current named
    current=$(docker inspect --type container -f "{{.Name}} {{.Image}} {{.State.Status}}" "$old_id") || return 1
    named=$(docker inspect --type container -f "{{.Id}}" "$app") || return 1
    [[ $current == "/$app $image $status" && $named == "$old_id" ]]
}
require_legacy() {
    legacy_matches "$@" || fail "Legacy identity or state changed; manual recovery required"
}
destination_stopped() {
    local release=$1 cid=$2 status
    destination_matches "$release" "$cid" || return 1
    [[ -n $cid ]] || return 0
    status=$(docker inspect --type container -f "{{.State.Status}}" "$cid") || return 1
    [[ $status == exited || $status == created ]]
}
# The deployment lock does not serialize external restarts. Even successful
# compensation invalidates the probe and must never turn a conflict into success.
require_single_writer() {
    local app=$1 old_id=$2 image=$3 release=$4 cid=$5 running=false
    if legacy_matches "$app" "$old_id" "$image" running; then running=true; fi
    if destination_stopped "$release" "$cid"; then
        [[ $running == true ]] || fail "Legacy identity or state changed; manual recovery required"
        return 0
    fi
    if [[ -n $cid ]] && destination_matches "$release" "$cid"; then
        docker stop "$cid" >/dev/null || echo "Destination stop failed; checking state" >&2
        if legacy_matches "$app" "$old_id" "$image" running && destination_stopped "$release" "$cid"; then
            fail "Destination conflict isolated; manual recovery required"
        fi
    fi
    # Never stop an ambiguous destination. Fence the verified legacy writer instead.
    if legacy_matches "$app" "$old_id" "$image" running; then
        docker stop "$old_id" >/dev/null || echo "Legacy stop failed; checking state" >&2
        require_legacy "$app" "$old_id" "$image" exited
        fail "Destination uncertain; legacy stopped; manual recovery required"
    fi
    fail "Cannot verify a single writer; manual recovery required"
}
require_frozen() {
    quiet_db "$1"
    [[ $(hash_db "$1") == "$2" ]] || fail "Frozen database changed; manual recovery required"
}
# Stop only the pinned release, even if the old writer has already restarted.
restore_legacy() {
    local app=$1 old_id=$2 image=$3 db=$4 frozen=$5 health=$6 release=$7 cid=$8 status
    require_destination "$release" "$cid"
    if [[ -n $cid ]]; then
        [[ -n $frozen && $cid =~ ^[a-f0-9]{64}$ && $cid != "$old_id" ]] || fail "Unexpected destination"
        status=$(docker inspect --type container -f "{{.State.Status}}" "$cid")
        case $status in
            created|exited) ;;
            *) docker stop "$cid" >/dev/null ;;
        esac
    fi
    if [[ -z $frozen && $(docker inspect --type container -f "{{.State.Status}}" "$old_id") == running ]]; then
        require_legacy "$app" "$old_id" "$image" running
        wait_legacy "$health" "$app" "$old_id" "$image" "$release" "$cid"
        return
    fi
    if [[ -n $frozen ]]; then require_frozen "$db" "$frozen"; fi
    require_legacy "$app" "$old_id" "$image" exited
    destination_stopped "$release" "$cid" || fail "Destination not confirmed stopped; manual recovery required"
    if ! docker start "$old_id" >/dev/null; then
        # A failed start may already have taken effect.
        require_single_writer "$app" "$old_id" "$image" "$release" "$cid"
        fail "Legacy start failed; manual recovery required"
    fi
    wait_legacy "$health" "$app" "$old_id" "$image" "$release" "$cid"
    echo "Legacy service healthy; Solen release retained"
}
wait_legacy() {
    local health=$1 deadline=$((SECONDS+grace)) code
    shift
    while :; do
        require_single_writer "$@"
        code=$(curl -q --noproxy "*" -s --max-time 2 -o /dev/null -w "%{http_code}" "http://127.0.0.1:$health/healthz") || code=
        require_single_writer "$@"
        if [[ $code == 200 ]]; then return 0; fi
        (( SECONDS < deadline )) || fail "HTTP probe timed out"
        sleep 1
    done
}
