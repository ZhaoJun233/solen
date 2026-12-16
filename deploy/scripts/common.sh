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
# Call only while holding the deployment lock. A missing label match alone is
# not evidence that the destination is idle.
restore_legacy() {
    local app=$1 old_id=$2 image=$3 db=$4 frozen=$5 health=$6 release=$7
    local named tagged current
    current=$(docker inspect --type container -f "{{.Name}} {{.Image}} {{.State.Status}}" "$app")
    [[ $(docker inspect --type container -f "{{.Id}}" "$app") == "$old_id" ]] || fail "Legacy container replaced"
    if [[ -z $frozen && $current == "/$app $image running" ]]; then
        wait_http "$health" healthz
        return
    fi
    [[ $current == "/$app $image exited" ]] || fail "Legacy identity or state changed"
    named=$(docker ps -aq --no-trunc --filter 'name=^/solen$')
    tagged=$(docker ps -aq --no-trunc --filter 'name=^/solen$' --filter "label=solen.release=$release")
    [[ $named == "$tagged" ]] || fail "Destination identity changed; manual recovery required"
    if [[ -n $named ]]; then
        [[ -n $frozen && $named =~ ^[a-f0-9]{64}$ ]] || fail "Unexpected destination"
        docker stop "$named" >/dev/null
        [[ $(docker inspect --type container -f "{{.State.Status}}" "$named") == exited ]] || fail "Destination not stopped"
    fi
    if [[ -n $frozen ]]; then
        quiet_db "$db"
        [[ $(hash_db "$db") == "$frozen" ]] || fail "Frozen database changed; manual recovery required"
    fi
    named=$(docker ps -q --no-trunc --filter 'name=^/solen$')
    [[ -z $named ]] || fail "Destination still running"
    [[ $(docker inspect --type container -f "{{.Id}}" "$app") == "$old_id" ]] || fail "Legacy container replaced"
    docker start "$app" >/dev/null
    wait_http "$health" healthz
    echo "Legacy service healthy; Solen release retained"
}
wait_http() {
    local deadline=$((SECONDS+grace))
    while :; do
        if [[ $(curl -q --noproxy "*" -s --max-time 2 -o /dev/null -w "%{http_code}" "http://127.0.0.1:$1/$2") == 200 ]]; then return; fi
        (( SECONDS < deadline )) || fail "HTTP probe timed out"
        sleep 1
    done
}
