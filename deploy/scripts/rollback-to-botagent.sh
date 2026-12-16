#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/common.sh"
require_work
[[ $# == 0 || ( $# == 1 && $1 == --auto ) ]] || fail "Unexpected rollback arguments"
if [[ $# == 0 ]]; then
    exec 9<"$work"
    flock -n 9 || fail "Deployment in progress"
else
    flock -n 9 || fail "Missing inherited deployment lock"
fi
[[ -f $state && ! -L $state ]] || fail "Missing rollback state"
exec 8<"$state"
[[ $(stat -Lc %a:%u:%h /dev/fd/8) == "600:$(id -u):1" ]] || fail "Unsafe rollback state permissions"
# Exact ordered records reject missing, extra and duplicate keys. Bash read skips NUL;
# comparing the byte count also rejects those and unterminated trailing records.
read_key() {
    local line
    IFS= read -r line <&8 || fail "Truncated rollback state"
    [[ $line == "$1="* ]] || fail "Unexpected rollback key"
    bytes=$((bytes+${#line}+1))
    value=${line#*=}
}
bytes=0
read_key LEGACY_APP_CONTAINER
app=$value
container_name "$app"
read_key LEGACY_CONTAINER_ID
old_id=$value
[[ $old_id =~ ^[a-f0-9]{64}$ ]] || fail "Invalid legacy identity"
read_key LEGACY_IMAGE_ID
image=$value
[[ $image =~ ^sha256:[a-f0-9]{64}$ ]] || fail "Invalid legacy image"
read_key LEGACY_DB
db=$value
[[ $db == "$(absolute "$db")" && $db != "$work/"* ]] || fail "Invalid legacy database path"
read_key LEGACY_SHA256_FROZEN
frozen=$value
[[ $frozen =~ ^[a-f0-9]{64}$ ]] || fail "Invalid frozen hash"
read_key LEGACY_HEALTH_PORT
health=$value
port "$health"
read_key SOLEN_RELEASE
release=$value
[[ $release =~ ^solen-data-[0-9]+-[0-9]+$ ]] || fail "Invalid release"
read_key SOLEN_CONTAINER_ID
cid=$value
[[ $cid =~ ^[a-f0-9]{64}$ && $cid != "$old_id" && $(stat -Lc %s /dev/fd/8) == "$bytes" ]] || fail "Invalid release or extra data"
restore_legacy "$app" "$old_id" "$image" "$db" "$frozen" "$health" "$release" "$cid"
