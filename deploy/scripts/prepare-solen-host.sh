#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/common.sh"
[[ $# == 0 ]] || fail "Set SOLEN_WORK_DIR and SOLEN_UID_GID via environment"
uid_num=${identity%:*}
gid_num=${identity#*:}
[[ -d ${work%/*} && ! -L $work/staging ]] || fail "Invalid work parent or staging link"
if [[ $(id -u) == 0 ]]; then
    opts=(-o "$uid_num" -g "$gid_num")
elif [[ $(id -u):$(id -g) == "$identity" ]]; then
    opts=()
else
    fail 'Use sudo to run prepare-solen-host.sh or set SOLEN_UID_GID="$(id -u):$(id -g)"'
fi
for dir in "$work" "$work/staging"; do
    if [[ -e $dir ]]; then
        [[ -d $dir && $(stat -c %a "$dir") == 700 && $(stat -c %u:%g "$dir") == "$identity" ]] || fail "Refusing to change existing directory"
    else
        install -d -m 0700 "${opts[@]}" -- "$dir"
    fi
done
require_work
