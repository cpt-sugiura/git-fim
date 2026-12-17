#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export LC_ALL=C
export PATH=/usr/local/bin:/usr/bin:/bin
BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
cd "$BASE"
for cmd in git python3 sha256sum jq curl flock realpath cmp diff date mktemp timeout nice ionice df stat awk head; do
    command -v "$cmd" >/dev/null || { echo "Missing dependency: $cmd" >&2; exit 2; }
done
TARGET_NAME= TARGET_DIR= SLACK_WEBHOOK_URL= EXCLUDE_PATHS= ALERT_INTERVAL=3600 NOTIFY_RECOVERY=true
MAX_RUNTIME_SECONDS=240 MAX_MEMORY_MB=128 MAX_TEMP_SIZE_MB=64 MIN_FREE_DISK_MB=500 MAX_FILES=100000 MAX_TOTAL_READ_MB=2048 MAX_FILE_SIZE_MB=256
while IFS= read -r line || [[ -n $line ]]; do
    line=${line%$'\r'}
    [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
    [[ $line =~ ^([A-Z_]+)=(.*)$ ]] || { echo 'Invalid .env line' >&2; exit 2; }
    key=${BASH_REMATCH[1]}; value=${BASH_REMATCH[2]}
    if [[ $value == \"*\" || $value == \'*\' ]]; then value=${value:1:${#value}-2}; fi
    case $key in TARGET_NAME|TARGET_DIR|SLACK_WEBHOOK_URL|EXCLUDE_PATHS|ALERT_INTERVAL|NOTIFY_RECOVERY|MAX_RUNTIME_SECONDS|MAX_MEMORY_MB|MAX_TEMP_SIZE_MB|MIN_FREE_DISK_MB|MAX_FILES|MAX_TOTAL_READ_MB|MAX_FILE_SIZE_MB) printf -v "$key" '%s' "$value";; *) echo "Unknown setting: $key" >&2; exit 2;; esac
done < "$BASE/.env"
[[ $TARGET_DIR == /* && $SLACK_WEBHOOK_URL =~ ^https://hooks\.slack(-gov)?\.com/services/[A-Za-z0-9/_-]+$ && $ALERT_INTERVAL =~ ^[0-9]{1,9}$ && $NOTIFY_RECOVERY =~ ^(true|false)$ ]] || { echo 'Invalid configuration' >&2; exit 2; }
TARGET_DIR=$(realpath -m -- "$TARGET_DIR")
[[ $BASE != "$TARGET_DIR" && $BASE != "$TARGET_DIR/"* && $TARGET_DIR != / ]] || { echo 'Monitor must be outside target' >&2; exit 2; }
TARGET_NAME=${TARGET_NAME:-$TARGET_DIR}
for key in MAX_RUNTIME_SECONDS MAX_MEMORY_MB MAX_TEMP_SIZE_MB MIN_FREE_DISK_MB MAX_FILES MAX_TOTAL_READ_MB MAX_FILE_SIZE_MB; do
    value=${!key}
    [[ $value =~ ^[1-9][0-9]{0,6}$ ]] || { echo "Invalid limit: $key" >&2; exit 2; }
done
[[ ! -L state ]] || exit 2
mkdir -p state
[[ ! -L state/lock ]] || exit 2
exec 9>state/lock
flock -n 9 || { echo 'Monitor busy' >&2; exit 3; }
# Clean only our own temporary directories, while holding the lock.
for stale in "$BASE"/state/tmp.????????; do
    [[ -d $stale && ! -L $stale && -O $stale ]] || continue
    rm -rf --one-file-system -- "$stale"
done
TMP=$(mktemp -d "$BASE/state/tmp.XXXXXXXX")
trap 'rm -rf -- "$TMP"' EXIT
notify() {
    local payload
    payload=$(jq -n --arg text "$1" '{text:$text,mrkdwn:false,unfurl_links:false,unfurl_media:false}') || return 1
    printf 'url = "%s"\n' "$SLACK_WEBHOOK_URL" | curl --disable --config - --silent --fail --max-time 20 --header 'Content-Type: application/json' --data-binary "$payload" >/dev/null
}
snapshot() {
    local out=$1 x
    local -a excludes
    IFS=, read -ra excludes <<< "$EXCLUDE_PATHS"
    for x in "${excludes[@]}"; do
        [[ -n $x && $x != /* && $x != . && $x != .. && $x != ../* && $x != */../* && $x != *[\*\?\[]* ]] || { printf 'Invalid EXCLUDE_PATHS entry: %q\n' "$x" >&2; return 1; }
    done
    [[ $(df -Pk "$BASE/state" | awk 'END {print $4}') -ge $((MIN_FREE_DISK_MB * 1024)) ]] || { echo "Insufficient free disk space (minimum ${MIN_FREE_DISK_MB} MiB)" >&2; return 1; }
    local rc=0
    timeout -k 5 "$MAX_RUNTIME_SECONDS" nice -n 19 ionice -c 3 python3 "$BASE/scan.py" "$TARGET_DIR" "$out" "$TMP/git-issues" "$EXCLUDE_PATHS" "$MAX_FILES" "$((MAX_TOTAL_READ_MB * 1048576))" "$((MAX_FILE_SIZE_MB * 1048576))" "$((MAX_TEMP_SIZE_MB * 1048576))" "$((MIN_FREE_DISK_MB * 1048576))" "$((MAX_MEMORY_MB * 1048576))" || rc=$?
    if (( rc != 0 )); then
        case $rc in
            124) echo "Scan timed out after ${MAX_RUNTIME_SECONDS}s" >&2;;
            137) echo 'Scan killed (SIGKILL; timeout or external termination possible)' >&2;;
            *) echo "Scanner exited with status $rc" >&2;;
        esac
    fi
    return "$rc"
}
