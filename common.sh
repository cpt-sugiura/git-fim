#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export LC_ALL=C
export PATH=/usr/local/bin:/usr/bin:/bin
BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
cd "$BASE"
for cmd in git find sha256sum stat sort jq curl flock realpath readlink cmp diff date mktemp; do
    command -v "$cmd" >/dev/null || { echo "Missing dependency: $cmd" >&2; exit 2; }
done
TARGET_NAME= TARGET_DIR= SLACK_WEBHOOK_URL= EXCLUDE_PATHS= ALERT_INTERVAL=3600 NOTIFY_RECOVERY=true
while IFS= read -r line || [[ -n $line ]]; do
    line=${line%$'\r'}
    [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
    [[ $line =~ ^([A-Z_]+)=(.*)$ ]] || { echo 'Invalid .env line' >&2; exit 2; }
    key=${BASH_REMATCH[1]}; value=${BASH_REMATCH[2]}
    if [[ $value == \"*\" || $value == \'*\' ]]; then value=${value:1:${#value}-2}; fi
    case $key in TARGET_NAME|TARGET_DIR|SLACK_WEBHOOK_URL|EXCLUDE_PATHS|ALERT_INTERVAL|NOTIFY_RECOVERY) printf -v "$key" '%s' "$value";; *) echo "Unknown setting: $key" >&2; exit 2;; esac
done < "$BASE/.env"
[[ $TARGET_DIR == /* && $SLACK_WEBHOOK_URL =~ ^https://hooks\.slack(-gov)?\.com/services/[A-Za-z0-9/_-]+$ && $ALERT_INTERVAL =~ ^[0-9]{1,9}$ && $NOTIFY_RECOVERY =~ ^(true|false)$ ]] || { echo 'Invalid configuration' >&2; exit 2; }
TARGET_DIR=$(realpath -m -- "$TARGET_DIR")
[[ $BASE != "$TARGET_DIR" && $BASE != "$TARGET_DIR/"* && $TARGET_DIR != / ]] || { echo 'Monitor must be outside target' >&2; exit 2; }
TARGET_NAME=${TARGET_NAME:-$TARGET_DIR}
mkdir -p state
exec 9>state/lock
flock -n 9 || { echo 'Monitor busy' >&2; exit 3; }
TMP=$(mktemp -d "$BASE/state/tmp.XXXXXXXX")
trap 'rm -rf -- "$TMP"' EXIT
notify() {
    local payload
    payload=$(jq -n --arg text "$1" '{text:$text,mrkdwn:false,unfurl_links:false,unfurl_media:false}') || return 1
    printf 'url = "%s"\n' "$SLACK_WEBHOOK_URL" | curl --config - --silent --fail --max-time 20 --header 'Content-Type: application/json' --data-binary "$payload" >/dev/null
}
snapshot() {
    local out=$1 root head p rel meta hash kind x entry mode type oid actual
    local -a excludes prune
    local -A tracked=()
    root=$(git -C "$TARGET_DIR" rev-parse --show-toplevel) || return 1
    [[ $root == "$TARGET_DIR" ]] || return 1
    head=$(git -C "$TARGET_DIR" rev-parse --verify HEAD) || return 1
    printf 'FORMAT\t2\nCONFIG\t%s\n' "$(printf '%s\n' "$TARGET_DIR" "$EXCLUDE_PATHS" | sha256sum)" > "$out" || return 1
    : > "$TMP/git-issues"
    IFS=, read -ra excludes <<< "$EXCLUDE_PATHS"
    prune=(-path './.git')
    for x in "${excludes[@]}"; do
        [[ -n $x && $x != /* && $x != . && $x != .. && $x != ../* && $x != */../* && $x != *[\*\?\[]* ]] || return 1
        prune+=(-o -path "./${x%/}")
    done
    git -C "$TARGET_DIR" ls-tree -rz "$head" > "$TMP/tree" || return 1
    while IFS= read -r -d '' entry; do
        rel=${entry#*$'\t'}
        read -r mode type oid <<< "${entry%%$'\t'*}"
        for x in "${excludes[@]}"; do
            x=${x%/}
            [[ $rel == "$x" || $rel == "$x/"* ]] && continue 2
        done
        tracked["$rel"]=1
        p="$TARGET_DIR/$rel"
        actual=missing
        if [[ $mode == 160000 ]]; then
            printf 'Unsupported submodule: %q\n' "$rel" >&2; return 1
        elif [[ -L $p ]]; then
            hash=$(readlink -z -- "$p" | head -c -1 | git -C "$TARGET_DIR" hash-object --stdin) || return 1
            actual="120000:$hash"
        elif [[ -f $p ]]; then
            hash=$(git -C "$TARGET_DIR" hash-object --no-filters -- "$p") || return 1
            meta=$(stat -c '%a' -- "$p") || return 1
            kind=100644
            if (( 8#$meta & 0100 )); then kind=100755; fi
            actual="$kind:$hash"
        elif [[ -e $p ]]; then actual=wrong-type
        fi
        if [[ $actual != "$mode:$oid" ]]; then
            printf 'HEAD mismatch: %q\t%s\n' "$rel" "$actual" >> "$TMP/git-issues" || return 1
        fi
    done < "$TMP/tree"
    (cd "$TARGET_DIR" && find . \( "${prune[@]}" \) -prune -o -mindepth 1 -print0) > "$TMP/paths" || return 1
    sort -z "$TMP/paths" > "$TMP/sorted" || return 1
    while IFS= read -r -d '' p; do
        rel=${p#./}; p="$TARGET_DIR/$rel"
        [[ ${tracked["$rel"]+yes} ]] && continue
        meta=$(stat -c '%a:%u:%g' -- "$p") || return 1
        if [[ -L $p ]]; then
            kind=L; hash=$(readlink -z -- "$p" | sha256sum) || return 1
        elif [[ -f $p ]]; then
            kind=F; hash=$(sha256sum < "$p") || return 1
        elif [[ -d $p ]]; then continue
        else kind=S; hash=$(stat -c '%F:%t:%T' -- "$p") || return 1
        fi
        printf '%q\t%s\t%s\t%s\n' "$rel" "$kind" "$meta" "${hash%% *}" >> "$out" || return 1
    done < "$TMP/sorted"
    [[ $(git -C "$TARGET_DIR" rev-parse --verify HEAD) == "$head" ]] || return 1
}
