#!/usr/bin/env bash
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"
if [[ -f state/baseline && ${1:-} != --update ]]; then
    echo 'Baseline exists. Use --update after verifying deployment.' >&2; exit 2
fi
snapshot "$TMP/baseline" || { echo 'Snapshot failed' >&2; exit 2; }
[[ ! -s $TMP/git-issues ]] || { cut -f1 "$TMP/git-issues" >&2; echo "Baseline not registered: HEAD mismatch or missing files" >&2; exit 1; }
mv -- "$TMP/baseline" state/baseline
rm -f state/alert
printf 'Baseline registered: %s\n' "$TARGET_NAME"
