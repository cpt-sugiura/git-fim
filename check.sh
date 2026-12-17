#!/usr/bin/env bash
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"
if [[ ! -f state/baseline ]]; then
    message='Baseline missing'; code=2
elif [[ -L state/baseline || $(stat -c %s state/baseline) -gt $((MAX_TEMP_SIZE_MB * 1048576 / 4)) ]]; then
    message='Baseline invalid or exceeds size limit'; code=2
elif [[ $(head -n 1 state/baseline) != $'FORMAT\t3' ]]; then
    message='Baseline format changed: run init.sh --update after verification'; code=2
elif ! snapshot "$TMP/current"; then
    message='Scan failed: resource limit, timeout, unreadable target or Git error (see stderr)'; code=2
elif [[ ! -s $TMP/git-issues ]] && cmp -s state/baseline "$TMP/current"; then
    if [[ -f state/alert ]]; then
        if [[ $NOTIFY_RECOVERY == true ]]; then
            notify "[Git FIM] Recovered: $TARGET_NAME ($(hostname))" || exit 2
        fi
        rm -f state/alert
    fi
    exit 0
else
    rc=0
    (ulimit -f "$((MAX_TEMP_SIZE_MB * 1024 / 4))"; diff -u -- state/baseline "$TMP/current") > "$TMP/diff" || rc=$?
    if [[ $rc != 1 && $rc != 0 ]]; then message='Comparison failed'; code=2
    else
        # Do not transmit file contents or hashes.
        message=$(awk -F '\t' 'NR>2 && /^[+-]/ && n++<30 {print $1}' "$TMP/diff")
        message=$(printf '%s\n%s' "$message" "$(head -c 2500 "$TMP/git-issues")")
        code=1
    fi
fi
fingerprint=$(printf '%s\n' "$code" "$message" | sha256sum)
if [[ -f $TMP/diff ]]; then fingerprint=$( { tail -n +3 "$TMP/diff"; cat "$TMP/git-issues"; } | sha256sum); fi
fingerprint=${fingerprint%% *}
now=$(date +%s)
old=; last=0
if [[ -f state/alert ]]; then read -r old last < state/alert || true; fi
[[ $last =~ ^[0-9]{1,12}$ ]] || last=0
if [[ $old != "$fingerprint" ]] || (( now - last >= 10#$ALERT_INTERVAL )); then
    notify "[Git FIM] Alert: $TARGET_NAME ($(hostname))
$(date -Is)
${message:0:2500}" || { echo 'Slack delivery failed; retry next run' >&2; exit 2; }
    printf '%s %s\n' "$fingerprint" "$now" > "$TMP/alert"
    mv -- "$TMP/alert" state/alert
fi
printf '%s\n' "$message" >&2
exit "$code"
