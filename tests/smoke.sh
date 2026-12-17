#!/usr/bin/env bash
set -euo pipefail
base=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/monitor" "$tmp/target"
cp "$base"/*.sh "$base/scan.py" "$tmp/monitor/"
git -C "$tmp/target" init -q
printf 'original\n' > "$tmp/target/app.php"
git -C "$tmp/target" add .
git -C "$tmp/target" -c user.name=Test -c user.email=test@example.invalid commit -qm initial
cat > "$tmp/monitor/.env" <<ENV
TARGET_DIR="$tmp/target"
SLACK_WEBHOOK_URL="https://hooks.slack.com/services/TEST/TEST/TEST"
EXCLUDE_PATHS="logs"
ENV
cd "$tmp/monitor"
./init.sh
./check.sh
mkdir "$tmp/target/logs"
./check.sh
# Mock Slack transport; never send external HTTP.
curl() { cat >/dev/null; }
export -f curl
expect_alert() {
    local rc=0
    ./check.sh || rc=$?
    [[ $rc == 1 ]]
}
printf 'changed\n' > "$tmp/target/app.php"
expect_alert
printf 'original\n' > "$tmp/target/app.php"
./check.sh
printf 'new\n' > "$tmp/target/app.php"
mkdir "$tmp/target/newdir"
printf 'new\n' > "$tmp/target/newdir/new.php"
git -C "$tmp/target" add .
git -C "$tmp/target" -c user.name=Test -c user.email=test@example.invalid commit -qm upgrade
./check.sh
git -C "$tmp/target" checkout -q HEAD~1
./check.sh
git -C "$tmp/target" checkout -q -
./check.sh
printf 'extra\n' > "$tmp/target/extra.php"
expect_alert
rm "$tmp/target/extra.php"
./check.sh
rm "$tmp/target/app.php"
expect_alert
git -C "$tmp/target" checkout -- app.php
./check.sh
git -C "$tmp/target" update-index --assume-unchanged app.php
printf 'hidden change\n' > "$tmp/target/app.php"
expect_alert
git -C "$tmp/target" update-index --no-assume-unchanged app.php
git -C "$tmp/target" checkout -- app.php
./check.sh
printf 'MAX_FILES=1\n' >> .env
rc=0
./check.sh || rc=$?
[[ $rc == 2 ]]
sed -i '$d' .env
printf 'MAX_FILE_SIZE_MB=1\n' >> .env
truncate -s 2M "$tmp/target/large.bin"
rc=0
./check.sh || rc=$?
[[ $rc == 2 ]]
rm "$tmp/target/large.bin"
sed -i '$d' .env
./check.sh
echo 'Smoke test passed' 
