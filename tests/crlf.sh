#!/usr/bin/env bash
set -euo pipefail
base=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/repo"
cd "$tmp/repo"
git init -q
printf '*.csv text eol=crlf\n*.bin -text\n' > .gitattributes
python3 - <<'PY'
from pathlib import Path
Path('日本語.csv').write_bytes(b'a'*262143+b'\nend\n')
Path('raw.bin').write_bytes(b'a\n')
PY
git add .
git -c user.name=Test -c user.email=test@example.invalid commit -qm initial
rm 日本語.csv
git checkout -- 日本語.csv
scan() { LC_ALL=C /usr/bin/python3 "$base/scan.py" "$tmp/repo" "$tmp/baseline" "$tmp/issues" '' 1000 10485760 10485760 67108864 0 134217728; }
scan
[[ ! -s $tmp/issues ]]
printf 'changed\r\n' > 日本語.csv
printf 'a\r\n' > raw.bin
scan
grep -F 'HEAD mismatch: "日本語.csv"' "$tmp/issues"
grep -F 'HEAD mismatch: "raw.bin"' "$tmp/issues"
echo 'CRLF test passed'
