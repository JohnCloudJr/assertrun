#!/usr/bin/env bash
set -euo pipefail
base="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONPATH="$base/src"
fixture="$(mktemp -d)"
trap 'rm -rf -- "$fixture"' EXIT
mkdir "$fixture/work"
printf 'fixture input\n' > "$fixture/work/input.txt"
python="$(command -v python3)"
"$python" -m assertrun record --root "$fixture/work" --manifest "$fixture/manifest.json" --input input.txt --output report.json --timeout 30 -- "$python" -c 'from pathlib import Path; Path("report.json").write_text("{\"fixture\":true}\n")' 2> "$fixture/capture-summary.json"
# Pin received directly from the recorder's capture summary (fixture only).
pin="$("$python" -c 'import json,sys; print(json.load(open(sys.argv[1]))["manifest_sha256"])' "$fixture/capture-summary.json")"
"$python" -m assertrun verify --root "$fixture/work" --manifest "$fixture/manifest.json" --expected-sha256 "$pin"
printf 'tampered\n' > "$fixture/work/report.json"
set +e
"$python" -m assertrun verify --root "$fixture/work" --manifest "$fixture/manifest.json" --expected-sha256 "$pin"
rc=$?
set -e
[[ "$rc" -eq 1 ]] || { printf 'TAMPER TEST FAILED (exit %s)\n' "$rc"; exit 1; }
printf 'FIXTURE_ACCEPTANCE: PASS\nTAMPER_REJECTION: PASS\n'
cd "$HOME"
