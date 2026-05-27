#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

export GITHUB_ACTION_PATH="$repo_root"
export RUNNER_TEMP="$tmpdir/runner temp"
mkdir -p "$RUNNER_TEMP"
export GITHUB_PATH="$tmpdir/github-path"
: > "$GITHUB_PATH"
export GITHUB_OUTPUT="$tmpdir/github-output"
: > "$GITHUB_OUTPUT"
export GITHUB_STEP_SUMMARY="$tmpdir/github-step-summary.md"
: > "$GITHUB_STEP_SUMMARY"

export INPUT_INSTALL_MODE="source"
export INPUT_VERSION="latest"

bash "$repo_root/scripts/action-install.sh"

while IFS= read -r path_line; do
  if [[ -n "$path_line" ]]; then
    export PATH="$path_line:$PATH"
  fi
done < "$GITHUB_PATH"

agentwise --version >/dev/null

workspace="$tmpdir/workspace with spaces"
mkdir -p "$workspace"
cp "$repo_root/testdata/clean-mcp.json" "$workspace/clean fixture.json"

output_dir="$tmpdir/output with spaces"
mkdir -p "$output_dir"
report_path="$output_dir/report with spaces.json"

export INPUT_PATH="$workspace/clean fixture.json"
export INPUT_FORMAT="json"
export INPUT_OUTPUT="$report_path"
export INPUT_FAIL_ON="critical"
export INPUT_LIVE="false"
export INPUT_SUPPLY_CHAIN="false"

bash "$repo_root/scripts/action-scan.sh"

python3 -c '
import json, pathlib, sys
data = json.load(open(sys.argv[1]))
assert data["servers_scanned"] == 1, data
assert data["score"] > 50, data
outputs = {}
for line in pathlib.Path(sys.argv[2]).read_text().splitlines():
    if "=" in line:
        key, value = line.split("=", 1)
        outputs[key] = value
assert outputs["report_format"] == "json", outputs
assert outputs["report_path"] == sys.argv[1], outputs
assert outputs["configs_scanned"] == "1", outputs
assert outputs["servers_scanned"] == "1", outputs
assert int(outputs["score"]) == data["score"], outputs
assert int(outputs["findings_total"]) == data["summary"]["total"], outputs
assert int(outputs["critical_count"]) == data["summary"]["critical"], outputs
assert int(outputs["high_count"]) == data["summary"]["high"], outputs
assert int(outputs["medium_count"]) == data["summary"]["medium"], outputs
assert int(outputs["low_count"]) == data["summary"]["low"], outputs
summary = pathlib.Path(sys.argv[3]).read_text()
assert "agentwise summary" in summary.lower(), summary
assert "Score:" in summary, summary
' "$report_path" "$GITHUB_OUTPUT" "$GITHUB_STEP_SUMMARY"

echo "action smoke passed"
