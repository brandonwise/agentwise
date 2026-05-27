#!/usr/bin/env bash
set -euo pipefail

: "${INPUT_PATH:=.}"
: "${INPUT_FORMAT:=terminal}"
: "${INPUT_FAIL_ON:=}"
: "${INPUT_OUTPUT:=}"
: "${INPUT_LIVE:=false}"
: "${INPUT_SUPPLY_CHAIN:=false}"

cmd=(agentwise scan "$INPUT_PATH" --format "$INPUT_FORMAT")
summary_path="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/agentwise-action-summary-$$.json"

if [[ -n "$INPUT_FAIL_ON" ]]; then
  cmd+=(--fail-on "$INPUT_FAIL_ON")
fi

if [[ -n "$INPUT_OUTPUT" ]]; then
  cmd+=(--output "$INPUT_OUTPUT")
fi

case "$INPUT_LIVE" in
  true)
    cmd+=(--live)
    ;;
  false|"")
    ;;
  *)
    echo "INPUT_LIVE must be 'true' or 'false'" >&2
    exit 1
    ;;
esac

case "$INPUT_SUPPLY_CHAIN" in
  true)
    cmd+=(--supply-chain)
    ;;
  false|"")
    ;;
  *)
    echo "INPUT_SUPPLY_CHAIN must be 'true' or 'false'" >&2
    exit 1
    ;;
esac

cmd+=(--summary-output "$summary_path")

printf 'Running:'
printf ' %q' "${cmd[@]}"
printf '\n'

set +e
"${cmd[@]}"
status=$?
set -e

if [[ -f "$summary_path" ]]; then
  python3 - "$summary_path" "$status" <<'PY'
import json
import os
import sys

summary_path = sys.argv[1]
status = int(sys.argv[2])

with open(summary_path, encoding="utf-8") as fh:
    data = json.load(fh)

summary = data.get("summary", {})
outputs = {
    "score": str(data.get("score", "")),
    "grade": str(data.get("grade", "")),
    "findings_total": str(summary.get("total", "")),
    "critical_count": str(summary.get("critical", "")),
    "high_count": str(summary.get("high", "")),
    "medium_count": str(summary.get("medium", "")),
    "low_count": str(summary.get("low", "")),
    "configs_scanned": str(data.get("configs_scanned", "")),
    "servers_scanned": str(data.get("servers_scanned", "")),
    "suppressed_count": str(data.get("suppressed_count", "")),
    "report_format": os.environ.get("INPUT_FORMAT", ""),
    "report_path": os.environ.get("INPUT_OUTPUT", ""),
}

github_output = os.environ.get("GITHUB_OUTPUT")
if github_output:
    with open(github_output, "a", encoding="utf-8") as fh:
        for key, value in outputs.items():
            fh.write(f"{key}={value}\n")

github_summary = os.environ.get("GITHUB_STEP_SUMMARY")
if github_summary:
    status_label = "passed" if status == 0 else "failed"
    with open(github_summary, "a", encoding="utf-8") as fh:
        fh.write("### agentwise summary\n\n")
        fh.write(f"- Status: {status_label}\n")
        fh.write(f"- Score: {outputs['score']} ({outputs['grade']})\n")
        fh.write(f"- Findings: {outputs['findings_total']} total\n\n")
        fh.write("| Metric | Value |\n| --- | ---: |\n")
        for label, key in [
            ("Configs scanned", "configs_scanned"),
            ("Servers scanned", "servers_scanned"),
            ("Critical", "critical_count"),
            ("High", "high_count"),
            ("Medium", "medium_count"),
            ("Low", "low_count"),
            ("Suppressed", "suppressed_count"),
        ]:
            fh.write(f"| {label} | {outputs[key]} |\n")
        if outputs["report_path"]:
            fh.write(f"\nReport path: `{outputs['report_path']}`\n")
PY
fi

exit "$status"
