#!/usr/bin/env bash
# Runs inside the mcp-kavach GitHub Action. Every input arrives through an environment
# variable, never interpolated into this script, so a crafted input cannot inject shell.
set -euo pipefail

kavach="${KAVACH:?}"
python="$(dirname "$kavach")/python"
out="$RUNNER_TEMP/mcp-kavach"
mkdir -p "$out"

args=(--no-defaults)
[ -n "${KAVACH_IGNORE:-}" ] && args+=(--ignore "$KAVACH_IGNORE")
[ -n "${KAVACH_BASELINE:-}" ] && args+=(--baseline "$KAVACH_BASELINE")
read -r -a paths <<< "${KAVACH_PATHS:-.}"

# Machine-readable results first: a usage error (bad path, unknown rule, bad baseline) stops here with a clear message.
"$kavach" scan "${paths[@]}" "${args[@]}" -f json -o "$out/scan.json" --fail-on none
"$kavach" scan "${paths[@]}" "${args[@]}" -f sarif -o "$out/kavach.sarif" --fail-on none
echo "sarif-file=$out/kavach.sarif" >> "$GITHUB_OUTPUT"

{
  "$kavach" scan "${paths[@]}" "${args[@]}" -f markdown --fail-on none
} >> "$GITHUB_STEP_SUMMARY"

failed=false
set +e
FORCE_COLOR=1 "$kavach" scan "${paths[@]}" "${args[@]}" --fail-on "${KAVACH_FAIL_ON:-high}"
code=$?
set -e
[ "$code" -eq 2 ] && exit 2
[ "$code" -eq 1 ] && failed=true

reports=("$out/scan.json")
if [ -n "${KAVACH_DIFF_OLD:-}" ] || [ -n "${KAVACH_DIFF_NEW:-}" ]; then
  if [ -z "${KAVACH_DIFF_OLD:-}" ] || [ -z "${KAVACH_DIFF_NEW:-}" ]; then
    echo "::error title=mcp-kavach::diff-old and diff-new must be set together."
    exit 2
  fi
  "$kavach" diff "$KAVACH_DIFF_OLD" "$KAVACH_DIFF_NEW" -f json -o "$out/diff.json" --fail-on none
  {
    echo
    echo "### Changes between tool versions"
    "$kavach" diff "$KAVACH_DIFF_OLD" "$KAVACH_DIFF_NEW" -f markdown --fail-on none | sed '1d'
  } >> "$GITHUB_STEP_SUMMARY"
  set +e
  FORCE_COLOR=1 "$kavach" diff "$KAVACH_DIFF_OLD" "$KAVACH_DIFF_NEW" --fail-on "${KAVACH_FAIL_ON:-high}"
  code=$?
  set -e
  [ "$code" -eq 2 ] && exit 2
  [ "$code" -eq 1 ] && failed=true
  reports+=("$out/diff.json")
fi
echo "failed=$failed" >> "$GITHUB_OUTPUT"

# Outputs, pull request annotations, and whether code scanning upload can work here.
"$python" - "${reports[@]}" <<'PY'
import json, os, sys

order = ["critical", "high", "medium", "low", "info"]
findings = []
for path in sys.argv[1:]:
    with open(path, encoding="utf-8") as fh:
        findings += json.load(fh)["findings"]

counts = {s: sum(f["severity"] == s for f in findings) for s in order}
highest = next((s for s in order if counts[s]), "none")

# GitHub shows at most 10 annotations of each level per step: most severe first.
level = {"critical": "error", "high": "error", "medium": "warning", "low": "notice", "info": "notice"}
for f in sorted(findings, key=lambda f: order.index(f["severity"])):
    def esc(s):
        return str(s).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    loc = f"file={esc(f['file'])}" + (f",line={f['line']}" if f.get("line") else "")
    title = esc(f"{f['rule_id']} {f['title']}")
    print(f"::{level[f['severity']]} {loc},title={title}::{esc(f['message'])}")

can_upload = "true"
event_path = os.environ.get("GITHUB_EVENT_PATH")
if os.environ.get("GITHUB_EVENT_NAME", "").startswith("pull_request") and event_path:
    try:
        with open(event_path, encoding="utf-8") as fh:
            pr = json.load(fh).get("pull_request") or {}
        head = (pr.get("head") or {}).get("repo") or {}
        base = (pr.get("base") or {}).get("repo") or {}
        if head.get("full_name") != base.get("full_name"):
            can_upload = "false"  # fork PRs get a read-only token; the annotations above still show
    except (OSError, ValueError):
        pass

with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
    out.write(f"findings={len(findings)}\n")
    out.write(f"critical={counts['critical']}\nhigh={counts['high']}\n")
    out.write(f"highest-severity={highest}\ncan-upload={can_upload}\n")
PY
