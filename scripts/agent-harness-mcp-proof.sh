#!/usr/bin/env bash
# Proof A, scripted: drive the README's agent workflow through a real MCP
# client (the open-source MCP Inspector CLI) against ./kit mcp, and save every
# request and response. It plays the agent's part with a fixed, declarative
# fix; an agent such as Claude Code or Codex drafts the same thing itself.
#
#   scripts/agent-harness-mcp-proof.sh OUT_DIR
#
# Needs a running kit (./kit up), node/npx on the host, and network access for
# npx to fetch @modelcontextprotocol/inspector. Runs on anonymous Community.
set -euo pipefail
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
out=${1:?usage: scripts/agent-harness-mcp-proof.sh OUT_DIR}
mkdir -p "$out"
inspector=${KIT_MCP_INSPECTOR:-@modelcontextprotocol/inspector@0.17.2}
job=kit-latency-alerts
fixture=/kit/input/agent-harness/requests.jsonl
step=0

# call TIER NAME METHOD [inspector args...]: one MCP session per call, saved as NN-NAME.json
call() {
  local tier=$1 name=$2; shift 2
  step=$((step + 1))
  local file
  file=$(printf '%s/%02d-%s.json' "$out" "$step" "$name")
  local flag=()
  [ "$tier" = write ] && flag=(--write)
  printf '{"tier": "%s", "request": %s}\n' "$tier" "$(python3 -I -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "$@")" > "$file.request"
  if npx -y "$inspector" --cli "$root/kit" mcp "${flag[@]}" "$@" > "$file" 2> "$file.stderr"; then
    echo "[proof] $step $name ($tier): ok" >&2
  else
    echo "[proof] $step $name ($tier): failed (exit $?)" >&2
    return 1
  fi
}

fixed_job=$(cat <<'JSON'
{"name": "kit-latency-alerts",
 "description": "Forward slow checkout-API requests (latency over 500 ms) to the mock SIEM. Handles producer schema v1 (latency_ms, number) and v2 (duration_ms, string).",
 "input": {"files": {"path": "/kit/input/agent-harness/*.jsonl", "payload-mode": "json", "start-at-beginning": true, "stop-reading-after": true}},
 "actions": [
  {"rename": {"description": "Schema v2 renamed latency_ms to duration_ms: map it back.", "condition": "duration_ms ~= nil", "fields": {"duration_ms": "latency_ms"}}},
  {"convert": {"description": "latency_ms as a number (v2 sends a string).", "conversions": [{"field": "latency_ms", "conversion": "num"}]}},
  {"filter": {"description": "Keep only latency breaches.", "how": {"expression": "latency_ms ~= nil and latency_ms > 500"}}},
  {"add": {"description": "Alert fields for the SIEM.", "output-fields": {"alert": "latency-breach", "threshold_ms": "500", "kit_demo": "agent-harness"}}}
 ],
 "output": {"http-post": {"url": "http://mock-siem:8080/ingest", "headers": {"Content-Type": "application/json"}, "retry": {"count": 3, "pause": "1s"}}}}
JSON
)

siem() { curl -fsS "http://127.0.0.1:${MOCK_SIEM_PORT:-3381}/readback" | python3 -I -c 'import json,sys; print(sum(1 for r in json.load(sys.stdin)["rows"] if r.get("kit_demo") == "agent-harness"))'; }

echo "mock_siem_agent_harness_rows_at_start=$(siem)" > "$out/siem-counts.txt"

# 1. Inspect (read_only): the tool list, the starter job and the drifted input.
call read_only tools-list-read-only --method tools/list
call read_only starter-job --method tools/call --tool-name job_show_rendered --tool-arg "job=$job"
call read_only detect-drifted-input --method tools/call --tool-name job_auto_detect_file --tool-arg "file_path=$fixture"
# The default tier cannot run or change anything: job_test_run is not even offered.
if call read_only test-run-refused-at-read-only --method tools/call --tool-name job_test_run --tool-arg "job=$fixed_job"; then
  echo "[proof] job_test_run unexpectedly succeeded at read_only" >&2; exit 1
fi

# 2. Draft and validate (write tier; transient runs only, outputs suppressed).
# Peek at the rows (read_only cannot execute anything), then run the starter job as-is.
peek='{"name": "kit-peek-requests", "input": {"files": {"path": "/kit/input/agent-harness/*.jsonl", "payload-mode": "json", "start-at-beginning": true, "stop-reading-after": true}}, "actions": [], "output": {"print": {"output": "stdout"}}}'
call write peek-input-rows --method tools/call --tool-name job_test_run --tool-arg "job=$peek" \
  --tool-arg event_limit=40 --tool-arg time_limit=30 --tool-arg include_events_in_summary=true
# The starter job exactly as saved (from step 1), renamed for the transient run.
starter=$(python3 -I - "$out" <<'PY'
import glob, json, sys
doc = json.load(open(sorted(glob.glob(sys.argv[1] + "/*-starter-job.json"))[-1]))
job = json.loads(doc["content"][0]["text"])["definition"]
job["name"] += "-starter"
print(json.dumps(job))
PY
)
call write starter-test-run --method tools/call --tool-name job_test_run --tool-arg "job=$starter" \
  --tool-arg event_limit=200 --tool-arg time_limit=30 --tool-arg include_events_in_summary=true
call write fix-yaml-preview --method tools/call --tool-name job_yaml_preview --tool-arg "job=$fixed_job"
call write fix-test-run --method tools/call --tool-name job_test_run --tool-arg "job=$(python3 -I -c 'import json,sys; j=json.loads(sys.argv[1]); j["name"]+="-draft"; print(json.dumps(j))' "$fixed_job")" \
  --tool-arg event_limit=200 --tool-arg time_limit=30 --tool-arg include_events_in_summary=true
echo "mock_siem_agent_harness_rows_after_test_run=$(siem)" >> "$out/siem-counts.txt"

# 3. A human approves the YAML from step 2; the agent saves, stages and deploys it.
call write workers --method tools/call --tool-name workers_list
worker=$(python3 -I - "$out" <<'PY'
import glob, json, sys
doc = json.load(open(sorted(glob.glob(sys.argv[1] + "/*-workers.json"))[-1]))
text = "".join(c.get("text", "") for c in doc.get("content", []))
data = json.loads(text)
items = data if isinstance(data, list) else data.get("workers") or data.get("items") or []
print(next(w["worker"] for w in items if w.get("built_in")))
PY
)
echo "worker=$worker" >> "$out/siem-counts.txt"
call write save-fix --method tools/call --tool-name job_update --tool-arg "job=$fixed_job"
call write stage-fix --method tools/call --tool-name job_stage --tool-arg "job=$job"
call write deploy-fix --method tools/call --tool-name job_deploy --tool-arg "job=$job" --tool-arg "worker_id=$worker"

# 4. Verify at the mock SIEM readback.
for _ in $(seq 1 30); do
  [ "$(siem)" -ge 12 ] && break
  sleep 2
done
echo "mock_siem_agent_harness_rows_after_deploy=$(siem)" >> "$out/siem-counts.txt"
curl -fsS "http://127.0.0.1:${MOCK_SIEM_PORT:-3381}/readback" > "$out/mock-siem-readback.json"
"$root/kit" run agent-harness --verify 2> "$out/verify.txt"
cat "$out/verify.txt" "$out/siem-counts.txt" >&2

# Summary of the receipts above.
python3 -I - "$out" <<'PY' | tee "$out/summary.json"
import glob, json, re, sys
out = sys.argv[1]
def doc(name):
    return json.load(open(sorted(glob.glob(f"{out}/*-{name}.json"))[-1]))
def run(name):
    d = doc(name).get("structuredContent") or {}
    return {k: d.get(k) for k in ("event_count", "warning_count", "error_count", "output_delivery_statement")}
refused = "".join(open(p).read() for p in sorted(glob.glob(f"{out}/*-test-run-refused-at-read-only.json*"))
                  if not p.endswith(".request"))
refused = next((l.strip() for l in refused.splitlines() if "Failed to call tool" in l), refused.strip())
counts = dict(line.split("=", 1) for line in open(f"{out}/siem-counts.txt").read().split())
print(json.dumps({
    "mcp_client": "MCP Inspector CLI (@modelcontextprotocol/inspector), one stdio session per call via ./kit mcp",
    "read_only_tools": len(doc("tools-list-read-only")["tools"]),
    "read_only_refusal": refused,
    "input_format": json.loads(doc("detect-drifted-input")["content"][0]["text"])["format"],
    "peek_input_rows": run("peek-input-rows"),
    "starter_test_run": run("starter-test-run"),
    "fix_test_run": run("fix-test-run"),
    "deploy": json.loads(doc("deploy-fix")["content"][0]["text"]).get("status"),
    "mock_siem": counts,
    "verify": open(f"{out}/verify.txt").read().strip().splitlines()[-1],
}, indent=2))
PY
