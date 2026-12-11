#!/usr/bin/env python3
"""Fire the kit's governed Trigger over MCP, as an agent would (edge-alerts, E2).

Starts `./kit mcp --write` (the kit's LyftData MCP server on stdio, signed in as the kit's admin), lists the tools,
calls trigger_invoke__kit_edge_alert_drill and prints the invocation state. Synthetic data only.

Usage: scripts/mcp_drill.py RUN_ID [SEVERITY]      (run from the kit directory; COMPOSE_PROJECT_NAME as for ./kit)
"""
import json
import subprocess
import sys

TOOL = "trigger_invoke__kit_edge_alert_drill"


def main():
    run_id = sys.argv[1]
    severity = sys.argv[2] if len(sys.argv) > 2 else "high"
    proc = subprocess.Popen(["./kit", "mcp", "--write"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True)

    def rpc(msg_id, method, params=None):
        msg = {"jsonrpc": "2.0", "method": method, **({"params": params} if params is not None else {})}
        if msg_id is not None:
            msg["id"] = msg_id
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()
        while msg_id is not None:
            line = proc.stdout.readline()
            if not line:
                raise SystemExit("[kit] the MCP server closed the connection")
            try:
                reply = json.loads(line)
            except ValueError:
                continue
            if reply.get("id") == msg_id:
                return reply

    try:
        rpc(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                              "clientInfo": {"name": "kit-edge-alert-drill", "version": "1"}})
        rpc(None, "notifications/initialized")
        tools = [t["name"] for t in rpc(2, "tools/list")["result"]["tools"]]
        if TOOL not in tools:
            raise SystemExit(f"[kit] {TOOL} is not published to this MCP session")
        print(f"[mcp] tools/list: {len(tools)} tools, including {TOOL}")
        reply = rpc(3, "tools/call", {"name": TOOL, "arguments": {"run_id": run_id, "severity": severity,
                                                                 "source": "kit-edge-drill"}})
        if "error" in reply:
            raise SystemExit(f"[mcp] {TOOL} failed: {reply['error'].get('message')}")
        result = reply["result"]
        inv = (result.get("structuredContent") or {}).get("invocation") or {}
        print(f"[mcp] tools/call {TOOL} run_id={run_id} severity={severity}: state={inv.get('state')} "
              f"invocation_id={inv.get('invocation_id')}")
    finally:
        proc.terminate()


if __name__ == "__main__":
    main()
