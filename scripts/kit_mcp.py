#!/usr/bin/env python3
"""./kit mcp --probe and ./kit mcp print-config (run on the host, from the kit directory).

probe         start `./kit mcp` and `./kit mcp --write` over stdio, initialize, list the tools and stop; prints the
              tool count and the time each took. Calls no tool.
print-config  ready-to-paste MCP client configuration for this kit: Claude Code, Codex, and generic JSON (T3 Code
              and other clients take the same command/args/env). --write gives the write tier (job_test_run,
              job_update, job_stage, the published Trigger tools); the default is read-only.
"""
import argparse
import json
import pathlib
import shlex
import subprocess
import sys
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent


def probe_one(args, timeout=60):
    t0 = time.time()
    proc = subprocess.Popen([str(ROOT / "kit"), "mcp", *args], cwd=ROOT, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    # A hard deadline: a server that never writes a line would otherwise block readline() for ever.
    timer = threading.Timer(timeout, proc.kill)
    timer.start()

    def rpc(msg_id, method, params):
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        if msg_id is not None:
            msg["id"] = msg_id
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()
        while msg_id is not None:
            line = proc.stdout.readline()
            if not line:
                raise RuntimeError("no answer in time" if time.time() - t0 >= timeout else "the MCP server exited")
            try:
                reply = json.loads(line)
            except ValueError:
                continue
            if not isinstance(reply, dict) or reply.get("id") != msg_id:
                continue
            if reply.get("error") is not None:
                raise RuntimeError(f"{method} returned an error: {(reply['error'] or {}).get('message', '?')}")
            return reply

    try:
        init = rpc(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                     "clientInfo": {"name": "kit-probe", "version": "1"}})
        rpc(None, "notifications/initialized", {})
        tools = (rpc(2, "tools/list", {}).get("result") or {}).get("tools", [])
        server = (init.get("result") or {}).get("serverInfo") or {}
        return {"ok": True, "tools": len(tools), "seconds": round(time.time() - t0, 1),
                "server": f"{server.get('name', '?')} {server.get('version', '')}".strip(),
                "names": {t.get("name") for t in tools}}
    except Exception as exc:  # noqa: BLE001 - reported, not raised
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "seconds": round(time.time() - t0, 1)}
    finally:
        timer.cancel()
        for stream in (proc.stdin, proc.stdout):
            try:
                stream.close()
            except OSError:
                pass
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def cmd_probe(_args):
    ok = True
    print("MCP:")
    for label, extra in (("read-only", []), ("write", ["--write"])):
        r = probe_one(extra)
        if r["ok"]:
            note = "  (job_test_run available)" if "job_test_run" in r["names"] else ""
            print(f"  ./kit mcp {' '.join(extra) or ''}".rstrip() + f": {r['server']}, {r['tools']} tools, "
                  f"{r['seconds']} s, {label}{note}")
        else:
            ok = False
            print(f"  ./kit mcp {' '.join(extra)}".rstrip() + f": FAILED after {r['seconds']} s ({r['error']})")
    print("  Client config: ./kit mcp print-config [--write]")
    return 0 if ok else 1


def server_entry(project, write):
    args = ["mcp", "--write"] if write else ["mcp"]
    return {"command": str(ROOT / "kit"), "args": args, "env": {"COMPOSE_PROJECT_NAME": project}}


def render(project, write, client, name):
    e = server_entry(project, write)
    body = {
        "claude": (f"claude mcp add {shlex.quote(name)} --env {shlex.quote('COMPOSE_PROJECT_NAME=' + project)} -- "
                   + " ".join(shlex.quote(x) for x in [e["command"], *e["args"]])),
        "codex": (f"[mcp_servers.{name}]\n" + f"command = {json.dumps(e['command'])}\n"
                  + f"args = {json.dumps(e['args'])}\n" + "startup_timeout_sec = 30\n"
                  + f"env = {{ COMPOSE_PROJECT_NAME = {json.dumps(project)} }}"),
        "json": json.dumps({"mcpServers": {name: e}}, indent=2),
    }
    if client in ("json", "t3"):
        return body["json"]          # valid JSON on its own, for piping into a file
    if client != "all":
        return body[client]
    titles = {"claude": "# Claude Code", "codex": "# Codex (~/.codex/config.toml)",
              "json": "# T3 Code and other MCP clients (command, args, env)"}
    return "\n\n".join(titles[c] + "\n" + body[c] for c in ("claude", "codex", "json"))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("probe")
    p = sub.add_parser("print-config")
    p.add_argument("--project", default="lyftdata-demo-kit")
    p.add_argument("--write", action="store_true")
    p.add_argument("--client", choices=["all", "claude", "codex", "t3", "json"], default="all")
    p.add_argument("--name", default="lyftdata-kit")
    args = ap.parse_args()
    if args.cmd == "probe":
        sys.exit(cmd_probe(args))
    print(render(args.project, args.write, args.client, args.name))
    tier = "write" if args.write else "read-only"
    print(f"\n# {tier} tier; the kit must be up (./kit up). Check it with: ./kit mcp --probe", file=sys.stderr)


if __name__ == "__main__":
    main()
