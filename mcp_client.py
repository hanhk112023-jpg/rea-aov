#!/usr/bin/env python3
"""Minimal MCP streamable-HTTP client for the REA server.

Usage:
  mcp_client.py <base_url> <call> [json_args]
  mcp_client.py <base_url> list
  mcp_client.py <base_url> raw '<jsonrpc-body>'

Keeps the Mcp-Session-Id across requests within one invocation.
"""
import json
import sys
import urllib.error
import urllib.request

REQ_ID = 0
SESSION = None


def parse_sse(raw):
    txt = raw.decode() if isinstance(raw, bytes) else raw
    out = []
    for line in txt.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            try:
                out.append(json.loads(line[5:].strip()))
            except Exception:
                pass
    if not out:
        try:
            out = [json.loads(txt)]
        except Exception:
            pass
    return out


def rpc(base, method, params=None, notify=False):
    global REQ_ID, SESSION
    body = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        body["params"] = params
    if not notify:
        REQ_ID += 1
        body["id"] = REQ_ID
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if SESSION:
        headers["Mcp-Session-Id"] = SESSION
    req = urllib.request.Request(base, data=json.dumps(body).encode(), headers=headers)
    try:
        r = urllib.request.urlopen(req, timeout=120)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()[:800]
    sess = r.headers.get("Mcp-Session-Id")
    if sess:
        SESSION = sess
    return r.status, parse_sse(r.read())


def main(argv):
    base = argv[1]
    cmd = argv[2]
    st, _ = rpc(base, "initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                     "clientInfo": {"name": "hermes", "version": "1.0"}})
    rpc(base, "notifications/initialized", notify=True)
    if cmd == "list":
        st, data = rpc(base, "tools/list", {})
        tools = data[0]["result"]["tools"] if isinstance(data, list) and data else []
        for t in tools:
            print(t["name"], "-", t.get("description", "")[:80])
        return
    if cmd == "raw":
        body = json.loads(argv[3])
        st, data = rpc(base, body["method"], body.get("params"))
        print(st, json.dumps(data, indent=2)[:8000])
        return
    # call tool
    args = json.loads(argv[3]) if len(argv) > 3 else {}
    st, data = rpc(base, "tools/call", {"name": cmd, "arguments": args})
    print("HTTP", st)
    print(json.dumps(data, indent=2)[:20000])


if __name__ == "__main__":
    main(sys.argv)
