#!/usr/bin/env python3
"""Drive the remote REA MCP server: open the AWSS3 binary, then decompile the
licence-layer functions. Writes each step to OUT/ so progress is pollable.

Addresses are file offsets == analysis addresses (__TEXT vmaddr=0, fileoff=0).
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ.get("MCP_URL", "")
BIN = os.environ.get("BIN_PATH", "")
OUT = os.environ.get("OUT_DIR", "/tmp/mcp_drive_out")
os.makedirs(OUT, exist_ok=True)

SESSION = None
REQ_ID = 0


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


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


def rpc(method, params=None, notify=False, timeout=3600):
    global SESSION, REQ_ID
    body = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        body["params"] = params
    if not notify:
        REQ_ID += 1
        body["id"] = REQ_ID
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if SESSION:
        headers["Mcp-Session-Id"] = SESSION
    req = urllib.request.Request(BASE, data=json.dumps(body).encode(), headers=headers)
    try:
        r = urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()[:2000]
    except Exception as e:
        return "ERR", str(e)[:1000]
    sess = r.headers.get("Mcp-Session-Id")
    if sess:
        SESSION = sess
    return r.status, parse_sse(r.read())


def call_tool(name, args, timeout=3600):
    st, data = rpc("tools/call", {"name": name, "arguments": args}, timeout=timeout)
    # server keeps a single session; if it was evicted, re-init once and retry.
    # Use raw rpc (not call_tool) to avoid recursion.
    if st == 404 and isinstance(data, str) and "Session not found" in data:
        log(f"session lost on {name} -> re-init + reopen + retry")
        rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                           "clientInfo": {"name": "hermes", "version": "1.0"}})
        rpc("notifications/initialized", notify=True)
        rpc("tools/call", {"name": "open_binary", "arguments": {"path": BIN}}, timeout=900)
        st, data = rpc("tools/call", {"name": name, "arguments": args}, timeout=timeout)
    return st, data


def save(name, payload):
    with open(os.path.join(OUT, name + ".json"), "w") as f:
        json.dump(payload, f, indent=2)


def main():
    st, data = rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                  "clientInfo": {"name": "hermes", "version": "1.0"}})
    log(f"init {st} session={SESSION}")
    rpc("notifications/initialized", notify=True)

    log(f"open_binary {BIN} (may take many minutes for 72MB Ghidra analysis)")
    t0 = time.time()
    st, data = call_tool("open_binary", {"path": BIN})
    log(f"open_binary -> {st} in {time.time()-t0:.0f}s")
    save("open_binary", {"status": st, "data": data})

    st, data = call_tool("binary_overview", {}, timeout=600)
    log(f"binary_overview -> {st}")
    save("binary_overview", {"status": st, "data": data})

    # verify analysis is real: segments + a procedure count
    for probe in ("list_segments", "list_procedures"):
        st, data = call_tool(probe, {}, timeout=600)
        log(f"{probe} -> {st}")
        save(probe, {"status": st, "data": data})

    targets = {
        "serverUdidStatus": "0xc304",
        "serverUdidStatus_completion_block": "0xf5c0",
        "recoverByUdid": "0xfab8",
        "resumeVerifyFlow": "0xf71c",
        "refresh": "0xdc4c",
        "present_info": "0x10ec0",
        "presentLoading": "0x10b60",
        "relinquishToGame": "0x11580",
        "infoClose": "0x177d0",
    }
    for name, addr in targets.items():
        log(f"procedure_pseudo_code {name} @ {addr}")
        st, data = call_tool("procedure_pseudo_code",
                             {"procedure": addr, "detail": "complete"}, timeout=900)
        save(f"pseudo_{name}", {"addr": addr, "status": st, "data": data})
        log(f"  -> {st}")

    log("done")


if __name__ == "__main__":
    main()
