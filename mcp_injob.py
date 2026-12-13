#!/usr/bin/env python3
"""In-job MCP client: connects to the local REA MCP server over streamable HTTP,
opens AWSS3, and decompiles the licence-layer functions. Writes JSON results to
OUT_DIR for artifact upload.

Runs inside the GitHub Actions job next to `rea mcp --http` on 127.0.0.1, so no
tunnel is needed. Addresses are file offsets == analysis addresses
(__TEXT vmaddr=0, fileoff=0).
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ.get("MCP_URL", "http://127.0.0.1:8765/mcp")
BIN = os.environ.get("BIN_PATH", "")
OUT = os.environ.get("OUT_DIR", "rea-mcp-out")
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


def rpc(method, params=None, notify=False, timeout=1800):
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
        return e.code, e.read().decode()[:4000]
    except Exception as e:
        return "ERR", str(e)[:2000]
    sess = r.headers.get("Mcp-Session-Id")
    if sess:
        SESSION = sess
    return r.status, parse_sse(r.read())


def tool(name, args, timeout=1800):
    return rpc("tools/call", {"name": name, "arguments": args}, timeout=timeout)


def save(name, payload):
    path = os.path.join(OUT, name + ".json")
    with open(path, "w") as f:
        json.dump(payload, f, indent=2)
    # durable: push each result so a runner shutdown mid-run keeps finished work
    if os.environ.get("PUSH_RESULTS") == "1":
        try:
            subprocess.run(["git", "add", "-A", "rea-mcp-out"], check=False,
                           capture_output=True)
            subprocess.run(["git", "commit", "-qm", f"mcp result: {name}"], check=False,
                           capture_output=True)
            subprocess.run(["git", "push", "-q", "origin", "HEAD:mcp-results"], check=False,
                           capture_output=True, timeout=120)
        except Exception as e:
            log(f"push failed: {e}")


def text_of(data):
    """Pull the text/structuredContent out of a tools/call SSE payload."""
    if isinstance(data, str):
        return data
    try:
        res = data[0]["result"]
        sc = res.get("structuredContent")
        if sc is not None:
            return sc
        for c in res.get("content", []):
            if c.get("type") == "text":
                try:
                    return json.loads(c["text"])
                except Exception:
                    return c["text"]
        return res
    except Exception:
        return data


def main():
    st, _ = rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                               "clientInfo": {"name": "rea-injob", "version": "1.0"}})
    log(f"init {st} session={SESSION}")
    rpc("notifications/initialized", notify=True)

    st, d = tool("binary_session", {}, timeout=60)
    log(f"binary_session -> {st}")

    log(f"open_binary {BIN}")
    t0 = time.time()
    st, d = tool("open_binary", {"path": BIN})
    log(f"open_binary -> {st} in {time.time()-t0:.0f}s")
    save("open_binary", {"status": st, "result": text_of(d)})

    for probe in ("binary_overview", "list_segments"):
        st, d = tool(probe, {}, timeout=600)
        log(f"{probe} -> {st}")
        save(probe, {"status": st, "result": text_of(d)})

    # ObjC classes so the YONG38 selector table is visible
    st, d = tool("get_objc_classes", {}, timeout=600)
    log(f"get_objc_classes -> {st}")
    save("objc_classes", {"status": st, "result": text_of(d)})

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
        st, d = tool("procedure_pseudo_code", {"procedure": addr, "detail": "complete"}, timeout=900)
        save(f"pseudo_{name}", {"addr": addr, "status": st, "result": text_of(d)})
        log(f"  -> {st}")
        if st != 200:
            # fallback: analyze_function dossier
            st2, d2 = tool("analyze_function", {"procedure": addr, "detail": "complete"}, timeout=900)
            save(f"analyze_{name}", {"addr": addr, "status": st2, "result": text_of(d2)})
            log(f"  analyze fallback -> {st2}")

    log("done")


if __name__ == "__main__":
    main()
