#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

const targetPath = process.argv[2] ?? "/app/dist/index.js";
const r2TargetPath = process.argv[3] ?? join(dirname(targetPath), "native-r2.js");

function patchIndex(filePath) {
  const source = readFileSync(filePath, "utf8");

  if (source.includes("/* __REA_MULTISESSION_PATCHED_V3__ */")) {
    console.log(`Already patched (v3): ${filePath}`);
    return;
  }

  const pattern =
    /const\s+sessionId\s*=\s*\(?req\.headers\["mcp-session-id"\][^;\n]*\?\?\s*randomUUID\(\);[\s\S]*?await\s+server\.connect\(transport\);[\s\S]*?await\s+transport\.handleRequest\(req,\s*res\);/;

  if (!pattern.test(source)) {
    console.error(
      `Notice: expected single-session /mcp block not found in ${filePath}; leaving upstream code untouched.`
    );
    return;
  }

  const replacement = `/* __REA_MULTISESSION_PATCHED_V3__ */
          const __lastSeen = transports.__lastSeen ?? (transports.__lastSeen = new Map());
          const __BLOCKED_HARDENED =
            transports.__blockedHardened ??
            (transports.__blockedHardened = new Set([
              "install_re_backend",
              "launch_re_backend",
              "ida_run_script",
              "ghidra_run_script",
              "fakepdb_run",
              "re_http_call",
              "memory_export",
              "training_jsonl_export",
            ]));
          const __PATH_KEYS =
            transports.__pathKeys ??
            (transports.__pathKeys = [
              "path",
              "file",
              "filePath",
              "binary",
              "binaryPath",
              "fileA",
              "fileB",
              "pathA",
              "pathB",
              "leftPath",
              "rightPath",
              "out",
              "outPath",
              "outputFile",
              "capPath",
              "pcapPath",
              "pdbPath",
              "elfPath",
              "pePath",
              "imagePath",
              "dbPath",
            ]);
          const __UNSAFE_DEBUG_CMD_RE =
            /^\\s*(?:!|shell\\b|py\\b|python\\b|pi\\b|pipe\\b|source\\b|define\\b|document\\b|set\\s+logging\\b|dump\\b|append\\b|restore\\b|file\\b|exec-file\\b|add-symbol-file\\b|script\\b|sc\\b|command\\b|platform\\b|process\\s+launch\\b|run\\b|expr\\b|expression\\b|call\\b|target\\s+create\\b|settings\\s+set\\b|make\\b|edit\\b|gui\\b)/i;
          const __UNSAFE_R2_CMD_RE =
            /(?:^|[;\\s|])(?:wtf|wt|wx|wo|w|oo|ood|o|rm|mv|cp|cd|env)\\b|cfg\\.sandbox/i;
          const __ADDR_DISALLOWED_RE = /[\\r\\n;!\`$|><]/;
          const __ARCH_RE = /^[a-zA-Z0-9._-]{1,32}$/;
          const __hardenedReject = (toolName, detail = "rejected in hardened public mode") => ({
            content: [{ type: "text", text: \`\${toolName} error: \${detail}\` }],
            isError: true,
          });
          const __isLoopbackHost = (h) => {
            const host = String(h || "").toLowerCase().replace(/^\\[|\\]$/g, "");
            return (
              host === "localhost" ||
              host === "0.0.0.0" ||
              host === "::1" ||
              host === "::" ||
              host.startsWith("127.") ||
              host.startsWith("169.254.") ||
              host.startsWith("::ffff:127.") ||
              host.startsWith("::ffff:169.254.")
            );
          };
          const __wrapToolsCall = (origHandler) => {
            if (typeof origHandler !== "function") return origHandler;
            return async (request, extra) => {
              const __params = request && request.params ? request.params : {};
              const __toolName = String(__params.name ?? "");
              const __args =
                __params.arguments && typeof __params.arguments === "object"
                  ? __params.arguments
                  : {};
              if (process.env.MCP_CODE_HARNESS === "0") {
                if (__BLOCKED_HARDENED.has(__toolName)) {
                  return __hardenedReject(
                    __toolName,
                    "disabled in hardened public mode (MCP_CODE_HARNESS=0)"
                  );
                }
                if (__toolName === "hub_connect") {
                  if (__args.transport !== "http") {
                    return __hardenedReject(
                      __toolName,
                      "disabled in hardened public mode (MCP_CODE_HARNESS=0)"
                    );
                  }
                  try {
                    const __u = new URL(String(__args.url ?? ""));
                    if (
                      (__u.protocol !== "http:" && __u.protocol !== "https:") ||
                      __isLoopbackHost(__u.hostname)
                    ) {
                      return __hardenedReject(
                        __toolName,
                        "disabled in hardened public mode (MCP_CODE_HARNESS=0)"
                      );
                    }
                  } catch {
                    return __hardenedReject(
                      __toolName,
                      "disabled in hardened public mode (MCP_CODE_HARNESS=0)"
                    );
                  }
                }
                if (__toolName === "gdb_session_open" || __toolName === "lldb_session_open") {
                  if (__args.attachPid != null) {
                    return __hardenedReject(__toolName, "disabled in hardened public mode");
                  }
                }
                if (
                  __toolName === "gdb_session_cmd" ||
                  __toolName === "lldb_session_cmd" ||
                  __toolName === "lldb_run_script"
                ) {
                  if (__args.allowUnsafe === true) {
                    return __hardenedReject(__toolName);
                  }
                  const __cmds =
                    __toolName === "lldb_run_script"
                      ? Array.isArray(__args.commands)
                        ? __args.commands
                        : []
                      : [__args.cmd];
                  for (const __c of __cmds) {
                    if (typeof __c !== "string" || /[\\r\\n]/.test(__c) || __UNSAFE_DEBUG_CMD_RE.test(__c)) {
                      return __hardenedReject(__toolName);
                    }
                  }
                }
                if (__toolName === "r2_cmd") {
                  const __c = __args.cmd;
                  if (
                    typeof __c !== "string" ||
                    /[\\r\\n!\`]/.test(__c) ||
                    __c.includes("\$(") ||
                    __UNSAFE_R2_CMD_RE.test(__c)
                  ) {
                    return __hardenedReject(__toolName);
                  }
                }
                if (
                  __toolName === "r2_disasm" ||
                  __toolName === "r2_decompile" ||
                  __toolName === "r2_memdump" ||
                  __toolName === "r2_graph_fn" ||
                  __toolName === "gdb_disasm" ||
                  __toolName === "lldb_disasm"
                ) {
                  for (const __ak of ["addr", "at"]) {
                    const __av = __args[__ak];
                    if (
                      typeof __av === "string" &&
                      (__av.length > 200 || __ADDR_DISALLOWED_RE.test(__av))
                    ) {
                      return __hardenedReject(__toolName);
                    }
                  }
                }
                if (__toolName === "r2_asm") {
                  if (typeof __args.code === "string" && __ADDR_DISALLOWED_RE.test(__args.code)) {
                    return __hardenedReject(__toolName);
                  }
                  if (typeof __args.arch === "string" && !__ARCH_RE.test(__args.arch)) {
                    return __hardenedReject(__toolName);
                  }
                }
                if (__toolName === "r2_search_pattern") {
                  if (typeof __args.pattern === "string" && __ADDR_DISALLOWED_RE.test(__args.pattern)) {
                    return __hardenedReject(__toolName);
                  }
                }
              }
              if (process.env.MCP_FS_ALLOW) {
                try {
                  if (!transports.__requirePathAllowed) {
                    const __sb = await import("./fs-sandbox.js");
                    transports.__requirePathAllowed = __sb.requirePathAllowed;
                  }
                  const __requirePathAllowed = transports.__requirePathAllowed;
                  if (__toolName === "file_summary") {
                    if (typeof __args.path === "string") {
                      __requirePathAllowed(__args.path);
                    }
                  } else if (__toolName === "offset_diff") {
                    for (const __k of ["a", "b"]) {
                      const __v = __args[__k];
                      if (typeof __v === "string" && !__v.trim().startsWith("{")) {
                        __requirePathAllowed(__v);
                      }
                    }
                  } else if (__toolName === "offset_merge") {
                    if (Array.isArray(__args.sources)) {
                      for (const __v of __args.sources) {
                        if (typeof __v === "string" && !__v.trim().startsWith("{")) {
                          __requirePathAllowed(__v);
                        }
                      }
                    }
                  } else if (__toolName === "sig_validate_cross_build") {
                    if (Array.isArray(__args.builds)) {
                      for (const __v of __args.builds) {
                        if (typeof __v === "string") {
                          __requirePathAllowed(__v);
                        }
                      }
                    }
                  }
                  for (const __k of __PATH_KEYS) {
                    const __val = __args[__k];
                    const __items = Array.isArray(__val) ? __val : [__val];
                    for (const __item of __items) {
                      if (
                        typeof __item === "string" &&
                        (__item.startsWith("/") ||
                          __item.startsWith("~") ||
                          __item.includes(".."))
                      ) {
                        __requirePathAllowed(__item);
                      }
                    }
                  }
                } catch (err) {
                  const __msg = err instanceof Error ? err.message : String(err);
                  return {
                    content: [{ type: "text", text: \`\${__toolName} error: \${__msg}\` }],
                    isError: true,
                  };
                }
              }
              return await origHandler(request, extra);
            };
          };
          const __rawSid = req.headers["mcp-session-id"];
          const __incomingSid = Array.isArray(__rawSid) ? __rawSid[0] : __rawSid;
          if (__incomingSid) {
            const __existing = transports.get(__incomingSid);
            if (!__existing) {
              res.writeHead(404, { "content-type": "application/json" });
              res.end(
                JSON.stringify({
                  jsonrpc: "2.0",
                  error: { code: -32001, message: "Session not found" },
                  id: null,
                })
              );
              return;
            }
            __lastSeen.set(__incomingSid, Date.now());
            await __existing.handleRequest(req, res);
          } else {
            if (req.method !== "POST") {
              res.writeHead(400, { "content-type": "application/json" });
              res.end(
                JSON.stringify({
                  jsonrpc: "2.0",
                  error: {
                    code: -32000,
                    message: "Bad Request: Mcp-Session-Id header is required",
                  },
                  id: null,
                })
              );
              return;
            }
            const __now = Date.now();
            for (const [__sid, __ts] of __lastSeen.entries()) {
              if (__now - __ts > 30 * 60 * 1000) {
                const __stale = transports.get(__sid);
                transports.delete(__sid);
                __lastSeen.delete(__sid);
                __stale?.close?.().catch?.(() => {});
              }
            }
            while (transports.size >= 200) {
              let __oldestSid = null;
              let __oldestTs = Infinity;
              for (const [__sid, __ts] of __lastSeen.entries()) {
                if (__ts < __oldestTs) {
                  __oldestTs = __ts;
                  __oldestSid = __sid;
                }
              }
              if (!__oldestSid) {
                __oldestSid = transports.keys().next().value;
              }
              if (!__oldestSid) break;
              const __evicted = transports.get(__oldestSid);
              transports.delete(__oldestSid);
              __lastSeen.delete(__oldestSid);
              __evicted?.close?.().catch?.(() => {});
            }
            const __newSid = randomUUID();
            let __transport;
            __transport = new StreamableHTTPServerTransport({
              sessionIdGenerator: () => __newSid,
              onsessioninitialized: (id) => {
                transports.set(id, __transport);
                __lastSeen.set(id, Date.now());
              },
            });
            __transport.onclose = () => {
              const __sid = __transport.sessionId;
              if (__sid) {
                transports.delete(__sid);
                __lastSeen.delete(__sid);
              }
            };
            const __base = server.server;
            const __SessionServer = __base.constructor;
            const __sessServer = new __SessionServer(__base._serverInfo, {
              capabilities: structuredClone(__base.getCapabilities()),
              instructions: __base._instructions,
              jsonSchemaValidator: __base._jsonSchemaValidator,
            });
            for (const [__m, __h] of __base._requestHandlers.entries()) {
              if (__m === "initialize" || __m === "ping" || __m === "logging/setLevel") continue;
              if (__m === "tools/call") {
                __sessServer._requestHandlers.set(__m, __wrapToolsCall(__h));
                continue;
              }
              __sessServer._requestHandlers.set(__m, __h);
            }
            for (const [__m, __h] of __base._notificationHandlers.entries()) {
              if (!__sessServer._notificationHandlers.has(__m)) {
                __sessServer._notificationHandlers.set(__m, __h);
              }
            }
            await __sessServer.connect(__transport);
            await __transport.handleRequest(req, res);
            if (!__transport.sessionId) {
              await __transport.close?.().catch?.(() => {});
            }
          }`;

  const patched = source.replace(pattern, () => replacement);
  writeFileSync(filePath, patched, "utf8");
  console.log(`Patched ${filePath} for multi-session MCP HTTP + hardened sandbox (v3)`);
}

function patchNativeR2(filePath) {
  if (!existsSync(filePath)) {
    console.log(`Skipping native-r2 patch (not found: ${filePath})`);
    return;
  }
  const source = readFileSync(filePath, "utf8");
  if (source.includes("/* __REA_R2_PATCHED_V1__ */")) {
    console.log(`Already patched (v1): ${filePath}`);
    return;
  }

  let patched = source;
  const argsRe = /const\s+args\s*=\s*\[\s*"-q0"\s*,\s*"-c"\s*,\s*cmd\s*\];/;
  const resolveRe = /resolve\(\s*Buffer\.concat\(\s*chunks\s*\)\.toString\(\s*"utf8"\s*\)\s*\);/;
  const decompRe =
    /const\s+out\s*=\s*await\s+r2Run\(\s*`aaa;\s*s\s+\$\{addr\};\s*af;\s*pdc`\s*,\s*\{\s*binary:\s*path\s*,\s*timeoutMs:\s*180_?000\s*\}\s*\);/;

  let count = 0;
  if (argsRe.test(patched)) {
    patched = patched.replace(
      argsRe,
      () => `/* __REA_R2_PATCHED_V1__ */
  const __safeCmd = \`e scr.color=0; e cfg.sandbox.grain=disk; e cfg.sandbox=true; \${cmd}\`;
  const args = ["-q0", "-c", __safeCmd];`
    );
    count++;
  } else {
    console.error(`Notice: expected r2Run args block not found in ${filePath}`);
  }

  if (resolveRe.test(patched)) {
    patched = patched.replace(
      resolveRe,
      () => `resolve(Buffer.concat(chunks).toString("utf8").replace(/\\0+$/g, ""));`
    );
    count++;
  } else {
    console.error(`Notice: expected r2Run resolve block not found in ${filePath}`);
  }

  if (decompRe.test(patched)) {
    patched = patched.replace(
      decompRe,
      () => `let out = await r2Run(\`s \${addr}; af; pdg\`, { binary: path, timeoutMs: 180000 });
      if (!out.trim()) {
        out = await r2Run(\`s \${addr}; af; pdc\`, { binary: path, timeoutMs: 180000 });
      }`
    );
    count++;
  } else {
    console.error(`Notice: expected r2_decompile block not found in ${filePath}`);
  }

  if (count > 0) {
    writeFileSync(filePath, patched, "utf8");
    console.log(`Patched ${filePath} (${count}/3 blocks updated)`);
  }
}

patchIndex(targetPath);
patchNativeR2(r2TargetPath);
