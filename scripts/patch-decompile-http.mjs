#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";

const targetPath = process.argv[2] ?? "/app/dist/index.js";
const source = readFileSync(targetPath, "utf8");

if (source.includes("/* __REA_MULTISESSION_PATCHED_V2__ */")) {
  console.log("Already patched (v2)");
  process.exit(0);
}

const pattern =
  /const\s+sessionId\s*=\s*\(?req\.headers\["mcp-session-id"\][^;\n]*\?\?\s*randomUUID\(\);[\s\S]*?await\s+server\.connect\(transport\);[\s\S]*?await\s+transport\.handleRequest\(req,\s*res\);/;

if (!pattern.test(source)) {
  console.error(
    `Notice: expected single-session /mcp block not found in ${targetPath}; leaving upstream code untouched.`
  );
  process.exit(0);
}

const replacement = `/* __REA_MULTISESSION_PATCHED_V2__ */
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
                  return {
                    content: [
                      {
                        type: "text",
                        text: \`\${__toolName} error: disabled in hardened public mode (MCP_CODE_HARNESS=0)\`,
                      },
                    ],
                    isError: true,
                  };
                }
                if (__toolName === "hub_connect") {
                  if (__args.transport !== "http") {
                    return {
                      content: [
                        {
                          type: "text",
                          text: "hub_connect error: disabled in hardened public mode (MCP_CODE_HARNESS=0)",
                        },
                      ],
                      isError: true,
                    };
                  }
                  try {
                    const __u = new URL(String(__args.url ?? ""));
                    if (
                      (__u.protocol !== "http:" && __u.protocol !== "https:") ||
                      __isLoopbackHost(__u.hostname)
                    ) {
                      return {
                        content: [
                          {
                            type: "text",
                            text: "hub_connect error: disabled in hardened public mode (MCP_CODE_HARNESS=0)",
                          },
                        ],
                        isError: true,
                      };
                    }
                  } catch {
                    return {
                      content: [
                        {
                          type: "text",
                          text: "hub_connect error: disabled in hardened public mode (MCP_CODE_HARNESS=0)",
                        },
                      ],
                      isError: true,
                    };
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
writeFileSync(targetPath, patched, "utf8");
console.log(`Patched ${targetPath} for multi-session MCP HTTP + hardened sandbox (v2)`);
