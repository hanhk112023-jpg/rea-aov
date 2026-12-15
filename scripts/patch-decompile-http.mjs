#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";

const targetPath = process.argv[2] ?? "/app/dist/index.js";
const source = readFileSync(targetPath, "utf8");

if (source.includes("/* __REA_MULTISESSION_PATCHED__ */")) {
  console.log("Already patched");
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

const replacement = `/* __REA_MULTISESSION_PATCHED__ */
          const __lastSeen = transports.__lastSeen ?? (transports.__lastSeen = new Map());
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
console.log(`Patched ${targetPath} for multi-session MCP HTTP`);
