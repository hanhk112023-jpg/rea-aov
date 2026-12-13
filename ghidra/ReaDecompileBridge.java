// Persistent single-function Ghidra headless decompiler bridge.
// Runs inside `analyzeHeadless ... -process <prog> -noanalysis -readOnly -postScript ReaDecompileBridge.java <port> <token>`.
//@category REA

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class ReaDecompileBridge extends HeadlessScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            throw new IllegalArgumentException("Expected args: <port> <token>");
        }
        int port = Integer.parseInt(args[0]);
        String token = args[1];

        if (currentProgram == null) {
            throw new IllegalStateException("currentProgram is null");
        }

        DecompInterface decomp = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        decomp.setOptions(opts);
        decomp.toggleCCode(true);
        decomp.toggleSyntaxTree(false);
        decomp.setSimplificationStyle("decompile");
        if (!decomp.openProgram(currentProgram)) {
            throw new IllegalStateException("DecompInterface.openProgram failed: " + decomp.getLastMessage());
        }

        int decompileCount = 0;

        try (Socket sock = new Socket(InetAddress.getLoopbackAddress(), port)) {
            sock.setTcpNoDelay(true);
            BufferedReader reader = new BufferedReader(
                new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
            BufferedWriter writer = new BufferedWriter(
                new OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8));

            String hello = "{\"type\":\"hello\""
                + ",\"token\":" + jsonStr(token)
                + ",\"program\":" + jsonStr(currentProgram.getName())
                + ",\"image_base\":" + jsonStr("0x" + currentProgram.getImageBase().toString())
                + ",\"language\":" + jsonStr(currentProgram.getLanguageID().getIdAsString())
                + "}";
            writer.write(hello);
            writer.newLine();
            writer.flush();

            String line;
            while ((line = reader.readLine()) != null) {
                if (line.trim().isEmpty()) {
                    continue;
                }
                Map<String, Object> req;
                try {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> parsed = (Map<String, Object>) JsonParser.parse(line);
                    req = parsed;
                } catch (Exception e) {
                    writer.write("{\"id\":0,\"ok\":false,\"error\":" + jsonStr("invalid json: " + e.getMessage()) + "}");
                    writer.newLine();
                    writer.flush();
                    continue;
                }

                long id = asLong(req.get("id"), 0L);
                String cmd = asString(req.get("cmd"), "");

                if ("shutdown".equals(cmd)) {
                    writer.write("{\"id\":" + id + ",\"ok\":true,\"shutdown\":true}");
                    writer.newLine();
                    writer.flush();
                    break;
                }

                if ("ping".equals(cmd)) {
                    writer.write("{\"id\":" + id + ",\"ok\":true,\"pong\":true}");
                    writer.newLine();
                    writer.flush();
                    continue;
                }

                if ("decompile".equals(cmd)) {
                    String resp = handleDecompile(id, req, decomp);
                    decompileCount++;
                    if (decompileCount % 20 == 0) {
                        decomp.flushCache();
                    }
                    writer.write(resp);
                    writer.newLine();
                    writer.flush();
                    continue;
                }

                writer.write("{\"id\":" + id + ",\"ok\":false,\"error\":" + jsonStr("unknown cmd: " + cmd) + "}");
                writer.newLine();
                writer.flush();
            }
        } finally {
            decomp.dispose();
            try {
                setHeadlessContinuationOption(HeadlessContinuationOption.ABORT);
            } catch (Throwable ignored) {
            }
        }
    }

    private String handleDecompile(long id, Map<String, Object> req, DecompInterface decomp) {
        String addrStr = asString(req.get("address"), "");
        int timeoutSec = (int) Math.max(5L, Math.min(900L, asLong(req.get("timeout_sec"), 75L)));
        long maxSize = asLong(req.get("max_size"), 0L);
        String nameHint = asString(req.get("name_hint"), "");
        List<String> symbolHints = asStringList(req.get("symbol_hints"));

        if (addrStr.isEmpty()) {
            return "{\"id\":" + id + ",\"ok\":false,\"error\":\"missing address\"}";
        }

        try {
            Address addr = resolveAddress(addrStr);
            if (addr == null) {
                return "{\"id\":" + id + ",\"ok\":false,\"requested_address\":" + jsonStr(addrStr)
                    + ",\"error\":" + jsonStr("address not in memory: " + addrStr) + "}";
            }

            long boundBytes = maxSize > 0L ? Math.max(4L, Math.min(65536L, maxSize)) : 16384L;
            AddressSet restricted = buildBoundedRange(addr, boundBytes);

            int tx = currentProgram.startTransaction("rea-decompile");
            boolean commit = false;
            try {
                applySymbolHints(symbolHints);

                Function func = getFunctionAt(addr);
                if (func == null) {
                    if (getInstructionAt(addr) == null) {
                        DisassembleCommand disCmd = new DisassembleCommand(addr, restricted, true);
                        disCmd.applyTo(currentProgram, monitor);
                    }
                    String cleanName = sanitizeName(nameHint);
                    CreateFunctionCmd fnCmd = cleanName.isEmpty()
                        ? new CreateFunctionCmd(addr)
                        : new CreateFunctionCmd(cleanName, addr, null, SourceType.USER_DEFINED);
                    fnCmd.applyTo(currentProgram, monitor);
                    func = getFunctionAt(addr);
                    if (func == null) {
                        func = getFunctionContaining(addr);
                    }
                }
                commit = true;

                if (func == null) {
                    return "{\"id\":" + id + ",\"ok\":false,\"requested_address\":" + jsonStr(addrStr)
                        + ",\"error\":" + jsonStr("could not create or find function at " + addrStr) + "}";
                }

                if (func.getBody() != null && !func.getBody().contains(addr) && !func.getEntryPoint().equals(addr)) {
                    return "{\"id\":" + id + ",\"ok\":false,\"requested_address\":" + jsonStr(addrStr)
                        + ",\"error\":" + jsonStr("function body at 0x" + func.getEntryPoint().toString()
                        + " does not contain requested address " + addrStr) + "}";
                }

                DecompileResults res = decomp.decompileFunction(func, timeoutSec, monitor);
                if (res == null || !res.decompileCompleted()) {
                    String errMsg = res != null ? res.getErrorMessage() : decomp.getLastMessage();
                    return "{\"id\":" + id + ",\"ok\":false,\"requested_address\":" + jsonStr(addrStr)
                        + ",\"error\":" + jsonStr("decompile failed: " + errMsg) + "}";
                }

                String cCode = res.getDecompiledFunction() != null
                    ? res.getDecompiledFunction().getC()
                    : "";
                String sig = res.getDecompiledFunction() != null
                    ? res.getDecompiledFunction().getSignature()
                    : func.getPrototypeString(false, false);

                List<String> calleesJson = new ArrayList<>();
                try {
                    Set<Function> called = func.getCalledFunctions(monitor);
                    for (Function cf : called) {
                        calleesJson.add("{\"name\":" + jsonStr(cf.getName())
                            + ",\"address\":" + jsonStr("0x" + cf.getEntryPoint().toString()) + "}");
                    }
                } catch (Throwable ignored) {
                }

                long bodySize = func.getBody() != null ? func.getBody().getNumAddresses() : 0L;
                return "{\"id\":" + id
                    + ",\"ok\":true"
                    + ",\"requested_address\":" + jsonStr(addrStr)
                    + ",\"name\":" + jsonStr(func.getName())
                    + ",\"entry_point\":" + jsonStr("0x" + func.getEntryPoint().toString())
                    + ",\"signature\":" + jsonStr(sig != null ? sig : "")
                    + ",\"size\":" + bodySize
                    + ",\"c_code\":" + jsonStr(cCode != null ? cCode : "")
                    + ",\"callees\":[" + String.join(",", calleesJson) + "]"
                    + "}";
            } finally {
                currentProgram.endTransaction(tx, commit);
            }
        } catch (Exception e) {
            return "{\"id\":" + id + ",\"ok\":false,\"requested_address\":" + jsonStr(addrStr)
                + ",\"error\":" + jsonStr(e.getClass().getSimpleName() + ": " + e.getMessage()) + "}";
        }
    }

    private AddressSet buildBoundedRange(Address start, long boundBytes) {
        Address endAddr = start;
        try {
            endAddr = start.add(boundBytes - 1L);
            if (endAddr.compareTo(start) < 0) {
                endAddr = start;
            }
        } catch (Throwable ignored) {
            endAddr = start;
        }
        try {
            var block = currentProgram.getMemory().getBlock(start);
            if (block != null) {
                Address blkEnd = block.getEnd();
                if (blkEnd != null && (endAddr.compareTo(blkEnd) > 0 || endAddr.equals(start))) {
                    if (endAddr.compareTo(blkEnd) > 0) {
                        endAddr = blkEnd;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        if (endAddr.compareTo(start) < 0) {
            endAddr = start;
        }
        return new AddressSet(start, endAddr);
    }

    private Address resolveAddress(String addrStr) {
        String clean = addrStr.trim();
        if (clean.startsWith("0x") || clean.startsWith("0X")) {
            clean = clean.substring(2);
        }
        long val = Long.parseUnsignedLong(clean, 16);
        Address spaceBase = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(val);
        if (currentProgram.getMemory().contains(spaceBase)) {
            return spaceBase;
        }
        Address rel = currentProgram.getImageBase().add(val);
        if (currentProgram.getMemory().contains(rel)) {
            return rel;
        }
        return null;
    }

    private void applySymbolHints(List<String> hints) {
        if (hints == null || hints.isEmpty()) {
            return;
        }
        SymbolTable symTab = currentProgram.getSymbolTable();
        for (String h : hints) {
            int eq = h.indexOf('=');
            if (eq <= 0 || eq >= h.length() - 1) {
                continue;
            }
            String addrPart = h.substring(0, eq).trim();
            String symName = sanitizeName(h.substring(eq + 1));
            if (symName.isEmpty()) {
                continue;
            }
            try {
                Address a = resolveAddress(addrPart);
                if (a == null) {
                    continue;
                }
                Symbol primary = symTab.getPrimarySymbol(a);
                if (primary == null || primary.getSource() == SourceType.DEFAULT) {
                    symTab.createLabel(a, symName, SourceType.USER_DEFINED);
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static String sanitizeName(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < raw.length() && i < 160; i++) {
            char c = raw.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '$') {
                sb.append(c);
            } else if (c == '-' || c == '+' || c == ':' || c == ' ' || c == '[' || c == ']') {
                sb.append('_');
            }
        }
        String out = sb.toString().replaceAll("_+", "_");
        if (out.isEmpty()) {
            return "";
        }
        if (out.charAt(0) >= '0' && out.charAt(0) <= '9') {
            out = "_" + out;
        }
        return out;
    }

    private static String asString(Object o, String def) {
        return o instanceof String ? (String) o : def;
    }

    private static long asLong(Object o, long def) {
        if (o instanceof Number) {
            return ((Number) o).longValue();
        }
        return def;
    }

    private static List<String> asStringList(Object o) {
        List<String> out = new ArrayList<>();
        if (o instanceof List<?>) {
            for (Object item : (List<?>) o) {
                if (item instanceof String) {
                    out.add((String) item);
                }
            }
        }
        return out;
    }

    private static String jsonStr(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder(s.length() + 16);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    // Minimal dependency-free JSON parser
    private static final class JsonParser {
        private final String src;
        private int pos;

        private JsonParser(String src) {
            this.src = src;
        }

        static Object parse(String s) {
            JsonParser p = new JsonParser(s);
            Object v = p.readValue();
            p.skipWs();
            return v;
        }

        private void skipWs() {
            while (pos < src.length() && Character.isWhitespace(src.charAt(pos))) {
                pos++;
            }
        }

        private Object readValue() {
            skipWs();
            if (pos >= src.length()) {
                throw new IllegalArgumentException("Unexpected end of JSON");
            }
            char c = src.charAt(pos);
            if (c == '{') return readObject();
            if (c == '[') return readArray();
            if (c == '"') return readString();
            if (c == 't' && src.startsWith("true", pos)) { pos += 4; return Boolean.TRUE; }
            if (c == 'f' && src.startsWith("false", pos)) { pos += 5; return Boolean.FALSE; }
            if (c == 'n' && src.startsWith("null", pos)) { pos += 4; return null; }
            if (c == '-' || (c >= '0' && c <= '9')) return readNumber();
            throw new IllegalArgumentException("Unexpected char '" + c + "' at " + pos);
        }

        private Map<String, Object> readObject() {
            Map<String, Object> map = new LinkedHashMap<>();
            pos++; // '{'
            skipWs();
            if (pos < src.length() && src.charAt(pos) == '}') {
                pos++;
                return map;
            }
            while (pos < src.length()) {
                skipWs();
                String key = readString();
                skipWs();
                if (pos >= src.length() || src.charAt(pos) != ':') {
                    throw new IllegalArgumentException("Expected ':' at " + pos);
                }
                pos++;
                Object val = readValue();
                map.put(key, val);
                skipWs();
                if (pos < src.length() && src.charAt(pos) == ',') {
                    pos++;
                } else if (pos < src.length() && src.charAt(pos) == '}') {
                    pos++;
                    return map;
                } else {
                    throw new IllegalArgumentException("Expected ',' or '}' at " + pos);
                }
            }
            throw new IllegalArgumentException("Unterminated object");
        }

        private List<Object> readArray() {
            List<Object> list = new ArrayList<>();
            pos++; // '['
            skipWs();
            if (pos < src.length() && src.charAt(pos) == ']') {
                pos++;
                return list;
            }
            while (pos < src.length()) {
                list.add(readValue());
                skipWs();
                if (pos < src.length() && src.charAt(pos) == ',') {
                    pos++;
                } else if (pos < src.length() && src.charAt(pos) == ']') {
                    pos++;
                    return list;
                } else {
                    throw new IllegalArgumentException("Expected ',' or ']' at " + pos);
                }
            }
            throw new IllegalArgumentException("Unterminated array");
        }

        private String readString() {
            if (src.charAt(pos) != '"') {
                throw new IllegalArgumentException("Expected '\"' at " + pos);
            }
            pos++;
            StringBuilder sb = new StringBuilder();
            while (pos < src.length()) {
                char c = src.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c == '\\') {
                    if (pos >= src.length()) {
                        throw new IllegalArgumentException("Unterminated escape");
                    }
                    char e = src.charAt(pos++);
                    switch (e) {
                        case '"': sb.append('"'); break;
                        case '\\': sb.append('\\'); break;
                        case '/': sb.append('/'); break;
                        case 'b': sb.append('\b'); break;
                        case 'f': sb.append('\f'); break;
                        case 'n': sb.append('\n'); break;
                        case 'r': sb.append('\r'); break;
                        case 't': sb.append('\t'); break;
                        case 'u':
                            String hex = src.substring(pos, pos + 4);
                            pos += 4;
                            sb.append((char) Integer.parseInt(hex, 16));
                            break;
                        default: sb.append(e); break;
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated string");
        }

        private Number readNumber() {
            int start = pos;
            while (pos < src.length()) {
                char c = src.charAt(pos);
                if ((c >= '0' && c <= '9') || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E') {
                    pos++;
                } else {
                    break;
                }
            }
            String num = src.substring(start, pos);
            if (num.contains(".") || num.contains("e") || num.contains("E")) {
                return Double.parseDouble(num);
            }
            return Long.parseLong(num);
        }
    }
}
