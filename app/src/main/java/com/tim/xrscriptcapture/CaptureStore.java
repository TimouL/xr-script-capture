package com.tim.xrscriptcapture;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Writes captured scripts to the shared dir and keeps an index.
 *
 * Dir: /sdcard/Android/media/com.eg.android.AlipayGphone/XRScriptCapture/
 * (Alipay's own external media dir — the module runs inside Alipay's
 * process, so it can write here natively.)
 *
 * Files: <sanitized-name>_<md5-8>.<js|bin>
 * Index: index.jsonl, one JSON object per line:
 *   {time, timeStr, hook, name, size, md5, kind, file}
 * kind: "js" (readable text), "bin" (suspected bytecode), "trigger" (rj3.E
 * event, no file), "rpc" (requestString 返回值抓取，见 captureRpc)。
 *
 * RPC 抓取（v1.6）：hook XR 的共享 RPC 入口 ob.F，只记录白名单 op 的
 * op + 入参 + 原始响应。注意 RPC 记录不走 MD5 去重——同一次调用即使
 * 响应字节相同也是独立事件；量级改由白名单 + 单 op 每日上限 + 每日
 * 总字节上限控制（见 RPC_* 常量）。
 */
public final class CaptureStore {

    private CaptureStore() {
    }

    public static final File DIR = new File(
            "/sdcard/Android/media/com.eg.android.AlipayGphone/XRScriptCapture");
    private static final File INDEX = new File(DIR, "index.jsonl");
    /** Human-readable module diary, shown in the app's diagnostics view. */
    private static final File STATUS = new File(DIR, "status.log");
    private static final int MAX_STATUS_LINES = 200;

    /** Re-entry guard: file I/O inside a class-load hook must not re-log. */
    private static final ThreadLocal<Boolean> writingStatus = new ThreadLocal<>();

    /** Append one diagnostics line ("HH:mm:ss msg") to status.log. Never throws. */
    public static void status(String msg) {
        if (msg == null || Boolean.TRUE.equals(writingStatus.get())) {
            return;
        }
        writingStatus.set(Boolean.TRUE);
        synchronized (CaptureStore.class) {
            try {
                if (!DIR.exists() && !DIR.mkdirs() && !DIR.exists()) {
                    return; // not writable from this process (e.g. not Alipay)
                }
                String line = TS.format(new Date()) + " " + msg + "\n";
                // Cap the file: rewrite with only the tail when it grows past the limit.
                if (STATUS.exists() && STATUS.length() > 64 * 1024) {
                    String tail = readTail(STATUS, MAX_STATUS_LINES / 2);
                    try (OutputStreamWriter w = new OutputStreamWriter(
                            new FileOutputStream(STATUS, false), StandardCharsets.UTF_8)) {
                        w.write(tail);
                    }
                }
                try (OutputStreamWriter w = new OutputStreamWriter(
                        new FileOutputStream(STATUS, true), StandardCharsets.UTF_8)) {
                    w.write(line);
                }
            } catch (Throwable ignored) {
            } finally {
                writingStatus.set(Boolean.FALSE);
            }
        }
    }

    /** Last N lines of status.log for the diagnostics view ("" when none). */
    public static String readStatus(int maxLines) {
        if (!STATUS.exists()) {
            return "";
        }
        return readTail(STATUS, maxLines);
    }

    private static String readTail(File f, int maxLines) {
        try (BufferedReader r = new BufferedReader(
                new InputStreamReader(new FileInputStream(f), StandardCharsets.UTF_8))) {
            java.util.ArrayDeque<String> q = new java.util.ArrayDeque<>();
            String line;
            while ((line = r.readLine()) != null) {
                q.addLast(line);
                while (q.size() > maxLines) {
                    q.removeFirst();
                }
            }
            StringBuilder sb = new StringBuilder();
            for (String l : q) {
                sb.append(l).append('\n');
            }
            return sb.toString();
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static final Set<String> seenMd5 = new HashSet<>();
    private static final Map<String, Long> lastTrigger = new HashMap<>();
    private static boolean indexLoaded = false;

    private static final SimpleDateFormat TS =
            new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault());

    /** Capture raw bytes (from p01.b / getModuleBytecode / execute). */
    public static void capture(String hook, String name, byte[] data) {
        if (data == null || data.length == 0) {
            return;
        }
        synchronized (CaptureStore.class) {
            try {
                ensureDir();
                String md5 = md5Hex(data);
                if (!seenMd5.add(md5)) {
                    return; // already captured
                }
                boolean text = looksLikeText(data);
                String ext = text ? "js" : "bin";
                String fileName = fileNameFor(name, md5, ext);
                writeFile(new File(DIR, fileName), data);
                appendIndex(hook, name, data.length, md5, text ? "js" : "bin", fileName);
            } catch (Throwable t) {
                HookEntry.log("capture failed (" + hook + "): " + t);
            }
        }
    }

    /** Capture a String (from QuickJS compile/evaluate or decode helpers). */
    public static void captureText(String hook, String name, String text) {
        if (text == null || text.isEmpty()) {
            return;
        }
        try {
            capture(hook, name, text.getBytes(StandardCharsets.UTF_8));
        } catch (Throwable ignored) {
        }
    }

    /** Record an rj3.E trigger event (no bytes, no file). At most one entry
     * per script name per 60 s to keep the index readable. */
    public static void logTrigger(String hook, String name) {
        if (name == null) {
            name = "";
        }
        synchronized (CaptureStore.class) {
            try {
                ensureDir();
                long now = System.currentTimeMillis();
                Long last = lastTrigger.get(name);
                if (last != null && now - last < 60_000L) {
                    return;
                }
                lastTrigger.put(name, now);
                appendIndex(hook, name, 0, "", "trigger", "");
            } catch (Throwable ignored) {
            }
        }
    }

    // ---- RPC 返回值抓取（v1.6） ----

    /**
     * 默认只抓这些 op 的返回值（代码内可扩展白名单；无 UI 配置页）。
     * 覆盖本次目标：农场 refinedOperation 多阶段任务 + adtask 互动
     * create/finish（丰收扩展与活动获得同属这一族）。
     */
    public static final Set<String> RPC_OP_WHITELIST = new HashSet<>(Arrays.asList(
            "com.alipay.antorchard.refinedOperation",
            "com.alipay.adtask.biz.mobilegw.service.interaction.create",
            "com.alipay.adtask.biz.mobilegw.service.interaction.finish"));
    /** 单 op 每日最多记录条数（refinedOperation 一轮约 50 次调用，留足余量）。 */
    public static final int MAX_RPC_PER_OP_PER_DAY = 200;
    /** 每日 RPC 记录总字节上限（硬防护，超了当天不再写）。 */
    public static final long MAX_RPC_DAY_BYTES = 20L * 1024 * 1024;
    /** 单条记录字节上限（viewer 单文件上限 512KB，留余量）。 */
    public static final int MAX_RPC_RECORD_BYTES = 256 * 1024;
    private static final int MAX_RPC_RESPONSE_BYTES = 200 * 1024;
    private static final int MAX_RPC_PARAMS_BYTES = 20 * 1024;
    private static final int MAX_RPC_META_BYTES = 1024;

    private static final SimpleDateFormat RPC_DAY =
            new SimpleDateFormat("yyyy-MM-dd", Locale.US);
    private static final SimpleDateFormat RPC_TS =
            new SimpleDateFormat("yyyyMMdd-HHmmss-SSS", Locale.US);
    private static String rpcDay = "";
    private static final Map<String, Integer> rpcDayCount = new HashMap<>();
    private static long rpcDayBytes = 0;
    private static final AtomicInteger rpcSeq = new AtomicInteger(0);

    /** hook 侧先判断，避免白名单外的调用走到字段读取之后。 */
    public static boolean isRpcOpWhitelisted(String op) {
        return op != null && RPC_OP_WHITELIST.contains(op);
    }

    /**
     * 记录一条 RPC 调用：op + 入参 + 原始响应，写成一个 JSON 文本文件，
     * index 里 kind="rpc"、name=op。每条调用都是独立事件，不做 MD5 去重。
     * 量级防护（都在 CaptureStore.class 锁内）：白名单 → 单 op 每日上限
     * → 每日总字节上限；字段先按字节截断，整条再卡 256KB。
     */
    public static void captureRpc(String hook, String op, String params,
                                  String meta, String response) {
        if (op == null || response == null || response.isEmpty()) {
            return;
        }
        synchronized (CaptureStore.class) {
            try {
                ensureDir();
                String today = RPC_DAY.format(new Date());
                if (!today.equals(rpcDay)) {
                    rpcDay = today;
                    rpcDayCount.clear();
                    rpcDayBytes = 0;
                }
                if (!RPC_OP_WHITELIST.contains(op)) {
                    return;
                }
                Integer n = rpcDayCount.get(op);
                int count = n == null ? 0 : n.intValue();
                if (count >= MAX_RPC_PER_OP_PER_DAY) {
                    return;
                }
                String record = buildRpcRecord(op, params, meta, response);
                byte[] data = record.getBytes(StandardCharsets.UTF_8);
                if (data.length > MAX_RPC_RECORD_BYTES) {
                    // 字段已按字节截断，理论上到不了这里；万一超了直接截断
                    // 整条（JSON 可能不完整，但文件仍可读、索引 size 真实）。
                    byte[] cut = new byte[MAX_RPC_RECORD_BYTES];
                    System.arraycopy(data, 0, cut, 0, MAX_RPC_RECORD_BYTES);
                    data = cut;
                }
                if (rpcDayBytes + data.length > MAX_RPC_DAY_BYTES) {
                    return;
                }
                String md5 = md5Hex(data);
                String fileName = rpcFileName(op);
                writeFile(new File(DIR, fileName), data);
                appendIndex(hook, op, data.length, md5, "rpc", fileName);
                rpcDayCount.put(op, count + 1);
                rpcDayBytes += data.length;
            } catch (Throwable t) {
                HookEntry.log("captureRpc failed (" + hook + "): " + t);
            }
        }
    }

    private static String buildRpcRecord(String op, String params,
                                         String meta, String response) {
        String p = truncateBytes(params, MAX_RPC_PARAMS_BYTES, "\n...[params truncated]");
        String m = truncateBytes(meta, MAX_RPC_META_BYTES, "...[truncated]");
        String r = truncateBytes(response, MAX_RPC_RESPONSE_BYTES, "\n...[response truncated]");
        StringBuilder sb = new StringBuilder();
        sb.append("{\"op\":\"").append(jsonEsc(op)).append("\"");
        sb.append(",\"params\":\"").append(jsonEsc(p)).append("\"");
        sb.append(",\"meta\":\"").append(jsonEsc(m)).append("\"");
        sb.append(",\"response\":\"").append(jsonEsc(r)).append("\"}");
        return sb.toString();
    }

    /** 按 UTF-8 字节截断，不切断多字节字符；超长时追加标记。 */
    private static String truncateBytes(String s, int maxBytes, String marker) {
        if (s == null) {
            return "";
        }
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        if (b.length <= maxBytes) {
            return s;
        }
        int n = maxBytes;
        while (n > 0 && (b[n] & 0xC0) == 0x80) {
            n--; // 退到被切断字符的起始字节之前
        }
        return new String(b, 0, n, StandardCharsets.UTF_8) + marker;
    }

    private static String rpcFileName(String op) {
        String base = op.replaceAll("[^A-Za-z0-9._-]+", "_");
        if (base.length() > 50) {
            base = base.substring(0, 50);
        }
        return "rpc_" + base + "_" + RPC_TS.format(new Date())
                + "_" + rpcSeq.incrementAndGet() + ".js";
    }

    private static String jsonEsc(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':
                    sb.append("\\\"");
                    break;
                case '\\':
                    sb.append("\\\\");
                    break;
                case '\n':
                    sb.append("\\n");
                    break;
                case '\r':
                    sb.append("\\r");
                    break;
                case '\t':
                    sb.append("\\t");
                    break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format(Locale.US, "\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }

    // ---- internals ----

    private static void ensureDir() {
        if (!indexLoaded) {
            indexLoaded = true;
            loadSeenFromIndex();
        }
        if (!DIR.exists()) {
            DIR.mkdirs();
        }
    }

    /** Rebuild the dedup set from previous runs' index so a restart does not
     * re-dump scripts captured earlier. */
    private static void loadSeenFromIndex() {
        if (!INDEX.exists()) {
            return;
        }
        try (BufferedReader r = new BufferedReader(
                new InputStreamReader(new FileInputStream(INDEX), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) {
                String md5 = extractField(line, "md5");
                if (md5 != null && !md5.isEmpty()) {
                    seenMd5.add(md5);
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static String extractField(String json, String key) {
        String needle = "\"" + key + "\":\"";
        int i = json.indexOf(needle);
        if (i < 0) {
            return null;
        }
        int start = i + needle.length();
        int end = json.indexOf('"', start);
        return end > start ? json.substring(start, end) : null;
    }

    private static void writeFile(File f, byte[] data) throws Exception {
        try (FileOutputStream out = new FileOutputStream(f)) {
            out.write(data);
        }
    }

    private static void appendIndex(String hook, String name, int size,
                                    String md5, String kind, String file) throws Exception {
        long now = System.currentTimeMillis();
        String line = "{\"time\":" + now
                + ",\"timeStr\":\"" + TS.format(new Date(now)) + "\""
                + ",\"hook\":\"" + esc(hook) + "\""
                + ",\"name\":\"" + esc(name == null ? "" : name) + "\""
                + ",\"size\":" + size
                + ",\"md5\":\"" + md5 + "\""
                + ",\"kind\":\"" + kind + "\""
                + ",\"file\":\"" + esc(file) + "\"}\n";
        try (OutputStreamWriter w = new OutputStreamWriter(
                new FileOutputStream(INDEX, true), StandardCharsets.UTF_8)) {
            w.write(line);
        }
    }

    private static String fileNameFor(String name, String md5, String ext) {
        String base = name == null ? "" : name.replaceAll("[^A-Za-z0-9._-]+", "_");
        if (base.isEmpty()) {
            base = "script";
        }
        if (base.length() > 60) {
            base = base.substring(0, 60);
        }
        return base + "_" + md5.substring(0, 8) + "." + ext;
    }

    /** Heuristic: decode as UTF-8 and check the share of control chars.
     * Script source is plain text; compiled QuickJS bytecode is binary. */
    private static boolean looksLikeText(byte[] data) {
        int n = Math.min(data.length, 4096);
        String s = new String(data, 0, n, StandardCharsets.UTF_8);
        int control = 0;
        int total = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            total++;
            if (Character.isISOControl(c) && c != '\n' && c != '\r' && c != '\t') {
                control++;
            }
        }
        return total > 0 && (control * 100 / total) < 2;
    }

    private static String md5Hex(byte[] data) throws Exception {
        MessageDigest d = MessageDigest.getInstance("MD5");
        byte[] h = d.digest(data);
        StringBuilder sb = new StringBuilder(32);
        for (byte b : h) {
            sb.append(String.format(Locale.US, "%02x", b & 0xff));
        }
        return sb.toString();
    }

    private static String esc(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\n", "\\n").replace("\r", "\\r");
    }
}
