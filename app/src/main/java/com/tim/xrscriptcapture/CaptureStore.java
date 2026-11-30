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
 * event, no file), "rpc" (requestString 返回值抓取，见 captureRpc),
 * "xlight" (BaseTaskRpcCall.xlightPlugin 调用记录，见 captureXlight),
 * "h5" (WebView 页面 URL 记录，见 captureH5)。
 *
 * RPC 抓取（v1.6）：hook XR 的共享 RPC 入口 ob.F，只记录白名单 op 的
 * op + 入参 + 原始响应。注意 RPC 记录不走 MD5 去重——同一次调用即使
 * 响应字节相同也是独立事件；量级改由白名单 + 单 op 每日上限 + 每日
 * 总字节上限控制（见 RPC_* 常量）。v1.9：农场50条不限量开关开着且落在
 * 定时窗口内时，三个上限全部放开（见 isFarmUncapped）。
 *
 * xlight / H5 记录（v1.7）：只写 index，不写文件——记录本身很小，
 * 全部信息都在 index 的 name 字段里（场景码/任务类型/结果、方法+URL）。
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
        if (data == null || data.length == 0 || !isWithinWindow()) {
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
        if (!isWithinWindow()) {
            return;
        }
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
     * create/finish（丰收扩展与活动获得同属这一族）+ xlightPlugin facade
     *（v1.8：响应里的 playingResult.playingBizId 是 xlight 任务 id 的唯一来源，
     * 只看 ii3.call 入参看不到它）。facade 一轮约 50 次，农场 xlight 任务
     * 按天去重，200 条/op/天够用。
     */
    public static final Set<String> RPC_OP_WHITELIST = new HashSet<>(Arrays.asList(
            "com.alipay.antorchard.refinedOperation",
            "com.alipay.adtask.biz.mobilegw.service.interaction.create",
            "com.alipay.adtask.biz.mobilegw.service.interaction.finish",
            "com.alipay.adexchange.ad.facade.xlightPlugin"));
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
     * v1.9：农场50条不限量生效时（isFarmUncapped），三个上限全部跳过，
     * 响应存全文；入参/附加串的截断不变。
     */
    public static void captureRpc(String hook, String op, String params,
                                  String meta, String response) {
        if (op == null || response == null || response.isEmpty() || !isWithinWindow()) {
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
                boolean uncapped = isFarmUncapped();
                Integer n = rpcDayCount.get(op);
                int count = n == null ? 0 : n.intValue();
                if (!uncapped && count >= MAX_RPC_PER_OP_PER_DAY) {
                    return;
                }
                String record = buildRpcRecord(op, params, meta, response, uncapped);
                byte[] data = record.getBytes(StandardCharsets.UTF_8);
                if (!uncapped && data.length > MAX_RPC_RECORD_BYTES) {
                    // 字段已按字节截断，理论上到不了这里；万一超了直接截断
                    // 整条（JSON 可能不完整，但文件仍可读、索引 size 真实）。
                    byte[] cut = new byte[MAX_RPC_RECORD_BYTES];
                    System.arraycopy(data, 0, cut, 0, MAX_RPC_RECORD_BYTES);
                    data = cut;
                }
                if (!uncapped && rpcDayBytes + data.length > MAX_RPC_DAY_BYTES) {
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
                                         String meta, String response, boolean uncapped) {
        String p = truncateBytes(params, MAX_RPC_PARAMS_BYTES, "\n...[params truncated]");
        String m = truncateBytes(meta, MAX_RPC_META_BYTES, "...[truncated]");
        // 不限量时响应存全文，不截断：playingBizId 在 facade 响应最末尾，
        // 200KB 截断会把它切掉。入参/附加串的截断不受不限量影响。
        String r = uncapped
                ? (response == null ? "" : response)
                : truncateBytes(response, MAX_RPC_RESPONSE_BYTES, "\n...[response truncated]");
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

    // ---- xlightPlugin 调用记录（v1.7） ----

    /** xlightPlugin 每日最多记录条数（农场广告任务约 50 次/天，留足余量）。 */
    public static final int MAX_XLIGHT_PER_DAY = 500;
    private static String xlightDay = "";
    private static int xlightDayCount = 0;

    /**
     * 记录一次 BaseTaskRpcCall.xlightPlugin 调用：场景码 + 任务类型 +
     * boolean 返回值。只写 index（kind="xlight"，file 为空），不写文件——
     * 全部信息都在 name 里，时间戳由 index 自带。量级防护：每日上限。
     */
    public static void captureXlight(String sceneCode, String taskType, String result) {
        if (!isWithinWindow()) {
            return;
        }
        synchronized (CaptureStore.class) {
            try {
                ensureDir();
                String today = RPC_DAY.format(new Date());
                if (!today.equals(xlightDay)) {
                    xlightDay = today;
                    xlightDayCount = 0;
                }
                if (xlightDayCount >= MAX_XLIGHT_PER_DAY) {
                    return;
                }
                String name = "scene=" + safe(sceneCode) + " type=" + safe(taskType)
                        + " result=" + safe(result);
                if (name.length() > 200) {
                    name = name.substring(0, 200);
                }
                appendIndex("xlightPlugin", name, 0, "", "xlight", "");
                xlightDayCount++;
            } catch (Throwable t) {
                HookEntry.log("captureXlight failed: " + t);
            }
        }
    }

    // ---- WebView URL 记录（v1.7） ----

    /**
     * 只记与农场/广告相关的 URL（含任一标记，不区分大小写；其余丢弃）。
     * 标记取自已确认的农场广告任务页面形态：yuyan 多阶段任务页
     * （multi-stage-task.html?spaceCodeFeeds=…）、农场与 adtask 相关地址。
     */
    public static final String[] H5_URL_MARKERS = {
            "yuyan", "multi-stage-task", "spaceCodeFeeds",
            "antorchard", "antfarm", "adtask"};
    /** H5 记录每日最多条数。 */
    public static final int MAX_H5_PER_DAY = 2000;
    /** 同一 URL 60 秒内只记一次（shouldInterceptRequest 会对每个子资源各触发一次）。 */
    private static final long H5_SAME_URL_MIN_INTERVAL_MS = 60_000L;
    private static String h5Day = "";
    private static int h5DayCount = 0;
    private static final Map<String, Long> lastH5 = new HashMap<>();

    /** hook 侧先判断，避免无关 URL 走到记录逻辑。 */
    public static boolean isH5UrlWanted(String url) {
        if (url == null || url.isEmpty()) {
            return false;
        }
        String lower = url.toLowerCase(Locale.US);
        for (String m : H5_URL_MARKERS) {
            if (lower.contains(m)) {
                return true;
            }
        }
        return false;
    }

    /**
     * 记录一次 WebView 页面/资源加载：HTTP 方法 + URL。只记 URL，不读 body、
     * 不拦截、不改返回值。只写 index（kind="h5"，file 为空），name 为
     * "<方法> <URL>"（过长截断）。量级防护：URL 过滤 → 同 URL 60 秒节流 →
     * 每日上限。
     */
    public static void captureH5(String method, String url) {
        if (!isWithinWindow() || !isH5UrlWanted(url)) {
            return;
        }
        synchronized (CaptureStore.class) {
            try {
                ensureDir();
                String today = RPC_DAY.format(new Date());
                if (!today.equals(h5Day)) {
                    h5Day = today;
                    h5DayCount = 0;
                    lastH5.clear();
                }
                if (h5DayCount >= MAX_H5_PER_DAY) {
                    return;
                }
                long now = System.currentTimeMillis();
                Long last = lastH5.get(url);
                if (last != null && now - last < H5_SAME_URL_MIN_INTERVAL_MS) {
                    return;
                }
                lastH5.put(url, now);
                String name = (method == null || method.isEmpty() ? "?" : method)
                        + " " + url;
                if (name.length() > 300) {
                    name = name.substring(0, 300);
                }
                appendIndex("H5", name, 0, "", "h5", "");
                h5DayCount++;
            } catch (Throwable t) {
                HookEntry.log("captureH5 failed: " + t);
            }
        }
    }

    // ---- ob.F op 点名册（v1.7，防翻车诊断） ----

    /**
     * ob.F 每次调用只记 op 名与次数，不记参数、不记响应。用来回答
     * "refinedOperation 到底走没走 ob.F"——字段映射万一错了，白名单筛
     * 不对，点名册里能立刻看出来。落盘文件 rpc_census_<日期>_<pid>.json，
     * 只含 op 名与次数（另带 pid 字段）；每累计 100 次或每 60 秒刷一次（先到者为准，
     * 进程随时可能被杀，间隔不能太长）。
     * v1.8：每进程一个文件——v1.7 是所有进程共用一个 rpc_census_<日期>.json、
     * 整文件覆盖写，后刷盘的进程会把先刷的盖掉（2026-11-30 的文件 62 个 op 里
     * 缺 refinedOperation、interaction.*，尽管三者都走过 ob.F）。看全量时把
     * 同日期的各 pid 文件加总。日期是 UTC（与 index.jsonl 的 timeStr 一致）。
     */
    private static final int CENSUS_FLUSH_EVERY_CALLS = 100;
    private static final long CENSUS_FLUSH_EVERY_MS = 60_000L;
    private static String censusDay = "";
    private static final Map<String, Integer> rpcCensus = new HashMap<>();
    private static int censusSinceFlush = 0;
    private static long censusLastFlush = 0;

    /** 在 ob.F after-hook 里、白名单判断之外调用；op 取不到或不是 String 时跳过。 */
    public static void noteRpcOp(String op) {
        if (op == null || op.isEmpty() || !isWithinWindow()) {
            return;
        }
        synchronized (CaptureStore.class) {
            try {
                String today = RPC_DAY.format(new Date());
                if (!today.equals(censusDay)) {
                    censusDay = today;
                    rpcCensus.clear();
                    censusSinceFlush = 0;
                    censusLastFlush = 0;
                }
                Integer n = rpcCensus.get(op);
                rpcCensus.put(op, (n == null ? 0 : n.intValue()) + 1);
                censusSinceFlush++;
                long now = System.currentTimeMillis();
                if (censusSinceFlush >= CENSUS_FLUSH_EVERY_CALLS
                        || now - censusLastFlush >= CENSUS_FLUSH_EVERY_MS) {
                    flushCensusLocked(now);
                }
            } catch (Throwable ignored) {
            }
        }
    }

    /** 调用方已持有 CaptureStore.class 锁；只写小文件，不记日志（避免重入）。 */
    private static void flushCensusLocked(long now) {
        try {
            ensureDir();
            StringBuilder sb = new StringBuilder();
            sb.append("{\"date\":\"").append(censusDay).append("\"");
            sb.append(",\"pid\":").append(android.os.Process.myPid());
            sb.append(",\"updated\":\"").append(TS.format(new Date(now))).append("\"");
            sb.append(",\"ops\":{");
            boolean first = true;
            for (Map.Entry<String, Integer> e : rpcCensus.entrySet()) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                sb.append("\"").append(jsonEsc(e.getKey())).append("\":")
                        .append(e.getValue().intValue());
            }
            sb.append("}}");
            File f = new File(DIR, "rpc_census_" + censusDay + "_"
                    + android.os.Process.myPid() + ".json");
            writeFile(f, sb.toString().getBytes(StandardCharsets.UTF_8));
            censusSinceFlush = 0;
            censusLastFlush = now;
        } catch (Throwable ignored) {
        }
    }

    private static String safe(String s) {
        return s == null ? "" : s;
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

    // ---- 定时抓取设置（v1.7） ----

    /**
     * 定时抓取设置文件：UI（模块 App 进程）写，hook（支付宝进程）读。
     * 格式：{"enabled":true,"start":"00:00","end":"02:00","farmUncapped":false}，
     * 时间均为设备本地时间 HH:mm。v1.9 的 farmUncapped：农场50条不限量，
     * 只在定时窗口内生效（见 isFarmUncapped）。
     * hook 侧缓存设置，每 60 秒检查一次文件 mtime，变了才重读；设置变更最迟 60 秒后生效。
     * 文件缺失、损坏或开关关闭时均为全天抓取（v1.6 行为）。
     */
    public static final File SETTINGS_FILE = new File(DIR, "capture_settings.json");
    private static final long SETTINGS_RECHECK_MS = 60_000L;
    private static boolean settingsEnabled = false;
    private static boolean settingsFarmUncapped = false;
    private static int settingsStartMin = 0;
    private static int settingsEndMin = 0;
    private static long settingsLastCheckMs = 0;
    private static long settingsFileMtime = -1;
    /** 上次写入 status.log 的设置摘要，避免重复刷屏。 */
    private static String settingsLoggedKey = null;

    /**
     * 统一窗口判定：所有记录路径（脚本/rpc/xlight/h5/点名册）都先过它。
     * 开关关（默认）→ 全天放行；开关开 → 只在窗口内放行。
     * 窗口语义（设备本地时间）：开始 <= 结束时为 [开始, 结束)；开始 > 结束时为
     * 跨夜窗口（如 23:00–02:00）；开始 == 结束时窗口为空。出错时一律放行，
     * 绝不因设置问题静默停抓。
     */
    public static boolean isWithinWindow() {
        synchronized (CaptureStore.class) {
            try {
                long now = System.currentTimeMillis();
                if (now - settingsLastCheckMs >= SETTINGS_RECHECK_MS) {
                    settingsLastCheckMs = now;
                    loadSettingsLocked();
                }
                if (!settingsEnabled) {
                    return true;
                }
                java.util.Calendar cal = java.util.Calendar.getInstance();
                int nowMin = cal.get(java.util.Calendar.HOUR_OF_DAY) * 60
                        + cal.get(java.util.Calendar.MINUTE);
                if (settingsStartMin <= settingsEndMin) {
                    return nowMin >= settingsStartMin && nowMin < settingsEndMin;
                } else {
                    // 跨夜窗口，如 23:00–02:00
                    return nowMin >= settingsStartMin || nowMin < settingsEndMin;
                }
            } catch (Throwable ignored) {
                return true;
            }
        }
    }

    /**
     * 农场50条不限量（v1.9）：三个条件同时成立才生效——
     * farmUncapped 开着、定时抓取开着、当前时间落在定时窗口内。
     * isWithinWindow() 在定时开关关闭时全天放行，所以必须显式再查
     * settingsEnabled，否则不限量会在全天抓取下失控。调用方已持有
     * CaptureStore.class 锁时可直接调（synchronized 可重入）。
     * 只影响 captureRpc（白名单农场 op 的三个上限）；xlight/h5 上限、
     * 点名册与 isWithinWindow() 对各记录路径的门控都不动。
     */
    public static boolean isFarmUncapped() {
        synchronized (CaptureStore.class) {
            return settingsFarmUncapped && settingsEnabled && isWithinWindow();
        }
    }

    /** 调用方已持有 CaptureStore.class 锁。文件 mtime 未变时不解析。 */
    private static void loadSettingsLocked() {
        long mtime = SETTINGS_FILE.exists() ? SETTINGS_FILE.lastModified() : -1;
        if (mtime == settingsFileMtime) {
            return;
        }
        settingsFileMtime = mtime;
        settingsEnabled = false;
        settingsFarmUncapped = false;
        settingsStartMin = 0;
        settingsEndMin = 0;
        if (mtime < 0) {
            logSettingsLocked(); // 文件被删：回到全天抓取
            return;
        }
        try {
            String json = new String(readAllBytes(SETTINGS_FILE), StandardCharsets.UTF_8);
            int i = json.indexOf("\"enabled\"");
            if (i >= 0) {
                int c = json.indexOf(':', i + 9);
                if (c >= 0) {
                    settingsEnabled = json.substring(c + 1).trim().startsWith("true");
                }
            }
            int fi = json.indexOf("\"farmUncapped\"");
            if (fi >= 0) {
                int c = json.indexOf(':', fi + 14);
                if (c >= 0) {
                    settingsFarmUncapped = json.substring(c + 1).trim().startsWith("true");
                }
            }
            int sm = parseTimeMin(extractField(json, "start"));
            int em = parseTimeMin(extractField(json, "end"));
            if (settingsEnabled && (sm < 0 || em < 0)) {
                settingsEnabled = false; // 时间写坏了就放行，不静默停抓
            } else {
                if (sm >= 0) {
                    settingsStartMin = sm;
                }
                if (em >= 0) {
                    settingsEndMin = em;
                }
            }
        } catch (Throwable ignored) {
            settingsEnabled = false;
            settingsFarmUncapped = false;
        }
        logSettingsLocked();
    }

    /** 设置变化时在 status.log 留一行，方便在 App 诊断区看到当前窗口。 */
    private static void logSettingsLocked() {
        String key = settingsEnabled
                ? "on " + formatTimeMin(settingsStartMin) + "-" + formatTimeMin(settingsEndMin)
                        + (settingsFarmUncapped ? " uncapped" : "")
                : "off";
        if (key.equals(settingsLoggedKey)) {
            return;
        }
        settingsLoggedKey = key;
        status("定时抓取：" + (settingsEnabled
                ? "只在 " + formatTimeMin(settingsStartMin) + "–"
                        + formatTimeMin(settingsEndMin) + "（本地时间）内记录"
                        + (settingsFarmUncapped ? "；农场50条不限量开" : "")
                : "已关闭，全天抓取"));
    }

    /** UI 侧保存设置：立即写文件；hook 侧最迟 60 秒后读到新值。 */
    public static void saveSettings(boolean enabled, String start, String end,
                                    boolean farmUncapped) {
        synchronized (CaptureStore.class) {
            try {
                ensureDir();
                String json = "{\"enabled\":" + enabled
                        + ",\"start\":\"" + jsonEsc(start == null ? "00:00" : start) + "\""
                        + ",\"end\":\"" + jsonEsc(end == null ? "00:00" : end) + "\""
                        + ",\"farmUncapped\":" + farmUncapped + "}";
                writeFile(SETTINGS_FILE, json.getBytes(StandardCharsets.UTF_8));
                settingsLastCheckMs = 0; // 本进程下次判定立即重读
            } catch (Throwable ignored) {
            }
        }
    }

    /** UI 侧读取当前设置：{enabled, start, end, farmUncapped}；
     * 文件缺失时为 {false, "00:00", "00:00", "false"}；老文件没有
     * farmUncapped 字段时读作 false。 */
    public static String[] readSettings() {
        String[] def = {"false", "00:00", "00:00", "false"};
        if (!SETTINGS_FILE.exists()) {
            return def;
        }
        try {
            String json = new String(readAllBytes(SETTINGS_FILE), StandardCharsets.UTF_8);
            int i = json.indexOf("\"enabled\"");
            if (i >= 0) {
                int c = json.indexOf(':', i + 9);
                if (c >= 0) {
                    def[0] = json.substring(c + 1).trim().startsWith("true") ? "true" : "false";
                }
            }
            int fi = json.indexOf("\"farmUncapped\"");
            if (fi >= 0) {
                int c = json.indexOf(':', fi + 14);
                if (c >= 0) {
                    def[3] = json.substring(c + 1).trim().startsWith("true") ? "true" : "false";
                }
            }
            String s = extractField(json, "start");
            String e = extractField(json, "end");
            if (parseTimeMin(s) >= 0) {
                def[1] = s;
            }
            if (parseTimeMin(e) >= 0) {
                def[2] = e;
            }
        } catch (Throwable ignored) {
        }
        return def;
    }

    /** "HH:mm" → 自午夜起的分钟数；非法返回 -1。 */
    public static int parseTimeMin(String s) {
        if (s == null) {
            return -1;
        }
        try {
            String[] parts = s.trim().split(":");
            if (parts.length != 2) {
                return -1;
            }
            int h = Integer.parseInt(parts[0]);
            int m = Integer.parseInt(parts[1]);
            if (h < 0 || h > 23 || m < 0 || m > 59) {
                return -1;
            }
            return h * 60 + m;
        } catch (Throwable ignored) {
            return -1;
        }
    }

    /** 分钟数 → "HH:mm"。 */
    public static String formatTimeMin(int min) {
        if (min < 0) {
            min = 0;
        }
        if (min > 1439) {
            min = 1439;
        }
        return String.format(Locale.US, "%02d:%02d", min / 60, min % 60);
    }

    private static byte[] readAllBytes(File f) throws Exception {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        try (FileInputStream in = new FileInputStream(f)) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
        }
        return out.toByteArray();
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
