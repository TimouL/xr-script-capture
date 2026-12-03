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
 *   {time, timeStr, hook, name, size, md5, kind, file, tags}
 * kind: "js" (readable text), "bin" (suspected bytecode), "trigger" (rj3.E
 * event, no file), "rpc" (requestString 返回值抓取，见 captureRpc),
 * "xlight" (BaseTaskRpcCall.xlightPlugin 调用记录，见 captureXlight),
 * "h5" (WebView 页面 URL 记录，见 captureH5),
 * "mtop" (Mtop 同步调用记录，见 captureMtop),
 * "http" (XR 厂商 HTTP 调用记录，见 captureHttp，v2.0.4)。
 * tags: 标签数组 [业务, 类型, 来源, (op/api 短名)]，见 tagsFor。
 *
 * RPC 抓取（v1.6，v2.0 放开）：hook XR 的共享 RPC 入口 ob.F，记录
 * op + 入参 + 原始响应。v2.0 起不再设白名单（全部 op 都抓）、不再截断
 * （响应/入参/附加串存全文），量级只由容量上限控制（见 capacity*）。
 *
 * xlight / H5 / trigger 记录（v1.7，v2.0 放开）：只写 index，不写文件——
 * 记录本身很小，全部信息都在 index 的 name 字段里。v2.0 起去掉每日条数
 * 上限，靠 60 秒节流与容量上限控制；H5 的 URL 标记过滤也去掉（全量记录）。
 *
 * Mtop 抓取（v2.0）：XR 的 handleTask 上报走 Mtop，完全不经过 ob.F，
 * 点名册里 0 条 mtop。hook 点是支付宝 MtopService 的
 * syncRequestFastJson(JSONObject)（mod 的 MtopCaller 已证实该入口可用），
 * 只记 XR 的 4 个 Mtop API 家族（见 MTOP_API_PREFIXES）。
 *
 * v2.0.2：后台单线程写盘（修白屏）。v2.0 拿掉 RPC 白名单/上限 + 新加 Mtop
 * hook 后，每次 RPC/Mtop 都在调用线程上同步写盘，支付宝启动时几百次调用
 * 把主线程堵死 → 白屏。现在所有 capture 入口只在调用线程做内存里的事，
 * 写文件 + 写 index 丢进后台队列立刻返回；抓取内容/量级一律不变。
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
                String line = formatTime(System.currentTimeMillis()) + " " + msg + "\n";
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

    // ---- v2.0.2：后台单线程写盘器（修白屏） ----
    //
    // 根因：v2.0 拿掉 RPC 白名单/上限 + 新加 Mtop hook 后，每一次 RPC/Mtop
    // 调用都在调用线程上同步写盘（writeFile + appendIndex，全局锁）。支付宝
    // 启动时几百次 RPC/Mtop 很多在主线程上，累计写盘把主线程堵死 → 白屏。
    // 修法：所有 capture 入口只在调用线程做内存里的事（拼记录、算 md5、
    // 生成文件名、更新 dirBytes、拼 index 行文本），写文件 + 写 index 丢进
    // 队列立刻返回；后台单线程按顺序写盘。抓取内容/量级一律不变（不加白名单、
    // 不采样、不丢记录、不关 hook）。isWithinWindow/hasCapacity 的读操作仍在
    // 调用线程（60s 缓存，量小）；建目录/读 index/扫目录只在后台线程首次写盘
    // 时做一次，调用线程不再碰文件。
    private static final int WRITE_QUEUE_CAPACITY = 2000;
    private static final long WRITE_QUEUE_OFFER_TIMEOUT_MS = 200;
    private static final java.util.concurrent.BlockingQueue<WriteTask> writeQueue =
            new java.util.concurrent.LinkedBlockingQueue<>(WRITE_QUEUE_CAPACITY);
    private static volatile boolean writerStarted = false;

    /** 一条待写盘任务：内容文件（index-only 任务为 null）+ 已拼好的 index 行。 */
    private static final class WriteTask {
        final File file;
        final byte[] fileBytes;
        final byte[] indexBytes;

        WriteTask(File file, byte[] fileBytes, byte[] indexBytes) {
            this.file = file;
            this.fileBytes = fileBytes;
            this.indexBytes = indexBytes;
        }
    }

    /** 首次抓取时启动写盘线程（只启动一次；启动本身不做磁盘 I/O）。 */
    private static void ensureWriterStarted() {
        if (writerStarted) {
            return;
        }
        synchronized (CaptureStore.class) {
            if (writerStarted) {
                return;
            }
            writerStarted = true;
            Thread t = new Thread(new Runnable() {
                @Override
                public void run() {
                    writerLoop();
                }
            }, "XRScriptCapture-Writer");
            t.setDaemon(true);
            t.start();
        }
    }

    /** 写盘线程主循环：先做一次磁盘初始化，再按顺序写盘；单条失败不杀线程。 */
    private static void writerLoop() {
        try {
            writerInit();
        } catch (Throwable ignored) {
        }
        for (;;) {
            WriteTask task;
            try {
                task = writeQueue.take();
            } catch (InterruptedException e) {
                continue;
            }
            try {
                if (task.file != null && task.fileBytes != null) {
                    writeFile(task.file, task.fileBytes);
                }
                if (task.indexBytes != null) {
                    appendIndexBytes(task.indexBytes);
                }
            } catch (Throwable ignored) {
                // 单条写盘失败不杀写盘线程，其余记录继续写
            }
        }
    }

    /** 写盘线程首次动作：建目录、读 index 重建去重集、扫目录算占用。 */
    private static void writerInit() {
        try {
            if (!DIR.exists()) {
                DIR.mkdirs();
            }
            java.util.Set<String> seen = new java.util.HashSet<>();
            if (INDEX.exists()) {
                try (BufferedReader r = new BufferedReader(
                        new InputStreamReader(new FileInputStream(INDEX),
                                StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = r.readLine()) != null) {
                        String md5 = extractField(line, "md5");
                        if (md5 != null && !md5.isEmpty()) {
                            seen.add(md5);
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
            long total = 0;
            try {
                File[] files = DIR.listFiles();
                if (files != null) {
                    for (File f : files) {
                        if (f.isFile()) {
                            total += f.length();
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
            final long scanned = total;
            synchronized (CaptureStore.class) {
                seenMd5.addAll(seen);
                // 合并不覆盖：调用线程可能已为已入队文件累加过 dirBytes
                if (dirBytes < scanned) {
                    dirBytes = scanned;
                }
                capacityInit = true;
                indexLoaded = true;
            }
        } catch (Throwable ignored) {
            synchronized (CaptureStore.class) {
                capacityInit = true;
                indexLoaded = true;
            }
        }
    }

    /**
     * 把写盘任务丢进后台队列立刻返回。队列满时按 200ms 切片等待，绝不丢记录；
     * 写盘线程卡住超过 2s 的兜底是调用线程直接写（仍不丢记录，实测不应触发）。
     */
    private static void enqueueWrite(File file, byte[] fileBytes, byte[] indexBytes) {
        ensureWriterStarted();
        WriteTask task = new WriteTask(file, fileBytes, indexBytes);
        long waitedMs = 0;
        for (;;) {
            try {
                if (writeQueue.offer(task, WRITE_QUEUE_OFFER_TIMEOUT_MS,
                        java.util.concurrent.TimeUnit.MILLISECONDS)) {
                    return;
                }
            } catch (InterruptedException e) {
                // 被中断也继续入队（不丢记录）
            }
            waitedMs += WRITE_QUEUE_OFFER_TIMEOUT_MS;
            if (waitedMs >= 2000) {
                try {
                    if (!DIR.exists()) {
                        DIR.mkdirs();
                    }
                    if (file != null && fileBytes != null) {
                        writeFile(file, fileBytes);
                    }
                    if (indexBytes != null) {
                        appendIndexBytes(indexBytes);
                    }
                } catch (Throwable ignored) {
                }
                return;
            }
        }
    }

    /** 拼一条 index 行（纯内存，不碰文件；调用方在锁内调用）。 */
    private static byte[] buildIndexLineBytes(String hook, String name, int size,
                                              String md5, String kind, String file) {
        long now = System.currentTimeMillis();
        String[] tags = tagsFor(hook, name, kind);
        StringBuilder line = new StringBuilder();
        line.append("{\"time\":").append(now);
        line.append(",\"timeStr\":\"").append(formatTime(now)).append("\"");
        line.append(",\"hook\":\"").append(esc(hook)).append("\"");
        line.append(",\"name\":\"").append(esc(name == null ? "" : name)).append("\"");
        line.append(",\"size\":").append(size);
        line.append(",\"md5\":\"").append(md5).append("\"");
        line.append(",\"kind\":\"").append(kind).append("\"");
        line.append(",\"file\":\"").append(esc(file)).append("\"");
        line.append(",\"tags\":[");
        for (int i = 0; i < tags.length; i++) {
            if (i > 0) {
                line.append(',');
            }
            line.append("\"").append(esc(tags[i])).append("\"");
        }
        line.append("]}\n");
        return line.toString().getBytes(StandardCharsets.UTF_8);
    }

    /** 后台写盘线程：把一条已拼好的 index 行追加进 index.jsonl。 */
    private static void appendIndexBytes(byte[] bytes) throws Exception {
        try (FileOutputStream out = new FileOutputStream(INDEX, true)) {
            out.write(bytes);
        }
    }

    private static final Set<String> seenMd5 = new HashSet<>();
    private static final Map<String, Long> lastTrigger = new HashMap<>();
    private static boolean indexLoaded = false;

    /**
     * 系统当前时区（自动跟随手机设置，不写死）：读 persist.sys.timezone，
     * 失败则退回默认时区。写 index 的进程（支付宝内）默认时区可能是 UTC，
     * 所以不能直接用 TimeZone.getDefault()。
     */
    static java.util.TimeZone systemTimeZone() {
        try {
            Class<?> sp = Class.forName("android.os.SystemProperties");
            java.lang.reflect.Method get = sp.getMethod("get", String.class, String.class);
            String id = (String) get.invoke(null, "persist.sys.timezone", "");
            if (id != null && !id.isEmpty()) {
                java.util.TimeZone tz = java.util.TimeZone.getTimeZone(id);
                if (tz.getID().equals(id)) {
                    return tz;
                }
            }
        } catch (Exception ignored) {
        }
        return java.util.TimeZone.getDefault();
    }

    /** 按系统当前时区格式化（自动跟随，不写死时区）。 */
    static String formatTime(long epochMs) {
        SimpleDateFormat f = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault());
        f.setTimeZone(systemTimeZone());
        return f.format(new java.util.Date(epochMs));
    }

    /** Capture raw bytes (from p01.b / getModuleBytecode / execute).
     * v2.0.2：调用线程只做内存里的事（md5/去重/文件名/index 行），写盘走后台队列。 */
    public static void capture(String hook, String name, byte[] data) {
        if (data == null || data.length == 0 || !isWithinWindow()) {
            return;
        }
        File file;
        byte[] indexBytes;
        synchronized (CaptureStore.class) {
            try {
                String md5 = md5Hex(data);
                if (seenMd5.contains(md5)) {
                    return; // already captured
                }
                boolean text = looksLikeText(data);
                String ext = text ? "js" : "bin";
                String fileName = fileNameFor(name, md5, ext);
                if (!hasCapacity(data.length + 512)) {
                    onCapacityHit();
                    return;
                }
                indexBytes = buildIndexLineBytes(hook, name, data.length, md5,
                        text ? "js" : "bin", fileName);
                file = new File(DIR, fileName);
                dirBytes += data.length + indexBytes.length;
                seenMd5.add(md5);
                capacityWarned = false;
            } catch (Throwable t) {
                HookEntry.log("capture failed (" + hook + "): " + t);
                return;
            }
        }
        enqueueWrite(file, data, indexBytes);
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
     * per script name per 60 s to keep the index readable.
     * v2.0.2：只拼 index 行，写盘走后台队列。 */
    public static void logTrigger(String hook, String name) {
        if (!isWithinWindow()) {
            return;
        }
        if (name == null) {
            name = "";
        }
        byte[] indexBytes;
        synchronized (CaptureStore.class) {
            try {
                long now = System.currentTimeMillis();
                Long last = lastTrigger.get(name);
                if (last != null && now - last < 60_000L) {
                    return;
                }
                lastTrigger.put(name, now);
                if (!hasCapacity(name.length() + 512)) {
                    onCapacityHit();
                    return;
                }
                indexBytes = buildIndexLineBytes(hook, name, 0, "", "trigger", "");
                dirBytes += indexBytes.length;
                capacityWarned = false;
            } catch (Throwable ignored) {
                return;
            }
        }
        enqueueWrite(null, null, indexBytes);
    }

    // ---- RPC 返回值抓取（v1.6，v2.0 全量） ----

    /**
     * v2.0：不再设白名单，ob.F 的全部 op 都抓；不再截断，响应/入参/附加串
     * 存全文；不再设单 op 每日条数、每日总量、单条上限。量级只由容量上限
     * 控制（见 hasCapacity）。注意 RPC 记录不走 MD5 去重——同一次调用
     * 即使响应字节相同也是独立事件。
     */
    private static final SimpleDateFormat RPC_DAY =
            new SimpleDateFormat("yyyy-MM-dd", Locale.US);
    private static final SimpleDateFormat RPC_TS =
            new SimpleDateFormat("yyyyMMdd-HHmmss-SSS", Locale.US);
    private static final AtomicInteger rpcSeq = new AtomicInteger(0);

    /**
     * 记录一条 RPC 调用：op + 入参 + 原始响应，写成一个 JSON 文本文件，
     * index 里 kind="rpc"、name=op。每条调用都是独立事件，不做 MD5 去重。
     * v2.0：全文存，不截断；唯一门控是容量上限。
     * v2.0.2：调用线程只拼记录/算 md5/拼 index 行，写盘走后台队列。
     */
    public static void captureRpc(String hook, String op, String params,
                                  String meta, String response) {
        if (op == null || response == null || response.isEmpty() || !isWithinWindow()) {
            return;
        }
        File file;
        byte[] data;
        byte[] indexBytes;
        synchronized (CaptureStore.class) {
            try {
                String record = buildRpcRecord(op, params, meta, response);
                data = record.getBytes(StandardCharsets.UTF_8);
                if (!hasCapacity(data.length + 512)) {
                    onCapacityHit();
                    return;
                }
                String md5 = md5Hex(data);
                String fileName = rpcFileName(op);
                indexBytes = buildIndexLineBytes(hook, op, data.length, md5, "rpc", fileName);
                file = new File(DIR, fileName);
                dirBytes += data.length + indexBytes.length;
                capacityWarned = false;
            } catch (Throwable t) {
                HookEntry.log("captureRpc failed (" + hook + "): " + t);
                return;
            }
        }
        enqueueWrite(file, data, indexBytes);
    }

    private static String buildRpcRecord(String op, String params,
                                         String meta, String response) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"op\":\"").append(jsonEsc(op)).append("\"");
        sb.append(",\"params\":\"").append(jsonEsc(params == null ? "" : params)).append("\"");
        sb.append(",\"meta\":\"").append(jsonEsc(meta == null ? "" : meta)).append("\"");
        sb.append(",\"response\":\"").append(jsonEsc(response == null ? "" : response)).append("\"}");
        return sb.toString();
    }

    private static String rpcFileName(String op) {
        String base = op.replaceAll("[^A-Za-z0-9._-]+", "_");
        if (base.length() > 50) {
            base = base.substring(0, 50);
        }
        return "rpc_" + base + "_" + RPC_TS.format(new Date())
                + "_" + rpcSeq.incrementAndGet() + ".js";
    }

    // ---- Mtop 调用记录（v2.0） ----

    /**
     * XR 的 Mtop API 家族（反汇编实证：AlipayThirdJumpTask.js 与
     * AntOrchard.js 等 .dis.txt 里共 17 个 mtop.* 接口，分属这 4 个前缀）。
     * 支付宝自身也大量调 Mtop，只记这 4 个前缀才能把 XR 的上报挑出来。
     */
    public static final String[] MTOP_API_PREFIXES = {
            "mtop.tmall.farm.",
            "mtop.aplatform.taobaolife.",
            "mtop.alisports.",
            "mtop.latour2."
    };

    /** hook 侧先判断：只记 XR 的 Mtop API 家族，支付宝自身的 Mtop 流量不记。 */
    public static boolean isMtopApiWanted(String api) {
        if (api == null || api.isEmpty()) {
            return false;
        }
        for (String p : MTOP_API_PREFIXES) {
            if (api.startsWith(p)) {
                return true;
            }
        }
        return false;
    }

    /**
     * 记录一次 Mtop 同步调用：api 名 + 入参 dataText + 原始响应，全文存。
     * 每条一个 JSON 文本文件，index 里 kind="mtop"、name=api 名。
     * 量级只由容量上限控制。
     * v2.0.2：调用线程只拼记录/算 md5/拼 index 行，写盘走后台队列。
     */
    public static void captureMtop(String hook, String api, String dataText,
                                   String response) {
        if (api == null || api.isEmpty() || !isWithinWindow()) {
            return;
        }
        File file;
        byte[] data;
        byte[] indexBytes;
        synchronized (CaptureStore.class) {
            try {
                StringBuilder sb = new StringBuilder();
                sb.append("{\"api\":\"").append(jsonEsc(api)).append("\"");
                sb.append(",\"data\":\"").append(jsonEsc(dataText == null ? "" : dataText)).append("\"");
                sb.append(",\"response\":\"").append(jsonEsc(response == null ? "" : response)).append("\"}");
                data = sb.toString().getBytes(StandardCharsets.UTF_8);
                if (!hasCapacity(data.length + 512)) {
                    onCapacityHit();
                    return;
                }
                String md5 = md5Hex(data);
                String fileName = mtopFileName(api);
                indexBytes = buildIndexLineBytes(hook, api, data.length, md5, "mtop", fileName);
                file = new File(DIR, fileName);
                dirBytes += data.length + indexBytes.length;
                capacityWarned = false;
            } catch (Throwable t) {
                HookEntry.log("captureMtop failed (" + hook + "): " + t);
                return;
            }
        }
        enqueueWrite(file, data, indexBytes);
    }

    private static String mtopFileName(String api) {
        String base = api.replaceAll("[^A-Za-z0-9._-]+", "_");
        if (base.length() > 50) {
            base = base.substring(0, 50);
        }
        return "mtop_" + base + "_" + RPC_TS.format(new Date())
                + "_" + rpcSeq.incrementAndGet() + ".js";
    }

    // ---- 厂商 HTTP 调用记录（v2.0.4） ----
    //
    // 缺口：抓取工具原来只记 XR 脚本 + Alipay RPC + Mtop，不记发给第三方
    // 厂商的 HTTP 请求。2026-12-02 的新账号抓取 index（1613 条）里
    // gamesapi2/aslk2018 是 0 条，尽管 XR 森林 12:25 那轮确实调了厂商
    // 登录 + 10 次上报——只有 XR 的代码（配方），没有它实际发出去的包。
    //
    // 实证的调用链（XR 3.7.6 dex 反汇编 + GameTask.js 反汇编）：
    //   JS：Http.get/post/postForm/exchange(url, data, header)
    //     → Lri3.call（id 6=postForm, 7=post, 8=get, 9=exchange）
    //     → Lhj3 任务 → Lrj3.O（任务执行器）
    //     → Lxs1.c(url, 方法, 请求体, 查询参数, 请求头, OkHttpClient, 续体)
    //     → Leq1.D（OkHttp 执行，Lc13 = 混淆后的 OkHttpClient，
    //       Ldm3 = RealCall，Ltq3 = Request）
    //     → 响应包成 Les1(状态码, 响应体, 响应头, Set-Cookie)，只在 Lxs1.c
    //       里构造。Lxs1.c 参数顺序（Lhj3.s 调用点 + Ls6.i 建 Request
    //       的字段映射，双重实证）：arg0=URL，arg1=方法（GET/POST），
    //       arg2=请求体，arg3=查询参数 Map，arg4=请求头 Map。
    //
    // 记录方式：请求与响应分两次 hook 到——Lxs1.c 的 before-hook 取请求，
    // Les1.<init> 的 before-hook 取响应，用一条待定请求配对（XR 的 JS
    // 引擎是单线程，厂商调用是顺序的，一次最多一条在途）。新请求到来时
    // 上一条还没等到响应（失败/异常），先按 status=-1（无响应）记一条，
    // 再存新请求；响应到来时没有待定请求（极少数），只记响应。两种情况
    // 都不丢记录。全文存（与 RPC/Mtop 一致，不做脱敏、不截断）；量级只
    // 由容量上限控制。写盘走后台队列（v2.0.2 的写盘器），调用线程只做
    // 内存里的事。

    /** 待定厂商请求（Lxs1.c 已到、Les1 还没到）；同一时间最多一条。 */
    private static String pendingHttpUrl;
    private static String pendingHttpMethod;
    private static String pendingHttpBody;
    private static String pendingHttpQuery;
    private static String pendingHttpHeaders;

    /** Lxs1.c before-hook 调用：记下请求（URL/方法/请求体/查询参数/请求头）。 */
    public static void noteHttpRequest(String url, String method, String body,
                                       java.util.Map<?, ?> query,
                                       java.util.Map<?, ?> headers) {
        if (url == null || url.isEmpty() || !isWithinWindow()) {
            return;
        }
        Object[] flushed = null;
        synchronized (CaptureStore.class) {
            try {
                if (pendingHttpUrl != null) {
                    // 上一条请求没等到响应：先按“无响应”记一条，不丢记录
                    flushed = buildHttpRecordLocked(pendingHttpUrl, pendingHttpMethod,
                            pendingHttpBody, pendingHttpQuery, pendingHttpHeaders,
                            -1, "", "", "");
                }
                pendingHttpUrl = url;
                pendingHttpMethod = method == null ? "" : method;
                pendingHttpBody = body == null ? "" : body;
                pendingHttpQuery = mapToJson(query);
                pendingHttpHeaders = mapToJson(headers);
            } catch (Throwable ignored) {
            }
        }
        if (flushed != null) {
            enqueueWrite((File) flushed[0], (byte[]) flushed[1], (byte[]) flushed[2]);
        }
    }

    /** Les1.<init> before-hook 调用：取响应（状态码/响应体/响应头/Set-Cookie），
     * 与待定请求配对后记一条完整记录。 */
    public static void captureHttpResponse(int status, String respBody,
                                           java.util.Map<?, ?> respHeaders,
                                           java.util.List<?> setCookie) {
        if (!isWithinWindow()) {
            return;
        }
        Object[] record = null;
        synchronized (CaptureStore.class) {
            try {
                String url = pendingHttpUrl;
                String method = pendingHttpMethod;
                String body = pendingHttpBody;
                String query = pendingHttpQuery;
                String headers = pendingHttpHeaders;
                pendingHttpUrl = null;
                pendingHttpMethod = null;
                pendingHttpBody = null;
                pendingHttpQuery = null;
                pendingHttpHeaders = null;
                record = buildHttpRecordLocked(
                        url == null ? "" : url,
                        method == null ? "" : method,
                        body == null ? "" : body,
                        query == null ? "{}" : query,
                        headers == null ? "{}" : headers,
                        status, respBody == null ? "" : respBody,
                        mapToJson(respHeaders), listToJson(setCookie));
            } catch (Throwable ignored) {
            }
        }
        if (record != null) {
            enqueueWrite((File) record[0], (byte[]) record[1], (byte[]) record[2]);
        }
    }

    /** 调用方已持有 CaptureStore.class 锁；只拼记录/算 md5/拼 index 行，
     * 返回 {文件, 内容字节, index 行字节}（容量满时返回 null），写盘由
     * 调用方在锁外丢进后台队列。status=-1 表示请求发出后没等到响应
     * （失败/异常/进程被杀前被下一条请求顶掉）。 */
    private static Object[] buildHttpRecordLocked(String url, String method, String body,
                                                  String queryJson, String headersJson,
                                                  int status, String respBody,
                                                  String respHeadersJson,
                                                  String setCookieJson) {
        try {
            StringBuilder sb = new StringBuilder();
            sb.append("{\"url\":\"").append(jsonEsc(url)).append("\"");
            sb.append(",\"method\":\"").append(jsonEsc(method)).append("\"");
            sb.append(",\"requestBody\":\"").append(jsonEsc(body)).append("\"");
            sb.append(",\"query\":").append(queryJson);
            sb.append(",\"requestHeaders\":").append(headersJson);
            sb.append(",\"status\":").append(status);
            sb.append(",\"responseBody\":\"").append(jsonEsc(respBody)).append("\"");
            sb.append(",\"responseHeaders\":").append(respHeadersJson);
            sb.append(",\"setCookie\":").append(setCookieJson);
            sb.append("}");
            byte[] data = sb.toString().getBytes(StandardCharsets.UTF_8);
            if (!hasCapacity(data.length + 512)) {
                onCapacityHit();
                return null;
            }
            String md5 = md5Hex(data);
            String fileName = httpFileName(url);
            String name = (method == null || method.isEmpty() ? "?" : method)
                    + " " + url;
            byte[] indexBytes = buildIndexLineBytes("xs1.c", name, data.length,
                    md5, "http", fileName);
            File file = new File(DIR, fileName);
            dirBytes += data.length + indexBytes.length;
            capacityWarned = false;
            return new Object[]{file, data, indexBytes};
        } catch (Throwable t) {
            HookEntry.log("captureHttp failed: " + t);
            return null;
        }
    }

    private static String httpFileName(String url) {
        String host = url;
        int scheme = host.indexOf("://");
        if (scheme >= 0) {
            host = host.substring(scheme + 3);
        }
        int slash = host.indexOf('/');
        if (slash >= 0) {
            host = host.substring(0, slash);
        }
        host = host.replaceAll("[^A-Za-z0-9._-]+", "_");
        if (host.length() > 40) {
            host = host.substring(0, 40);
        }
        if (host.isEmpty()) {
            host = "http";
        }
        return "http_" + host + "_" + RPC_TS.format(new Date())
                + "_" + rpcSeq.incrementAndGet() + ".js";
    }

    /** Map → 紧凑 JSON 对象串（键/字符串值做 JSON 转义；嵌套 Map/List 递归）。 */
    private static String mapToJson(java.util.Map<?, ?> map) {
        if (map == null) {
            return "{}";
        }
        StringBuilder sb = new StringBuilder();
        sb.append('{');
        boolean first = true;
        try {
            for (java.util.Map.Entry<?, ?> e : map.entrySet()) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                sb.append('"').append(jsonEsc(String.valueOf(e.getKey()))).append("\":");
                sb.append(valueToJson(e.getValue()));
            }
        } catch (Throwable ignored) {
        }
        sb.append('}');
        return sb.toString();
    }

    /** List → 紧凑 JSON 数组串。 */
    private static String listToJson(java.util.List<?> list) {
        if (list == null) {
            return "[]";
        }
        StringBuilder sb = new StringBuilder();
        sb.append('[');
        boolean first = true;
        try {
            for (Object v : list) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                sb.append(valueToJson(v));
            }
        } catch (Throwable ignored) {
        }
        sb.append(']');
        return sb.toString();
    }

    private static String valueToJson(Object v) {
        if (v == null) {
            return "\"\"";
        }
        if (v instanceof java.util.Map) {
            return mapToJson((java.util.Map<?, ?>) v);
        }
        if (v instanceof java.util.List) {
            return listToJson((java.util.List<?>) v);
        }
        if (v instanceof Number || v instanceof Boolean) {
            return String.valueOf(v);
        }
        return "\"" + jsonEsc(String.valueOf(v)) + "\"";
    }

    // ---- xlightPlugin 调用记录（v1.7，v2.0 放开） ----

    /**
     * 记录一次 BaseTaskRpcCall.xlightPlugin 调用：场景码 + 任务类型 +
     * boolean 返回值。只写 index（kind="xlight"，file 为空），不写文件——
     * 全部信息都在 name 里，时间戳由 index 自带。
     * v2.0：去掉每日 500 条上限，靠 60 秒节流（无）与容量上限控制。
     * v2.0.2：只拼 index 行，写盘走后台队列。
     */
    public static void captureXlight(String sceneCode, String taskType, String result) {
        if (!isWithinWindow()) {
            return;
        }
        byte[] indexBytes;
        synchronized (CaptureStore.class) {
            try {
                String name = "scene=" + safe(sceneCode) + " type=" + safe(taskType)
                        + " result=" + safe(result);
                if (!hasCapacity(name.length() + 512)) {
                    onCapacityHit();
                    return;
                }
                indexBytes = buildIndexLineBytes("xlightPlugin", name, 0, "", "xlight", "");
                dirBytes += indexBytes.length;
                capacityWarned = false;
            } catch (Throwable t) {
                HookEntry.log("captureXlight failed: " + t);
                return;
            }
        }
        enqueueWrite(null, null, indexBytes);
    }

    // ---- WebView URL 记录（v1.7，v2.0 全量） ----

    /**
     * v2.0：URL 标记过滤去掉，全量记录；同一 URL 60 秒内只记一次的节流保留。
     * 每日 2000 条上限去掉，靠节流与容量上限控制。
     */
    /** 同一 URL 60 秒内只记一次（shouldInterceptRequest 会对每个子资源各触发一次）。 */
    private static final long H5_SAME_URL_MIN_INTERVAL_MS = 60_000L;
    private static final Map<String, Long> lastH5 = new HashMap<>();

    /**
     * 记录一次 WebView 页面/资源加载：HTTP 方法 + URL。只记 URL，不读 body、
     * 不拦截、不改返回值。只写 index（kind="h5"，file 为空），name 为
     * "<方法> <URL>"，全文不截断。量级防护：同 URL 60 秒节流 → 容量上限。
     * v2.0.2：只拼 index 行，写盘走后台队列。
     */
    public static void captureH5(String method, String url) {
        if (url == null || url.isEmpty() || !isWithinWindow()) {
            return;
        }
        byte[] indexBytes;
        synchronized (CaptureStore.class) {
            try {
                long now = System.currentTimeMillis();
                Long last = lastH5.get(url);
                if (last != null && now - last < H5_SAME_URL_MIN_INTERVAL_MS) {
                    return;
                }
                lastH5.put(url, now);
                if (lastH5.size() > 10000) {
                    lastH5.clear(); // 节流表只防重复，不无限长
                }
                String name = (method == null || method.isEmpty() ? "?" : method)
                        + " " + url;
                if (!hasCapacity(name.length() + 512)) {
                    onCapacityHit();
                    return;
                }
                indexBytes = buildIndexLineBytes("H5", name, 0, "", "h5", "");
                dirBytes += indexBytes.length;
                capacityWarned = false;
            } catch (Throwable t) {
                HookEntry.log("captureH5 failed: " + t);
                return;
            }
        }
        enqueueWrite(null, null, indexBytes);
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
     * 同日期的各 pid 文件加总。日期是 UTC（点名册文件名按 UTC 日期分组；
     * index.jsonl 的 timeStr 自 v2.0.1 起按系统时区写，不再与这里一致）。
     */
    private static final int CENSUS_FLUSH_EVERY_CALLS = 100;
    private static final long CENSUS_FLUSH_EVERY_MS = 60_000L;
    private static String censusDay = "";
    private static final Map<String, Integer> rpcCensus = new HashMap<>();
    private static int censusSinceFlush = 0;
    private static long censusLastFlush = 0;

    /** 在 ob.F after-hook 里、白名单判断之外调用；op 取不到或不是 String 时跳过。
     * v2.0.2：点名册刷盘也走后台队列（每 100 次或 60 秒才刷一次，量小）。 */
    public static void noteRpcOp(String op) {
        if (op == null || op.isEmpty() || !isWithinWindow()) {
            return;
        }
        byte[] censusBytes = null;
        File censusFile = null;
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
                    censusBytes = buildCensusBytesLocked(now);
                    censusFile = new File(DIR, "rpc_census_" + censusDay + "_"
                            + android.os.Process.myPid() + ".json");
                }
            } catch (Throwable ignored) {
            }
        }
        if (censusBytes != null && censusFile != null) {
            enqueueWrite(censusFile, censusBytes, null);
        }
    }

    /** 调用方已持有 CaptureStore.class 锁；只拼点名册 JSON 字节，不写文件。 */
    private static byte[] buildCensusBytesLocked(long now) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"date\":\"").append(censusDay).append("\"");
        sb.append(",\"pid\":").append(android.os.Process.myPid());
        sb.append(",\"updated\":\"").append(formatTime(now)).append("\"");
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
        censusSinceFlush = 0;
        censusLastFlush = now;
        return sb.toString().getBytes(StandardCharsets.UTF_8);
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
     * 格式：{"enabled":true,"start":"00:00","end":"02:00",
     * "capacityMb":500,"unlimited":false}，时间均为设备本地时间 HH:mm。
     * v2.0：farmUncapped 字段删掉（农场50条开关去掉）；新增 capacityMb
     * （抓取目录总容量上限，MB，默认 500）与 unlimited（不限制容量）。
     * hook 侧缓存设置，每 60 秒检查一次文件 mtime，变了才重读；设置变更最迟 60 秒后生效。
     * 文件缺失、损坏或开关关闭时均为全天抓取（v1.6 行为）；老文件缺新字段时读作默认值。
     */
    public static final File SETTINGS_FILE = new File(DIR, "capture_settings.json");
    private static final long SETTINGS_RECHECK_MS = 60_000L;
    private static boolean settingsEnabled = false;
    /** 默认容量上限 500MB（v2.0）。 */
    public static final int DEFAULT_CAPACITY_MB = 500;
    private static int settingsCapacityMb = DEFAULT_CAPACITY_MB;
    private static boolean settingsUnlimited = false;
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

    // ---- 容量上限（v2.0） ----

    /**
     * 抓取目录总容量上限（MB），整个目录，不是每天。超了就停写新内容，
     * status.log 提示一句；清空后恢复。unlimited 勾上时忽略上限。
     * dirBytes 是目录实际占用的累计值：进程启动时扫一次目录，之后每次
     * 写文件/写 index 累加；容量将满时重扫一次校准（外部删文件会让累计值
     * 偏大，重扫可纠正）。status.log（自限 64KB）与点名册文件（覆盖写，
     * 几 KB）不计入累计值，但初次扫描时包含在内，误差可忽略。
     */
    private static long dirBytes = 0;
    private static boolean capacityInit = false;
    private static boolean capacityWarned = false;

    /** 进程启动时扫一次目录，算出当前占用；失败时按 0 计（宁可多抓，不可停抓）。 */
    private static void ensureCapacityInit() {
        if (capacityInit) {
            return;
        }
        capacityInit = true;
        try {
            long total = 0;
            File[] files = DIR.listFiles();
            if (files != null) {
                for (File f : files) {
                    if (f.isFile()) {
                        total += f.length();
                    }
                }
            }
            dirBytes = total;
        } catch (Throwable ignored) {
            dirBytes = 0;
        }
    }

    /** 还能不能再写 needBytes 字节。unlimited 时永远能写。 */
    private static boolean hasCapacity(long needBytes) {
        if (settingsUnlimited) {
            return true;
        }
        long capMb = settingsCapacityMb <= 0 ? DEFAULT_CAPACITY_MB : settingsCapacityMb;
        long capBytes = capMb * 1024L * 1024L;
        if (dirBytes + needBytes > capBytes) {
            // 接近上限：重扫一次目录校准，外部删文件可能腾出了空间
            capacityInit = false;
            ensureCapacityInit();
            return dirBytes + needBytes <= capBytes;
        }
        return true;
    }

    /** 容量满时在 status.log 提示一句（同一次满只提示一次，写成功后复位）。 */
    private static void onCapacityHit() {
        if (capacityWarned) {
            return;
        }
        capacityWarned = true;
        status("抓取容量已满（上限 " + (settingsUnlimited ? "不限制" : settingsCapacityMb + "MB")
                + "，已用约 " + (dirBytes / 1024 / 1024) + "MB），已停止写入新内容；清空后恢复。");
    }

    // ---- 标签（v2.0） ----

    /**
     * 标签三层：[业务, 类型, 来源, (op/api 短名)]。
     * 业务从脚本名/op/URL/api 里推断（子串匹配，先命中为准）：
     * 农场/森林/庄园/海洋/芝麻/游戏中心/金豆/会员/运动/广告/跳转/其他。
     * 类型就是 kind；来源就是 hook 名；RPC 与 Mtop 再加 op/api 短名
     * （最后一个 . 之后的部分），方便直接筛某个接口。
     * 老 index 没有 tags 字段时，App 读取时用同一函数现场推断。
     */
    public static String[] tagsFor(String hook, String name, String kind) {
        String business = businessTag(name);
        String type = kind == null || kind.isEmpty() ? "file" : kind;
        String source = hook == null || hook.isEmpty() ? "—" : hook;
        if ("rpc".equals(kind) || "mtop".equals(kind)) {
            String shortName = shortOpName(name);
            if (shortName != null && !shortName.isEmpty()) {
                return new String[]{business, type, source, shortName};
            }
        }
        return new String[]{business, type, source};
    }

    /** op/api 短名：最后一个 . 之后的部分；没有 . 时返回原串。 */
    private static String shortOpName(String name) {
        if (name == null || name.isEmpty()) {
            return "";
        }
        int i = name.lastIndexOf('.');
        if (i >= 0 && i + 1 < name.length()) {
            return name.substring(i + 1);
        }
        return name;
    }

    /** 业务标签：子串匹配（不区分大小写），先命中为准；都命中不了返回 其他。 */
    public static String businessTag(String text) {
        if (text == null || text.isEmpty()) {
            return "其他";
        }
        String t = text.toLowerCase(Locale.US);
        if (t.contains("antorchard") || t.contains("orchard")
                || t.contains("baba_farm") || t.contains("tmall.farm")
                || t.contains("taobaolife") || t.contains("spacecodefeeds")
                || t.contains("multi-stage-task") || t.contains("sflbqfdc")) {
            return "农场";
        }
        if (t.contains("antfarm")) {
            return "庄园";
        }
        if (t.contains("antforest") || t.contains("forest")) {
            return "森林";
        }
        if (t.contains("antocean") || t.contains("ocean")) {
            return "海洋";
        }
        if (t.contains("sesame") || t.contains("zhima") || t.contains("芝麻")
                || t.contains("zmtree")) {
            return "芝麻";
        }
        if (t.contains("gametask") || t.contains("gamecenter")
                || t.contains("minigame") || t.contains("gamesapi2")
                || t.contains("aslk2018") || t.contains("soulgame")
                || t.contains("rayiantway") || t.contains("lumosfun")
                || t.contains("youyantech")) {
            return "游戏中心";
        }
        if (t.contains("goldenbean") || t.contains("金豆")) {
            return "金豆";
        }
        if (t.contains("memtask") || t.contains("member") || t.contains("会员")) {
            return "会员";
        }
        if (t.contains("alisports") || t.contains("sports") || t.contains("运动")
                || t.contains("sesamedog")) {
            return "运动";
        }
        if (t.contains("adtask") || t.contains("xlight") || t.contains("adexchange")) {
            return "广告";
        }
        if (t.contains("callapp") || t.contains("thirdjump") || t.contains("jump")) {
            return "跳转";
        }
        return "其他";
    }

    /** 调用方已持有 CaptureStore.class 锁。文件 mtime 未变时不解析。 */
    private static void loadSettingsLocked() {
        long mtime = SETTINGS_FILE.exists() ? SETTINGS_FILE.lastModified() : -1;
        if (mtime == settingsFileMtime) {
            return;
        }
        settingsFileMtime = mtime;
        settingsEnabled = false;
        settingsCapacityMb = DEFAULT_CAPACITY_MB;
        settingsUnlimited = false;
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
            int cap = extractNumber(json, "capacityMb", DEFAULT_CAPACITY_MB);
            if (cap > 0) {
                settingsCapacityMb = cap;
            }
            int ui = json.indexOf("\"unlimited\"");
            if (ui >= 0) {
                int c = json.indexOf(':', ui + 11);
                if (c >= 0) {
                    settingsUnlimited = json.substring(c + 1).trim().startsWith("true");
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
            settingsCapacityMb = DEFAULT_CAPACITY_MB;
            settingsUnlimited = false;
        }
        logSettingsLocked();
    }

    /** 取 JSON 里的数字字段（不带引号）；取不到或非法返回默认值。 */
    private static int extractNumber(String json, String key, int def) {
        try {
            String needle = "\"" + key + "\"";
            int i = json.indexOf(needle);
            if (i < 0) {
                return def;
            }
            int c = json.indexOf(':', i + needle.length());
            if (c < 0) {
                return def;
            }
            int s = c + 1;
            while (s < json.length() && (json.charAt(s) == ' ' || json.charAt(s) == '\t')) {
                s++;
            }
            int e = s;
            while (e < json.length() && Character.isDigit(json.charAt(e))) {
                e++;
            }
            if (e == s) {
                return def;
            }
            return Integer.parseInt(json.substring(s, e));
        } catch (Throwable ignored) {
            return def;
        }
    }

    /** 设置变化时在 status.log 留一行，方便在 App 诊断区看到当前窗口。 */
    private static void logSettingsLocked() {
        String cap = settingsUnlimited ? "不限制" : settingsCapacityMb + "MB";
        String key = settingsEnabled
                ? "on " + formatTimeMin(settingsStartMin) + "-" + formatTimeMin(settingsEndMin)
                        + " cap:" + cap
                : "off cap:" + cap;
        if (key.equals(settingsLoggedKey)) {
            return;
        }
        settingsLoggedKey = key;
        status("定时抓取：" + (settingsEnabled
                ? "只在 " + formatTimeMin(settingsStartMin) + "–"
                        + formatTimeMin(settingsEndMin) + "（本地时间）内记录"
                : "已关闭，全天抓取")
                + "；容量上限 " + cap);
    }

    /** UI 侧保存设置：立即写文件；hook 侧最迟 60 秒后读到新值。 */
    public static void saveSettings(boolean enabled, String start, String end,
                                    int capacityMb, boolean unlimited) {
        synchronized (CaptureStore.class) {
            try {
                ensureDir();
                if (capacityMb <= 0) {
                    capacityMb = DEFAULT_CAPACITY_MB;
                }
                String json = "{\"enabled\":" + enabled
                        + ",\"start\":\"" + jsonEsc(start == null ? "00:00" : start) + "\""
                        + ",\"end\":\"" + jsonEsc(end == null ? "00:00" : end) + "\""
                        + ",\"capacityMb\":" + capacityMb
                        + ",\"unlimited\":" + unlimited + "}";
                writeFile(SETTINGS_FILE, json.getBytes(StandardCharsets.UTF_8));
                settingsLastCheckMs = 0; // 本进程下次判定立即重读
            } catch (Throwable ignored) {
            }
        }
    }

    /** UI 侧读取当前设置：{enabled, start, end, capacityMb, unlimited}；
     * 文件缺失时为 {false, "00:00", "00:00", "500", "false"}；老文件没有
     * 新字段时读作默认值。 */
    public static String[] readSettings() {
        String[] def = {"false", "00:00", "00:00",
                String.valueOf(DEFAULT_CAPACITY_MB), "false"};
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
            int cap = extractNumber(json, "capacityMb", DEFAULT_CAPACITY_MB);
            if (cap > 0) {
                def[3] = String.valueOf(cap);
            }
            int ui = json.indexOf("\"unlimited\"");
            if (ui >= 0) {
                int c = json.indexOf(':', ui + 11);
                if (c >= 0) {
                    def[4] = json.substring(c + 1).trim().startsWith("true") ? "true" : "false";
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

    // ---- Hook 开关（v2.0.6） ----
    //
    // 抓取类型勾选：UI（模块 App 进程）写 hooks.json，hook（支付宝进程）读。
    // 格式：{"rpc":true,"mtop":true,"script":true,"http":true,
    //        "xlight":true,"h5":true,"trigger":true}。
    // 缺省（文件不存在、字段缺失、文件损坏）一律按 true（全量抓取仍是默认；
    // 用户 2026-12-02 定的“不加白名单、不采样、不关 hook”是默认行为，勾选
    // 只是让用户在明确想要窄化时能关掉几类）。出错时一律放行，绝不因设置
    // 问题静默停抓。HookEntry 在装 hook 时读（类加载卡点 / scheduleRetry），
    // 所以改动只在下次重启支付宝后生效——已装上的 hook 不会被中途拆掉。
    public static final String HOOK_RPC = "rpc";
    public static final String HOOK_MTOP = "mtop";
    public static final String HOOK_SCRIPT = "script";
    public static final String HOOK_HTTP = "http";
    public static final String HOOK_XLIGHT = "xlight";
    public static final String HOOK_H5 = "h5";
    public static final String HOOK_TRIGGER = "trigger";
    public static final String[] HOOK_KEYS = {
            HOOK_RPC, HOOK_MTOP, HOOK_SCRIPT, HOOK_HTTP, HOOK_XLIGHT, HOOK_H5, HOOK_TRIGGER};
    /** 勾选框上的中文名，与 HOOK_KEYS 一一对应。 */
    public static final String[] HOOK_LABELS = {
            "RPC", "Mtop", "脚本", "厂商 HTTP", "xlight", "H5", "触发"};
    public static final File HOOKS_FILE = new File(DIR, "hooks.json");
    private static long hooksFileMtime = -2; // -2 = 从未读过
    private static boolean[] hooksEnabled = {true, true, true, true, true, true, true};

    /** 某类 hook 是否启用：文件缺失/损坏/键缺失时一律 true（全量默认）。 */
    public static boolean isHookEnabled(String key) {
        synchronized (CaptureStore.class) {
            loadHooksLocked();
            for (int i = 0; i < HOOK_KEYS.length; i++) {
                if (HOOK_KEYS[i].equals(key)) {
                    return hooksEnabled[i];
                }
            }
            return true; // 未知键：放行
        }
    }

    /** UI 侧读取当前勾选：boolean[7]，顺序与 HOOK_KEYS 一致；文件缺失时全 true。 */
    public static boolean[] readHookSettings() {
        synchronized (CaptureStore.class) {
            loadHooksLocked();
            return hooksEnabled.clone();
        }
    }

    /** UI 侧保存勾选：立即写 hooks.json；本进程下次判定立即重读。 */
    public static void saveHookSettings(boolean[] enabled) {
        synchronized (CaptureStore.class) {
            try {
                ensureDir();
                StringBuilder sb = new StringBuilder("{");
                for (int i = 0; i < HOOK_KEYS.length; i++) {
                    if (i > 0) {
                        sb.append(',');
                    }
                    boolean v = enabled != null && i < enabled.length && enabled[i];
                    sb.append('"').append(HOOK_KEYS[i]).append("\":").append(v);
                }
                sb.append('}');
                writeFile(HOOKS_FILE, sb.toString().getBytes(StandardCharsets.UTF_8));
                hooksFileMtime = -2; // 强制下次重读
            } catch (Throwable ignored) {
            }
        }
    }

    /** 各 Hook 类别已抓条数 int[7]，顺序同 HOOK_KEYS；供设置页勾选框标签用。
     * 口径与 MainActivity 的列表一致：index 有记录但文件已不存在的不算；
     * 目录里没进 index 的文件按后缀归类（.dis.txt→dis，.js→js，.bin→bin）。 */
    public static int[] countHookCategories() {
        int[] counts = new int[HOOK_KEYS.length];
        Set<String> indexed = new HashSet<>();
        File index = new File(DIR, "index.jsonl");
        if (index.exists()) {
            try (BufferedReader r = new BufferedReader(
                    new InputStreamReader(new FileInputStream(index), StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null) {
                    line = line.trim();
                    if (line.isEmpty()) {
                        continue;
                    }
                    String file = extractStringField(line, "file");
                    if (file != null && !file.isEmpty()) {
                        indexed.add(file);
                        if (!new File(DIR, file).exists()) {
                            continue; // 文件已删：不算
                        }
                    }
                    int idx = hookIndexForKind(extractStringField(line, "kind"));
                    if (idx >= 0) {
                        counts[idx]++;
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        File[] files = DIR.listFiles();
        if (files != null) {
            for (File f : files) {
                String n = f.getName();
                if (!f.isFile() || indexed.contains(n) || n.equals("index.jsonl")
                        || n.equals("status.log") || n.equals("capture_settings.json")
                        || n.equals("hooks.json") || n.startsWith("rpc_census_")) {
                    continue;
                }
                String kind;
                if (n.endsWith(".dis.txt")) {
                    kind = "dis";
                } else if (n.endsWith(".js")) {
                    kind = "js";
                } else if (n.endsWith(".bin")) {
                    kind = "bin";
                } else {
                    continue;
                }
                int idx = hookIndexForKind(kind);
                if (idx >= 0) {
                    counts[idx]++;
                }
            }
        }
        return counts;
    }

    /** kind → Hook 类别下标；脚本类 kind（js/bin/dis）都算“脚本”。 */
    private static int hookIndexForKind(String kind) {
        if ("rpc".equals(kind)) {
            return 0;
        }
        if ("mtop".equals(kind)) {
            return 1;
        }
        if ("js".equals(kind) || "bin".equals(kind) || "dis".equals(kind)) {
            return 2;
        }
        if ("http".equals(kind)) {
            return 3;
        }
        if ("xlight".equals(kind)) {
            return 4;
        }
        if ("h5".equals(kind)) {
            return 5;
        }
        if ("trigger".equals(kind)) {
            return 6;
        }
        return -1;
    }

    /** 取一行 JSON 里的字符串字段；取不到返回 null。 */
    private static String extractStringField(String json, String key) {
        try {
            String needle = "\"" + key + "\"";
            int i = json.indexOf(needle);
            if (i < 0) {
                return null;
            }
            int c = json.indexOf(':', i + needle.length());
            if (c < 0) {
                return null;
            }
            int q1 = json.indexOf('"', c + 1);
            if (q1 < 0) {
                return null;
            }
            int q2 = json.indexOf('"', q1 + 1);
            if (q2 < 0) {
                return null;
            }
            return json.substring(q1 + 1, q2);
        } catch (Throwable ignored) {
            return null;
        }
    }

    /** 文件 mtime 未变时不解析；文件缺失/损坏时回到全 true。 */
    private static void loadHooksLocked() {
        long mtime = HOOKS_FILE.exists() ? HOOKS_FILE.lastModified() : -1;
        if (mtime == hooksFileMtime) {
            return;
        }
        hooksFileMtime = mtime;
        boolean[] def = {true, true, true, true, true, true, true};
        if (mtime < 0) {
            hooksEnabled = def;
            return;
        }
        try {
            String json = new String(readAllBytes(HOOKS_FILE), StandardCharsets.UTF_8);
            boolean[] v = new boolean[HOOK_KEYS.length];
            for (int i = 0; i < HOOK_KEYS.length; i++) {
                v[i] = extractBool(json, HOOK_KEYS[i], true);
            }
            hooksEnabled = v;
        } catch (Throwable ignored) {
            hooksEnabled = def;
        }
    }

    /** 取 JSON 里的布尔字段；取不到或非法返回默认值。 */
    private static boolean extractBool(String json, String key, boolean def) {
        try {
            String needle = "\"" + key + "\"";
            int i = json.indexOf(needle);
            if (i < 0) {
                return def;
            }
            int c = json.indexOf(':', i + needle.length());
            if (c < 0) {
                return def;
            }
            String rest = json.substring(c + 1).trim();
            if (rest.startsWith("true")) {
                return true;
            }
            if (rest.startsWith("false")) {
                return false;
            }
            return def;
        } catch (Throwable ignored) {
            return def;
        }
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
        ensureCapacityInit();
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
