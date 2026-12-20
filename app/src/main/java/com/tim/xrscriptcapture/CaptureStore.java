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
 * "http" (XR 厂商 HTTP 调用记录，见 captureHttp，v2.0.4),
 * "minihttp" (小程序/小游戏全通道抓包记录，见 captureMiniHttp，v2.0.8)。
 * tags: 标签数组 [业务, 类型, 来源, (op/api 短名)]，见 tagsFor。
 *
 * v2.0.8：① 新增 minihttp 记录（gr 小程序 hook 的结构化落点，
 * 每条独立事件、不做 MD5 去重，响应体超 64KB 截断）；② hook 开关细化为
 * HOOK_POINT_KEYS.length 个点（大类 + tier 默认值判定，见 §4.3；v2.0.46 已下线 3.7.6 专用点）
 * 大类 mini；③ 跨重启去重修复（选 §2.2 方案 b：capture() 先等
 * indexLoaded 置位再查 seenMd5，2s 超时兜底放行）；④ 索引轮转
 * （超 5,000 行或 5MB 时归档为 index-YYYYMMDD-HHmmss.jsonl）；⑤ 新 bin
 * 捕获后调 RepoUploader.onNewBin，启动时调一次 syncKnownHashes
 * （均为后台、尽力而为、绝不阻塞抓取/写盘）。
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

    /** status 队列满时丢掉的行数（下一行成功入队时补记一行说明）。 */
    private static final java.util.concurrent.atomic.AtomicLong droppedStatusLines =
            new java.util.concurrent.atomic.AtomicLong();

    /**
     * Append one diagnostics line to status.log. Never throws, never blocks.
     *
     * 2026-12-20 ANR 修（根因二）：旧版在这里 synchronized 后同步写文件，
     * 而它常在 maybeHookClass 的类加载锁里被调（log()）——写盘卡在
     * openat 时，全进程类加载都堵在后面。抓包内容 2.0.2 就改后台队列了，
     * status 没跟上。现在 status 只在调用线程拼一行文本、非阻塞丢进与
     * 抓包同一条写盘队列就返回，锁里不碰文件、不等队列：
     * - 顺序：同一条 FIFO 队列，status 行与抓包记录保持入队先后。
     * - 进程刚起来：队列是静态初始化的，永远「就绪」；status 只入队、
     *   不拉写盘线程（2026-12-20 审计）。initZygote 的 log() 曾顺着这里
     *   把 writer 拉起来，:push/:tools 等从不抓包的子进程于是全跑一遍
     *   writerInit（读索引、同步上传哈希、排全量校准）。线程改由两个
     *   正当启动点拉：主进程 handleLoadPackage（startWriterForMainProcess）
     *   和第一次真抓包（enqueueTask/awaitIndexLoaded）；线程没起来之前
     *   行就躺在队列里，起来后按序落盘，不崩、不回退同步写。代价是
     *   工具 App 自己读设置记的那行 status 没人写（它不抓包、也不是
     *   宿主主进程）——同一行支付宝进程重读设置时还会记，不丢信息。
     * - 队列满（写盘线程被磁盘拖住）：offer 立刻失败，这行丢掉并计数，
     *   下一行成功入队时补一行「丢了 N 行」——诊断日志宁可丢，不许
     *   反过来堵住调用线程（抓包记录的入队策略不变，仍是等 + 兜底，
     *   不丢记录；两者策略不同是故意的）。
     */
    public static void status(String msg) {
        if (msg == null || Boolean.TRUE.equals(writingStatus.get())) {
            return;
        }
        writingStatus.set(Boolean.TRUE);
        try {
            String stamp = formatTime(System.currentTimeMillis());
            long dropped = droppedStatusLines.getAndSet(0);
            String line = (dropped > 0
                    ? stamp + " (status 写盘队列满，丢了 " + dropped + " 行诊断日志)\n"
                    : "") + stamp + " " + msg + "\n";
            if (!writeQueue.offer(WriteTask.status(line))) {
                droppedStatusLines.addAndGet(dropped + 1);
            }
            // 不拉写盘线程：见方法注释（子进程不许因一行诊断跑 writerInit）。
        } catch (Throwable ignored) {
        } finally {
            writingStatus.set(Boolean.FALSE);
        }
    }

    /** 写盘线程专用：把一条 status 行落盘（旧 status() 的文件部分原样，
     * 只去掉了锁——本进程内只有写盘线程写 status.log，跨进程的竞态与
     * 旧版相同，旧版的进程内锁本来也管不了别的进程）。 */
    private static void writeStatusLine(String line) {
        try {
            if (!DIR.exists() && !DIR.mkdirs() && !DIR.exists()) {
                return; // not writable from this process (e.g. not Alipay)
            }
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
        }
    }

    private static final String HOST_PKG = "com.eg.android.AlipayGphone";
    /** 只缓存「是」：cmdline 还没就绪时（zygote 阶段/进程刚 fork）读到的
     * 「否」一旦缓存就永久生效，宿主进程会一辈子被当外人——HookEntry 的
     * isHostProcess 早就是这个规矩（v1.3 教训），这里原来漏了。 */
    private static volatile boolean mainProcessYes = false;

    /** /proc/self/cmdline 的进程名（第一个 NUL 之前）；读不到返回 ""。
     * 不用 trim() 凑合：主进程判定要整串相等，参数段混进来就会误判。 */
    private static String processName() {
        try {
            java.io.FileInputStream fis = new java.io.FileInputStream("/proc/self/cmdline");
            byte[] buf = new byte[256];
            int n = fis.read(buf);
            fis.close();
            if (n <= 0) {
                return "";
            }
            int end = 0;
            while (end < n && buf[end] != 0) {
                end++;
            }
            return new String(buf, 0, end, StandardCharsets.UTF_8).trim();
        } catch (Throwable ignored) {
            return "";
        }
    }

    /** 本进程是不是支付宝主进程（进程名恰为包名，:push/:tools 等不算；
     * 旧 isHostProcess 的唯一调用点已收紧到主进程，函数一并删了）。
     * 上传同步与容量全量校准只许主进程跑；只缓存「是」——cmdline 没
     * 就绪时读到的「否」不算数、下次再读。子进程因此每次判都要重读
     * 一次 cmdline，但调用点都在后台线程且有节流（writerInit 一次、
     * 容量检查 10 秒节流），不进任何热路径。 */
    private static boolean isMainProcess() {
        if (mainProcessYes) {
            return true;
        }
        boolean main = HOST_PKG.equals(processName());
        if (main) {
            mainProcessYes = true;
        }
        return main;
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

    /** 一条待写盘任务：内容文件（index-only 任务为 null）+ 已拼好的 index 行；
     * 2026-12-20 起 status.log 行、hook_status.json 快照、sealed 追加行
     * （contexts/vt0）也走同一条队列，调用线程一律不碰文件。 */
    private static final class WriteTask {
        final File file;
        final byte[] fileBytes;
        final byte[] indexBytes;
        /** v2.0.46：写盘成功后才跑的回调（bin 上传用，防文件还没落盘就上传）。 */
        final Runnable onWritten;
        /** 非 null = 一行 status.log（已带时间戳与换行）。 */
        final String statusLine;
        /** file 用追加而不是覆盖（sealed/contexts.jsonl、vt0.jsonl）。 */
        final boolean append;
        /** true = 写一份 hook_status.json 最新快照（写盘时才取，见 enqueueHookStatus）。 */
        final boolean hookStatus;

        WriteTask(File file, byte[] fileBytes, byte[] indexBytes) {
            this(file, fileBytes, indexBytes, null);
        }

        WriteTask(File file, byte[] fileBytes, byte[] indexBytes, Runnable onWritten) {
            this.file = file;
            this.fileBytes = fileBytes;
            this.indexBytes = indexBytes;
            this.onWritten = onWritten;
            this.statusLine = null;
            this.append = false;
            this.hookStatus = false;
        }

        private WriteTask(File file, byte[] fileBytes, String statusLine,
                          boolean append, boolean hookStatus) {
            this.file = file;
            this.fileBytes = fileBytes;
            this.indexBytes = null;
            this.onWritten = null;
            this.statusLine = statusLine;
            this.append = append;
            this.hookStatus = hookStatus;
        }

        static WriteTask status(String line) {
            return new WriteTask(null, null, line, false, false);
        }

        static WriteTask appendTo(File file, byte[] bytes) {
            return new WriteTask(file, bytes, null, true, false);
        }

        static WriteTask hookStatus() {
            return new WriteTask(null, null, null, false, true);
        }
    }

    /** 写盘线程启动专用锁：不能用 CaptureStore.class——status() 可能在
     * 类加载锁里首次调用，启动线程若要排抓包大锁，等于把堵点挪了个位置。 */
    private static final Object WRITER_START_LOCK = new Object();
    /** index.jsonl 追加专用锁：写盘线程写 index 时不许持有 CaptureStore.class，
     * 否则一次慢写盘会堵住所有 capture 入口和类加载锁里的 isHookPointEnabled。 */
    private static final Object INDEX_LOCK = new Object();

    /** HookEntry.handleLoadPackage 调：只有主进程在这里拉起写盘线程
     * （排队中的 status/hook_status 随即落盘，writerInit 的读索引与
     * 上传同步也趁包加载期在后台跑完）。子进程不在这里起，等第一次
     * 真抓包——从不抓包的 :push/:tools 就此一辈子不跑 writerInit。 */
    public static void startWriterForMainProcess() {
        if (isMainProcess()) {
            ensureWriterStarted();
        }
    }

    /** 首次抓取时启动写盘线程（只启动一次；启动本身不做磁盘 I/O）。
     * 启动点只有抓包相关那几处：主进程 handleLoadPackage、enqueueTask、
     * awaitIndexLoaded、hasCapacityForXr40 的容量未初始化兜底；
     * status/hook_status 这类诊断入队一律不拉线程。 */
    private static void ensureWriterStarted() {
        if (writerStarted) {
            return;
        }
        synchronized (WRITER_START_LOCK) {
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
                if (task.statusLine != null) {
                    writeStatusLine(task.statusLine);
                } else if (task.hookStatus) {
                    writeHookStatusNow();
                } else {
                    if (task.file != null && task.fileBytes != null) {
                        if (task.append) {
                            appendFile(task.file, task.fileBytes);
                        } else {
                            writeFile(task.file, task.fileBytes);
                        }
                    }
                    if (task.indexBytes != null) {
                        appendIndexBytes(task.indexBytes);
                    }
                    if (task.onWritten != null) {
                        try { task.onWritten.run(); } catch (Throwable ignored) { }
                    }
                }
            } catch (Throwable ignored) {
                // 单条写盘失败不杀写盘线程，其余记录继续写；回调不跑（文件没落盘不上传）
            }
            // 容量计数顺带落盘（内部按时间节流，没到点立刻返回）。
            try {
                persistCapacityCounterIfDue();
            } catch (Throwable ignored) {
            }
        }
    }

    /** 写盘线程首次动作：建目录、读 index 重建去重集、读容量计数。
     * v2.0.8：同时数出当前索引行数（供索引轮转用）；末尾调一次
     * RepoUploader.syncKnownHashes()（后台、尽力而为，见 §6.4）。
     * 2026-12-20（根因三）：不再扫目录算占用。分身抓包目录 41,101 个
     * 平铺文件、主应用 58,054 个，冷启动逐个 stat 把写盘队列和
     * indexLoaded 一起拖住。占用改读持久化计数文件（见容量上限段）；
     * 计数缺失或太旧时排一次延迟后台校准，避开冷启动窗口。当前
     * index.jsonl 有轮转上限（5,000 行 / 5MB），读它不贵，保留。 */
    private static void writerInit() {
        try {
            if (!DIR.exists()) {
                DIR.mkdirs();
            }
            java.util.Set<String> seen = new java.util.HashSet<>();
            int lines = 0;
            if (INDEX.exists()) {
                try (BufferedReader r = new BufferedReader(
                        new InputStreamReader(new FileInputStream(INDEX),
                                StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = r.readLine()) != null) {
                        lines++;
                        String md5 = extractField(line, "md5");
                        if (md5 != null && !md5.isEmpty()) {
                            seen.add(md5);
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
            long[] counter = readCapacityCounter();
            final int scannedLines = lines;
            synchronized (INDEX_LOCK) {
                indexLineCount = scannedLines;
            }
            synchronized (CaptureStore.class) {
                seenMd5.addAll(seen);
                if (counter != null) {
                    // dirBytes 此刻是初始化完成前已入队记录的增量，加在
                    // 持久化基数上（旧版取 max，增量比基数小时会丢增量）。
                    capacityGen = counter[1];
                    capacityCalibratedAt = counter[2];
                    lastSyncedDirBytes = counter[0];
                    dirBytes += counter[0];
                }
                capacityInit = true;
                indexLoaded = true;
            }
            if (isMainProcess() && (counter == null
                    || System.currentTimeMillis() - counter[2] > CAPACITY_CALIBRATE_MAX_AGE_MS)) {
                // 没计数（首次升级/目录被外部清掉）或校准太旧：延迟两分钟
                // 在低优先级线程里全量数一次，冷启动窗口不碰目录。这两分钟
                // 内容量按现有计数（缺失时为 0 + 本进程增量）判断，宁可
                // 短暂多抓，不堵启动。只许主进程排（2026-12-20 审计）：
                // 旧版每个抓包子进程冷启动都各排一次五万文件的全量扫描，
                // 还各换一代次互相打架。子进程等主进程校准完，落盘时
                // 读到更新代次整份采用即可；主进程一直没起来时子进程按
                // 现有计数判断，与校准延迟那两分钟同口径。
                scheduleCapacityCheck(CAPACITY_CALIBRATE_DELAY_MS, true);
            }
        } catch (Throwable ignored) {
            synchronized (CaptureStore.class) {
                capacityInit = true;
                indexLoaded = true;
            }
        }
        // v2.0.8 §6.4：启动时同步一次仓库已知 hash 集（RepoUploader 内部
        // 自己开后台线程；这里只管调，任何异常都不得影响抓取/写盘）。
        // 2026-12-20 先限支付宝进程（工具 App 不许顺便跑上传同步），
        // 审计再收紧到主进程：syncKnownHashes 末尾 drainPending 会把
        // 持久化待上传队列整个重排，队列去重集是进程内的，每个子进程
        // 都跑一遍就是多份并发上传同一条。子进程自己新抓的 bin 仍由
        // onNewBin 入持久化队列并当场传，不靠这次启动同步；传失败留
        // 在队列里，等主进程下次启动 drain。
        try {
            if (isMainProcess()) {
                RepoUploader.syncKnownHashes();
            }
        } catch (Throwable ignored) {
        }
    }

    /**
     * 把写盘任务丢进后台队列立刻返回。队列满时按 200ms 切片等待，绝不丢记录；
     * 写盘线程卡住超过 2s 的兜底是调用线程直接写（仍不丢记录，实测不应触发）。
     */
    private static void enqueueWrite(File file, byte[] fileBytes, byte[] indexBytes) {
        enqueueWrite(file, fileBytes, indexBytes, null);
    }

    private static void enqueueWrite(File file, byte[] fileBytes, byte[] indexBytes,
                                     Runnable onWritten) {
        enqueueTask(new WriteTask(file, fileBytes, indexBytes, onWritten));
    }

    private static void enqueueTask(WriteTask task) {
        ensureWriterStarted();
        File file = task.file;
        byte[] fileBytes = task.fileBytes;
        byte[] indexBytes = task.indexBytes;
        Runnable onWritten = task.onWritten;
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
                        if (task.append) {
                            appendFile(file, fileBytes);
                        } else {
                            writeFile(file, fileBytes);
                        }
                    }
                    if (indexBytes != null) {
                        appendIndexBytes(indexBytes);
                    }
                    if (onWritten != null) {
                        try { onWritten.run(); } catch (Throwable ignored) { }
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

    // ---- v2.0.8 P1-1：索引轮转 ----
    //
    // 索引超过 5,000 行或 5MB 时轮转为 index-YYYYMMDD-HHmmss.jsonl，另起
    // 新索引。轮转只换文件：内存里的 seenMd5 不动（本进程内去重仍覆盖
    // 轮转前的 hash）；下次进程启动重建 seenMd5 时只读当前索引（spec
    // §3.2 P1-1），轮转前的 bin 在重启后理论上可再记一次——这是 spec
    // 接受的取舍，换来启动时不必全量扫归档索引。
    private static final int INDEX_MAX_LINES = 5000;
    private static final long INDEX_MAX_BYTES = 5L * 1024 * 1024;
    /** 当前索引已有的行数（writerInit 数出，之后每追加一行 +1；只在
     * INDEX_LOCK 内读写，2026-12-20 起不再用抓包大锁）。 */
    private static long indexLineCount = 0;

    /** 后台写盘线程：把一条已拼好的 index 行追加进 index.jsonl。
     * v2.0.8：追加前先判轮转（锁内判、锁内写；enqueueWrite 的 2s 兜底
     * 直写路径也走这里，同样受锁保护）。
     * 2026-12-20：锁换成 INDEX_LOCK。旧版写盘线程持 CaptureStore.class
     * 写文件，磁盘一慢，类加载锁里的 isHookPointEnabled 和所有 capture
     * 入口全堵在这一把锁后面——这正是 ANR 链条的中间一节。 */
    private static void appendIndexBytes(byte[] bytes) throws Exception {
        synchronized (INDEX_LOCK) {
            rotateIndexIfNeededLocked();
            try (FileOutputStream out = new FileOutputStream(INDEX, true)) {
                out.write(bytes);
            }
            indexLineCount++;
        }
    }

    /** 调用方已持有 CaptureStore.class 锁。超限时把当前索引重命名归档，
     * 下一次追加即新建空索引。重命名失败时不抛错、不丢记录（继续追加）。 */
    private static void rotateIndexIfNeededLocked() {
        try {
            if (!INDEX.exists()) {
                return;
            }
            if (indexLineCount < INDEX_MAX_LINES && INDEX.length() < INDEX_MAX_BYTES) {
                return;
            }
            String stamp = new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US)
                    .format(new Date());
            File archived = new File(DIR, "index-" + stamp + ".jsonl");
            if (INDEX.renameTo(archived)) {
                indexLineCount = 0;
            }
        } catch (Throwable ignored) {
            // 轮转失败不影响写盘：继续往当前索引追加
        }
    }

    private static final Set<String> seenMd5 = new HashSet<>();
    private static final Map<String, Long> lastTrigger = new HashMap<>();
    /** 写盘线程重建完 seenMd5 后置位；capture() 的去重检查先等它
     * （v2.0.8 §2.2 方案 b）。volatile：等待方在锁外读。 */
    private static volatile boolean indexLoaded = false;

    /** v2.0.8 §2.2 去重修复，选方案 (b)：
     *
     * 根因：capture() 在 synchronized 里查 seenMd5，但不等 indexLoaded
     * 置位——writerInit() 在写盘线程首次动作时才从索引重建 seenMd5，
     * 重建完成前到达的 capture() 查的是空集，重复的就漏进来了
     * （同一 MD5 在单份索引里出现 57 次）。
     *
     * 为什么不选 (a)：(a) 的“enqueueWrite 在 indexLoaded 置位前阻塞”
     * 拦不住重复——capture() 查 seenMd5 在先、enqueueWrite 在后，
     * 等 enqueue 时去重决定早已做出，重复记录照样入队。(a) 只有把
     * 检查本身也挪到等待之后才有效，那正是 (b)。
     * 为什么不选 (c)：sidecar 要多维护一份去重集文件（写时序、损坏、
     * 与索引不一致时以谁为准），比等一次重建复杂，且解决不了
     * “重建完成前到达的调用”本身。
     *
     * (b) 的做法：capture() 在进锁查 seenMd5 之前先等 indexLoaded
     * 置位；2 秒超时兜底，超时后放行、不丢记录。等待在锁外做（写盘
     * 线程置位 indexLoaded 需要进同一把锁，锁内等会死锁）。 */
    private static final long INDEX_LOAD_WAIT_TIMEOUT_MS = 2000;
    private static final long INDEX_LOAD_WAIT_STEP_MS = 10;

    /** 在锁外等写盘线程重建完 seenMd5；已置位时立即返回，超时后放行。 */
    private static void awaitIndexLoaded() {
        if (indexLoaded) {
            return;
        }
        ensureWriterStarted(); // 没启动写盘线程就永远等不到置位
        long waitedMs = 0;
        while (!indexLoaded && waitedMs < INDEX_LOAD_WAIT_TIMEOUT_MS) {
            try {
                Thread.sleep(INDEX_LOAD_WAIT_STEP_MS);
            } catch (InterruptedException e) {
                break;
            }
            waitedMs += INDEX_LOAD_WAIT_STEP_MS;
        }
    }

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

    /** Capture raw bytes (from getModuleBytecode / decode helpers).
     * v2.0.2：调用线程只做内存里的事（md5/去重/文件名/index 行），写盘走后台队列。
     * v2.0.8：去重检查前先等 indexLoaded（方案 b，见 awaitIndexLoaded）；
     * 新 bin（kind="bin"）记入 index 后调 RepoUploader.onNewBin（§6.4）。
     * v2.0.35：嗅探（文本→js / 二进制→bin）后走 captureWithKind 落盘。 */
    public static void capture(String hook, String name, byte[] data) {
        if (data == null || data.length == 0 || !isWithinWindow()) {
            return;
        }
        awaitIndexLoaded();
        boolean text = looksLikeText(data);
        captureWithKind(hook, name, data, text ? "js" : "bin",
                text ? "js" : "bin", !text);
    }

    /** 存一条 XR 密封脚本原文（v2.0.35，vo.d / nw4.r / executeSealed 用）：
     * 内容是明文 JS 源码，存 .js 文件、index kind="xrs"，与旧 .bin 同属
     * “XR脚本”分类（完整内容脚本），与 compile/evaluate 碎片（kind="js"）
     * 区分开；新条目同样触发仓库上传。 */
    public static void captureXrScript(String hook, String name, String text) {
        if (text == null || text.isEmpty() || !isWithinWindow()) {
            return;
        }
        awaitIndexLoaded();
        captureWithKind(hook, name, text.getBytes(StandardCharsets.UTF_8),
                "xrs", "js", true);
    }

    /** 按指定 kind/ext 落盘（v2.0.35：capture() 的嗅探版与 captureXrScript()
     * 的指定版共用）。upload=true 时新条目触发 RepoUploader.onNewBin
     *（完整脚本上传；.js 文本与 .bin 同走这条路）。 */
    private static void captureWithKind(String hook, String name, byte[] data,
                                        String kind, String ext, boolean upload) {
        File file;
        byte[] indexBytes;
        String newMd5 = null;
        synchronized (CaptureStore.class) {
            try {
                String md5 = md5Hex(data);
                if (seenMd5.contains(md5)) {
                    return; // already captured
                }
                String fileName = datedRelPath(fileNameFor(name, md5, ext));
                if (!hasCapacity(data.length + 512)) {
                    onCapacityHit();
                    return;
                }
                indexBytes = buildIndexLineBytes(hook, name, data.length, md5,
                        kind, fileName);
                file = new File(DIR, fileName);
                dirBytes += data.length + indexBytes.length;
                seenMd5.add(md5);
                if (upload) {
                    newMd5 = md5;
                }
                capacityWarned = false;
            } catch (Throwable t) {
                HookEntry.log("capture failed (" + hook + "): " + t);
                return;
            }
        }
        if (newMd5 != null) {
            // v2.0.46：上传挂到写盘成功回调，文件真正落盘后才触发
            // （旧版 enqueue 后立刻上传，后台读文件时可能还没写/写一半）。
            final File upFile = file;
            final String upName = name;
            final String upMd5 = newMd5;
            enqueueWrite(file, data, indexBytes, new Runnable() {
                @Override public void run() {
                    try {
                        RepoUploader.onNewBin(upFile, upName, xrVersion(), upMd5);
                    } catch (Throwable ignored) {
                    }
                }
            });
        } else {
            enqueueWrite(file, data, indexBytes);
        }
    }

    /** XR 应用的 versionName（只用于新 bin 上传的文件名标注，见 §6.2）。
     * 代码库里没有现成的 XR 版本获取方式（"3.7.6" 只以字面量出现在注释
     * 里），所以用 PackageManager 读 XR 应用的 versionName；读不到时
     * fallback "3.7.6"。
     * 读法：经 ActivityThread.currentApplication()（反射，不依赖
     * Hidden API 的编译期引用）拿 Application，再调 PackageManager。
     * 两个进程都可用：hook 进程（支付宝内）与模块 App 进程都能查到
     * 已安装的 XR 包。结果缓存，只读一次。
     * 包名已核实：xr-3.7.6.apk（aapt2：name='com.leo.xposed.xradiant'
     * versionCode='11408' versionName='3.7.6'）；之前误写成支付宝包名
     * 会读到支付宝的 versionName，2026-12-04 集成时修正。
     * TODO: 若 XR 改包名或 versionName 规则变化，这里 fallback 的
     * "3.7.6" 会过期——届时按实际版本更新该常量。 */
    public static final String XR_PACKAGE = "com.leo.xposed.xradiant";
    private static final String XR_VERSION_FALLBACK = "3.7.6";
    private static String cachedXrVersion = null;

    static String xrVersion() {
        if (cachedXrVersion != null) {
            return cachedXrVersion;
        }
        String v = null;
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            Object app = at.getMethod("currentApplication").invoke(null);
            if (app != null) {
                Object pm = app.getClass().getMethod("getPackageManager").invoke(app);
                Object pi = pm.getClass()
                        .getMethod("getPackageInfo", String.class, int.class)
                        .invoke(pm, XR_PACKAGE, 0);
                Object vn = pi.getClass().getField("versionName").get(pi);
                if (vn instanceof String && !((String) vn).isEmpty()) {
                    v = (String) vn;
                }
            }
        } catch (Throwable ignored) {
        }
        cachedXrVersion = v != null ? v : XR_VERSION_FALLBACK;
        return cachedXrVersion;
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

    /** pw0.y 专用：只记 index 不落文件，防千级小文件挤容量；md5 去重。 */
    public static void captureTextIndexOnly(String hook, String name, String text) {
        if (text == null || text.isEmpty() || !isWithinWindow()) return;
        String shown = text.length() > 300 ? text.substring(0, 300) + "…" : text;
        byte[] indexBytes;
        synchronized (CaptureStore.class) {
            try {
                String md5 = md5Hex(text.getBytes(StandardCharsets.UTF_8));
                if (seenMd5.contains(md5)) return;
                if (!hasCapacity(shown.length() + 512)) { onCapacityHit(); return; }
                seenMd5.add(md5);
                indexBytes = buildIndexLineBytes(hook, name + " " + shown,
                        text.length(), md5, "script", "");
                dirBytes += indexBytes.length;
                capacityWarned = false;
            } catch (Throwable ignored) {
                return;
            }
        }
        enqueueWrite(null, null, indexBytes);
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

    /** 密封事件记一行（v2.0.37）：getSealedModule 结果 / r86.w 预取结果。
     * 只记元数据，不记密文本身；不做 logTrigger 的 60 秒去重（同一模块
     * 反复失败每次都重要）；仍受 isWithinWindow（暂停/时间窗）与容量
     * 上限约束。index kind="trigger"，无文件。 */
    public static void noteSealedModuleResult(String module, String kind, String reason,
                                              String taskId, String taskRevision,
                                              String sessionId, int cipherLen, int ivLen) {
        noteSealedModuleResult("n44.getSealedModule", module, kind, reason,
                taskId, taskRevision, sessionId, cipherLen, ivLen);
    }

    /** v2.0.38：n44 与 QuickJSContext$3 共用，hook 标签由调用方传入。 */
    public static void noteSealedModuleResult(String hookLabel, String module, String kind,
                                              String reason, String taskId, String taskRevision,
                                              String sessionId, int cipherLen, int ivLen) {
        StringBuilder name = new StringBuilder();
        // v2.0.70：共享模块记录归 XR脚本分类（旧版 kind=trigger
        // 堆在 trigger 里看不见，GameTask 等被滤在面板外）。
        name.append("共享模块 ").append(module == null ? "" : module);
        name.append(" kind=").append(kind == null ? "?" : kind);
        if (reason != null) {
            name.append(" reason=").append(reason.length() > 200
                    ? reason.substring(0, 200) + "…" : reason);
        }
        if (taskId != null) {
            name.append(" task=").append(taskId);
        }
        if (taskRevision != null) {
            name.append(" rev=").append(taskRevision);
        }
        if (sessionId != null) {
            // 会话标识只留前 8 位作关联，不记全值。
            name.append(" session=").append(sessionId.length() > 8
                    ? sessionId.substring(0, 8) + "…" : sessionId);
        }
        if (cipherLen >= 0) {
            name.append(" cipher=").append(cipherLen).append("B");
        }
        if (ivLen >= 0) {
            name.append(" iv=").append(ivLen).append("B");
        }
        noteSealedEvent(hookLabel, name.toString(), "xrs");
    }

    /** r86.w 预取结果记一行（v2.0.37）：wc4 的 code/msg/symbolicCode。 */
    public static void noteSealedFetch(String module, int code, String msg,
                                       String symbolicCode) {
        StringBuilder name = new StringBuilder();
        if (module != null && !module.isEmpty()) {
            String m = module.length() > 100
                    ? module.substring(0, 100) + "…" : module;
            name.append(m).append(" ");
        }
        name.append("code=").append(code);
        if (msg != null) {
            name.append(" msg=").append(msg.length() > 200
                    ? msg.substring(0, 200) + "…" : msg);
        }
        if (symbolicCode != null) {
            name.append(" sym=").append(symbolicCode);
        }
        noteSealedEvent("r86.w", name.toString());
    }

    private static void noteSealedEvent(String hook, String name) {
        noteSealedEvent(hook, name, "trigger");
    }

    /** v2.0.53：kind 由调用方定。旧 sealed 事件保持 trigger；
     * XR 4.0 四件套/握手记录走 xrs，进主界面「XR脚本」分类。 */
    private static void noteSealedEvent(String hook, String name, String kind) {
        if (!isWithinWindow()) {
            return;
        }
        if (name == null) {
            name = "";
        }
        byte[] indexBytes;
        synchronized (CaptureStore.class) {
            try {
                if (!hasCapacity(name.length() + 512)) {
                    onCapacityHit();
                    return;
                }
                indexBytes = buildIndexLineBytes(hook, name, 0, "", kind, "");
                dirBytes += indexBytes.length;
                capacityWarned = false;
            } catch (Throwable ignored) {
                return;
            }
        }
        enqueueWrite(null, null, indexBytes);
    }

    // ---- 密封：强制冷 miss 开关与密文/密钥备份（v2.0.38） ----
    //
    // 强制冷 miss 已证无效、已下线（完善项9）：HookEntry 的
    // handleSealedModuleResult 不再谎称 NOT_IN_SNAPSHOT，本节的
    // isSealedForced/markSealedForced/noteSealedForceMiss 仅保留兼容
    // 历史 sealed_forced.txt 与旧记录，无现行调用方。密文与密钥备份
    // 是只读行为，不受影响，只受 sealed 点与 isWithinWindow 约束。

    /** 强制冷 miss 已下线：一律关（名册键保留，见 isRetiredHookPoint）。 */
    public static boolean isSealedForceMissEnabled() {
        return false;
    }

    /** 已强制过的“模块|taskId|taskRevision”集合，落盘 sealed_forced.txt
     *（每行一个 key）。进程内懒加载进内存，mark 时追加写盘。 */
    private static final File SEALED_FORCED_FILE = new File(DIR, "sealed_forced.txt");
    private static java.util.Set<String> sealedForcedSet = null;

    public static boolean isSealedForced(String key) {
        if (key == null) {
            return true; // key 拼不出时不强制（宁可少抓，不可反复逼）
        }
        synchronized (CaptureStore.class) {
            loadSealedForcedLocked();
            return sealedForcedSet.contains(key);
        }
    }

    public static void markSealedForced(String key) {
        if (key == null) {
            return;
        }
        synchronized (CaptureStore.class) {
            loadSealedForcedLocked();
            if (!sealedForcedSet.add(key)) {
                return;
            }
            try {
                if (!DIR.exists()) {
                    DIR.mkdirs();
                }
                try (FileOutputStream out = new FileOutputStream(SEALED_FORCED_FILE, true)) {
                    out.write((key + "\n").getBytes(StandardCharsets.UTF_8));
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static void loadSealedForcedLocked() {
        if (sealedForcedSet != null) {
            return;
        }
        sealedForcedSet = new java.util.HashSet<>();
        try {
            if (SEALED_FORCED_FILE.exists()) {
                String text = new String(readAllBytes(SEALED_FORCED_FILE),
                        StandardCharsets.UTF_8);
                for (String line : text.split("\n")) {
                    String k = line.trim();
                    if (!k.isEmpty()) {
                        sealedForcedSet.add(k);
                    }
                }
            }
        } catch (Throwable ignored) {
        }
    }

    /** 记一次强制冷 miss（trigger 行，便于在记录里看到哪次逼过）。 */
    public static void noteSealedForceMiss(String module, String taskId, String taskRevision) {
        StringBuilder name = new StringBuilder();
        name.append(module == null ? "" : module);
        name.append(" forced cold miss");
        if (taskId != null) {
            name.append(" task=").append(taskId);
        }
        if (taskRevision != null) {
            name.append(" rev=").append(taskRevision.length() > 8
                    ? taskRevision.substring(0, 8) + "…" : taskRevision);
        }
        noteSealedEvent("sealed-forcemiss", name.toString());
    }

    /** 文件名安全化：只留字母数字与 . _ -，其余变下划线，超长截断。 */
    private static String safeFilePart(String s) {
        if (s == null || s.isEmpty()) {
            return "unknown";
        }
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < s.length() && out.length() < 64; i++) {
            char c = s.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
                out.append(c);
            } else {
                out.append('_');
            }
        }
        return out.length() == 0 ? "unknown" : out.toString();
    }

    /** 存一份密封密文备份（v2.0.38）：sealed/ 目录下
     * <模块>-<revision前8>.cipher（密文本身）+ 同名 .json（taskId /
     * taskRevision / sessionId / hostId / schemaVersion / iv 长度与
     * base64 / bytecodeFormatId / 保存时间）。每版只存一次。
     *
     * v2.0.70 共享模块进面板解密链路：getSealedModule 的 payload 与
     * executeSealed 同构（dex 实证构造顺序 schemaVersion/sessionId/
     * hostId/taskId/taskRevision/bytecodeFormatId/iv/ciphertext），
     * AAD 五串就是 sessionId/hostId/taskId/taskRevision/
     * bytecodeFormatId。旧版只存 sealed/ 本地备份、不触发上传，
     * GameTask 等共享模块被滤在面板外。现合成一组四件套
     * （jfull_cipher/aead_iv/params）进 XR40Capture/data 走现有
     * 上传+配组+借钥匙链路，面板验签解密入库；sealed 备份与
     * .cipher+.json 上传格式面板侧也已支持（兜底）。
     * 每版只合成一次（sealed/<base>.emitted 标记），旧备份下次
     * 触发时凭 live payload 回填合成。index 归 xrs（XR脚本分类）。
     *
     * 2026-12-20 修公共模块进不了库：上一段的「每版只合成一次」是
     * 错的——.emitted 在面板确认之前就写了，面板 tag_no_hit（旧会话
     * 密文配不上新钥匙）后标记把 live 重合成也一起挡死。现行规则：
     * - .emitted 只由上传方在面板逐组 ok 后写（ok1 开头，见
     *   SealedMarks），合成只写 .pending 映射，不再「合成了就标」。
     * - 已确认入库（ok1）的版本不重合成；旧的未确认标记先迁移掉
     *   （sealed-upload 直接删、组后缀转 .pending），不挡任何事。
     * - 当前会话已有完整的 .pending 组就不重合成：那组失败了也留
     *   在上传队列里，钥匙到了自然重试，每轮重合成只是刷屏。
     * - 换了会话、或 .pending 那组文件已不齐，才按当前 live payload
     *   合成新组顶掉旧映射。只有当前会话的密文配得上当前钥匙，
     *   这正是旧标记不该挡的那一步。 */
    public static void saveSealedCipher(String module, String taskId, String taskRevision,
                                        String sessionId, String hostId, int schemaVersion,
                                        byte[] cipher, byte[] iv,
                                        String bytecodeFormatId) {
        if (cipher == null || cipher.length == 0 || !isWithinWindow()) {
            return;
        }
        String shortRev = taskRevision != null && taskRevision.length() > 8
                ? taskRevision.substring(0, 8) : (taskRevision == null ? "norev" : taskRevision);
        String base = safeFilePart(module) + "-" + safeFilePart(shortRev);
        File dir = new File(DIR, "sealed");
        File cipherFile = new File(dir, base + ".cipher");
        File jsonFile = new File(dir, base + ".json");
        // 旧未确认标记先迁移（幂等），下面的判断只看真状态。
        com.tim.xrscriptcapture.xr40.SealedMarks.migrateOne(dir, base);
        boolean firstSave = !cipherFile.exists();
        // AAD 五串或 iv 缺了合成不了（面板 TAG 必失败）；这种触发不
        // 写 .pending、也不记 index 行，等字段齐的触发再说。
        boolean canEmit = sessionId != null && !sessionId.isEmpty()
                && hostId != null && !hostId.isEmpty()
                && taskId != null && !taskId.isEmpty()
                && taskRevision != null && !taskRevision.isEmpty()
                && bytecodeFormatId != null && !bytecodeFormatId.isEmpty()
                && iv != null && iv.length > 0;
        String sessionHash =
                com.tim.xrscriptcapture.xr40.SealedMarks.sessionHash(sessionId);
        boolean needEmit = false;
        if (canEmit
                && !com.tim.xrscriptcapture.xr40.SealedMarks.isConfirmed(dir, base)) {
            com.tim.xrscriptcapture.xr40.SealedMarks.Pending pending =
                    com.tim.xrscriptcapture.xr40.SealedMarks.readPending(dir, base);
            // 同会话已有完整的一组在队列里重试，就不再合成；换了会话
            // 或那组残了，才用当前 live payload 合成新的一组。
            boolean currentGroupWaiting = pending != null
                    && !sessionHash.isEmpty()
                    && sessionHash.equals(pending.sessionHash)
                    && com.tim.xrscriptcapture.xr40.SealedMarks
                            .groupFilesPresent(dir, pending);
            needEmit = !currentGroupWaiting;
        }
        if (!firstSave && !needEmit) {
            return; // 该版已存过，且已入库或当前会话那组正在队列里
        }
        byte[] jsonBytes = null;
        synchronized (CaptureStore.class) {
            try {
                if (!hasCapacity(cipher.length + (iv == null ? 0 : iv.length) + 4096)) {
                    onCapacityHit();
                    return;
                }
                if (firstSave) {
                    StringBuilder js = new StringBuilder();
                    js.append("{\"module\":\"").append(esc(module == null ? "" : module)).append("\"");
                    js.append(",\"taskId\":\"").append(esc(taskId == null ? "" : taskId)).append("\"");
                    js.append(",\"taskRevision\":\"").append(esc(taskRevision == null ? "" : taskRevision)).append("\"");
                    js.append(",\"sessionId\":\"").append(esc(sessionId == null ? "" : sessionId)).append("\"");
                    js.append(",\"hostId\":\"").append(esc(hostId == null ? "" : hostId)).append("\"");
                    js.append(",\"schemaVersion\":").append(schemaVersion);
                    js.append(",\"cipherLen\":").append(cipher.length);
                    js.append(",\"ivLen\":").append(iv == null ? 0 : iv.length);
                    // IV 不是秘密（公开参数），存 base64 供离线解密用；
                    // 密钥绝不进 sidecar，只存 sealed/keys/。
                    if (iv != null && iv.length > 0) {
                        js.append(",\"ivB64\":\"").append(
                                android.util.Base64.encodeToString(iv,
                                        android.util.Base64.NO_WRAP)).append("\"");
                    }
                    js.append(",\"bytecodeFormatId\":\"").append(esc(bytecodeFormatId == null ? "" : bytecodeFormatId)).append("\"");
                    js.append(",\"savedAt\":").append(System.currentTimeMillis());
                    js.append("}");
                    jsonBytes = js.toString().getBytes(StandardCharsets.UTF_8);
                }
                // index 行先不拼：合成成没成这时还不知道，先写行就会
                // 出现「回填纳入上传」记了、上传组其实没合成出来的假
                // 记录。容量判断上面已经带了 4096 余量，行本身放得下；
                // 行的字节数等拼出来再补进 dirBytes。
                dirBytes += cipher.length + (jsonBytes == null ? 0 : jsonBytes.length);
                capacityWarned = false;
            } catch (Throwable t) {
                HookEntry.log("saveSealedCipher failed: " + t);
                return;
            }
        }
        if (!dir.exists()) {
            dir.mkdirs();
        }
        if (firstSave) {
            // 备份先入写盘队列，index 行等合成结果出来再入队；队列
            // 是先来先写，行不会跑到备份前面去。
            enqueueWrite(cipherFile, cipher, null);
            enqueueWrite(jsonFile, jsonBytes, null);
        }
        boolean emitted = needEmit && emitSealedModuleGroup(module, base, dir,
                sessionId, sessionHash, hostId, taskId, taskRevision,
                bytecodeFormatId, cipher, iv);
        // 文案只说真发生的事：合成失败就明写失败。失败也记一行，
        // 不然界面上只看到模块一直没进库，查不到它卡在哪一步。
        String what;
        if (!needEmit) {
            what = " saved"; // 只有首存且不用合成会走到这（见上面的早返回）
        } else if (emitted) {
            what = firstSave ? " saved，上传组已合成" : " 回填纳入上传";
        } else {
            what = firstSave ? " saved，上传组没合成成" : " 回填失败，上传组没合成成";
        }
        byte[] indexBytes;
        synchronized (CaptureStore.class) {
            String name = "共享模块 " + (module == null ? "" : module)
                    + " cipher " + cipher.length + "B rev=" + shortRev + what;
            indexBytes = buildIndexLineBytes("sealed-cipher", name, cipher.length,
                    "", "xrs", "sealed/" + base + ".cipher");
            dirBytes += indexBytes.length;
        }
        enqueueWrite(null, null, indexBytes);
    }

    /** 上一组合成用的毫秒数，保证同进程内组后缀不重（见下）。 */
    private static long lastSealedEmitTs = 0;

    /** 合成共享模块四件套组进 XR40Capture/data 并触发上传。
     * params 五串顺序与 executeSealed 实参一致；字段齐不齐调用方已判过。
     *
     * 2026-12-20：这里不再写 .emitted。先写 .pending 映射（后缀+会话
     * md5）再写三件套，上传靠映射把响应里这组的 cipher_name 对回
     * 模块，面板逐组 ok 了才由上传方写确认标记。合成中途失败会留
     * 一份指向残组的 .pending，下次触发发现文件不齐就重合成顶掉，
     * 不丢模块、也不假装成功。
     * 返回三件套是不是都落盘了，调用方拿它写 index 行——行记的是
     * 结果，不是意图。 */
    private static boolean emitSealedModuleGroup(String module, String base, File dir,
                                              String sessionId, String sessionHash,
                                              String hostId, String taskId,
                                              String taskRevision, String bytecodeFormatId,
                                              byte[] cipher, byte[] iv) {
        try {
            long ts;
            synchronized (CaptureStore.class) {
                // 后缀就是组身份：同线程同一毫秒合成两个模块会同名
                // 互相覆盖（旧版有这个洞），这里把毫秒数推着走。
                ts = Math.max(System.currentTimeMillis(), lastSealedEmitTs + 1);
                lastSealedEmitTs = ts;
            }
            String suffix = "_" + ts + "_" + android.os.Process.myTid() + "_" + ts;
            if (!com.tim.xrscriptcapture.xr40.SealedMarks.writePending(
                    dir, base, suffix, sessionHash)) {
                // 映射写不进去就别合成：没有映射，上传成功也对不上号。
                HookEntry.log("sealed module emit skipped (pending write failed): " + module);
                return false;
            }
            String params = sessionId + "\n" + hostId + "\n" + taskId + "\n"
                    + taskRevision + "\n" + bytecodeFormatId;
            com.tim.xrscriptcapture.xr40.HookEntry4.saveAtomic(
                    "jfull_cipher" + suffix + ".bin", cipher);
            com.tim.xrscriptcapture.xr40.HookEntry4.saveAtomic(
                    "aead_iv" + suffix + ".bin", iv);
            com.tim.xrscriptcapture.xr40.HookEntry4.saveAtomic(
                    "params" + suffix + ".txt",
                    params.getBytes(StandardCharsets.UTF_8));
            HookEntry.log("sealed module group emitted (pending confirm): "
                    + module + suffix);
            com.tim.xrscriptcapture.xr40.Uploader.maybeUpload(null);
            return true;
        } catch (Throwable t) {
            HookEntry.log("sealed module emit failed: " + module + " " + t);
            return false;
        }
    }

    /** 存一份密封会话密钥备份（v2.0.38）：sealed/keys/<sessionId>.key。
     * 密钥原文只落盘文件，不进 index、不进日志（日志里只记长度）。
     * 同一 session 的密钥只存一次（文件已存在且长度相同即跳过）。 */
    public static void saveSealedKey(String sessionId, byte[] key) {
        if (key == null || key.length == 0 || !isWithinWindow()) {
            return;
        }
        String fileName;
        try {
            fileName = (sessionId == null || sessionId.isEmpty())
                    ? "key-" + md5Hex(key).substring(0, 8)
                    : safeFilePart(sessionId);
        } catch (Throwable ignored) {
            fileName = "key-unknown";
        }
        File dir = new File(DIR, "sealed/keys");
        File keyFile = new File(dir, fileName + ".key");
        byte[] indexBytes;
        synchronized (CaptureStore.class) {
            try {
                if (keyFile.exists() && keyFile.length() == key.length) {
                    return; // 该 session 的密钥已存过
                }
                if (!hasCapacity(key.length + 1024)) {
                    onCapacityHit();
                    return;
                }
                String shown = (sessionId == null || sessionId.isEmpty()) ? fileName
                        : (sessionId.length() > 8 ? sessionId.substring(0, 8) + "…" : sessionId);
                String name = "session " + shown + " key " + key.length + "B saved";
                indexBytes = buildIndexLineBytes("sealed-key", name, key.length,
                        "", "trigger", "sealed/keys/" + fileName + ".key");
                dirBytes += key.length + indexBytes.length;
                capacityWarned = false;
            } catch (Throwable t) {
                HookEntry.log("saveSealedKey failed: " + t);
                return;
            }
        }
        if (!dir.exists()) {
            dir.mkdirs();
        }
        enqueueWrite(keyFile, key, indexBytes);
    }

    /** 存一份 KEM 会话密钥备份（v2.0.40）：sealed/keys/kem-<sessionId>.key。
     * performSealedHandshake 返回的 encKey（native executeSealed 解密封包用的钥匙，
     * 未必等于 mw4.b 的 wn4.e）。文件名带 kem- 前缀，与 wn4.e 的密钥文件区分；
     * 密钥原文只落盘文件，不进 index、不进日志（日志里只记长度）。
     * 同一 session 的密钥只存一次（文件已存在且长度相同即跳过）。 */
    public static void saveSealedKemKey(String sessionId, byte[] key) {
        if (key == null || key.length == 0 || !isWithinWindow()) {
            return;
        }
        String fileName;
        try {
            fileName = "kem-" + ((sessionId == null || sessionId.isEmpty())
                    ? md5Hex(key).substring(0, 8)
                    : safeFilePart(sessionId));
        } catch (Throwable ignored) {
            fileName = "kem-unknown";
        }
        File dir = new File(DIR, "sealed/keys");
        File keyFile = new File(dir, fileName + ".key");
        byte[] indexBytes;
        synchronized (CaptureStore.class) {
            try {
                if (keyFile.exists() && keyFile.length() == key.length) {
                    return; // 该 session 的 KEM 密钥已存过
                }
                if (!hasCapacity(key.length + 1024)) {
                    onCapacityHit();
                    return;
                }
                String shown = (sessionId == null || sessionId.isEmpty()) ? fileName
                        : (sessionId.length() > 8 ? sessionId.substring(0, 8) + "…" : sessionId);
                String name = "kem session " + shown + " key " + key.length + "B saved";
                indexBytes = buildIndexLineBytes("sealed-key", name, key.length,
                        "", "trigger", "sealed/keys/" + fileName + ".key");
                dirBytes += key.length + indexBytes.length;
                capacityWarned = false;
            } catch (Throwable t) {
                HookEntry.log("saveSealedKemKey failed: " + t);
                return;
            }
        }
        if (!dir.exists()) {
            dir.mkdirs();
        }
        enqueueWrite(keyFile, key, indexBytes);
    }

    /** 存一条密封 AAD 上下文（v2.0.39）：追加到 sealed/contexts.jsonl，每行一次 mw4.b 握手。
     * vo.d 的 GCM AAD（dex 实证）= "XRADIANT-RESPONSE-V2\n" + wn4.a + "\n" + ow4.c
     * + "\n" + vt0.responseNonce + "\n" + vt0.responseTimestamp + "\n" + ow4.a + "\n" + ow4.b
     *（ep0.M 拼表 + mh0.B0 用 "\n" 连接；Cipher AES/GCM/NoPadding，tag 128，
     * 常量由 pw0.y 解出）。握手里只存字符串（wn4.a / ow4.a/b/c），不存密钥；
     * 密钥仍走 sealed/keys/。每行带 observedAt（毫秒），解密器按时间就近配对
     * vt0 记录（见 noteSealedVt0）。 */
    public static void saveSealedContext(String sessionId, String wn4a,
            String ow4a, String ow4b, String ow4c) {
        if (!isWithinWindow()) {
            return;
        }
        try {
            String json = "{\"observedAt\":" + System.currentTimeMillis()
                    + ",\"sessionId\":\"" + esc(sessionId == null ? "" : sessionId) + "\""
                    + ",\"wn4a\":\"" + esc(wn4a == null ? "" : wn4a) + "\""
                    + ",\"ow4a\":\"" + esc(ow4a == null ? "" : ow4a) + "\""
                    + ",\"ow4b\":\"" + esc(ow4b == null ? "" : ow4b) + "\""
                    + ",\"ow4c\":\"" + esc(ow4c == null ? "" : ow4c) + "\"}\n";
            byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
            synchronized (CaptureStore.class) {
                if (!hasCapacity(bytes.length + 1024)) {
                    onCapacityHit();
                    return;
                }
                dirBytes += bytes.length;
            }
            // 2026-12-20：追加写也进写盘队列（旧版在抓包大锁里同步写，
            // vt0 一行密文可达 100KB+）。队列 FIFO，同文件行序不变。
            enqueueTask(WriteTask.appendTo(new File(DIR, "sealed/contexts.jsonl"), bytes));
        } catch (Throwable t) {
            HookEntry.log("saveSealedContext failed: " + t);
        }
    }

    /** 存一条密封响应信封（v2.0.39，v2.0.40 补密文）：追加到 sealed/vt0.jsonl，
     * 每行一次 d52.g 成功返回。vt0 是服务端响应里的密封信封：d() = responseNonce，
     * e() = responseTimestamp，两项进 vo.d 的 Java AAD；a() = 密文 base64 串、
     * c() = IV base64 串，vo.d 解它出 JS 源码——只存 nonce/时间戳没有密文，
     * Java AAD 那条路离线解不了，所以 2.0.40 起密文与 IV 也一起存（字段可选，
     * 读不到时不写）。每行带 observedAt（毫秒），解密器按时间就近配对
     * contexts.jsonl 的握手记录。注意：一条密文可达 100KB+，计入目录容量。 */
    public static void noteSealedVt0(String nonce, long timestamp,
            String ciphertextB64, String ivB64) {
        if (!isWithinWindow()) {
            return;
        }
        try {
            String json = "{\"observedAt\":" + System.currentTimeMillis()
                    + ",\"nonce\":\"" + esc(nonce == null ? "" : nonce) + "\""
                    + ",\"timestamp\":" + timestamp
                    + ((ciphertextB64 == null || ciphertextB64.isEmpty()) ? ""
                            : ",\"ciphertext\":\"" + esc(ciphertextB64) + "\"")
                    + ((ivB64 == null || ivB64.isEmpty()) ? ""
                            : ",\"iv\":\"" + esc(ivB64) + "\"") + "}\n";
            byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
            synchronized (CaptureStore.class) {
                if (!hasCapacity(bytes.length + 1024)) {
                    onCapacityHit();
                    return;
                }
                dirBytes += bytes.length;
            }
            // 2026-12-20：追加写也进写盘队列（旧版在抓包大锁里同步写，
            // vt0 一行密文可达 100KB+）。队列 FIFO，同文件行序不变。
            enqueueTask(WriteTask.appendTo(new File(DIR, "sealed/vt0.jsonl"), bytes));
        } catch (Throwable t) {
            HookEntry.log("noteSealedVt0 failed: " + t);
        }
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
                String fileName = datedRelPath(rpcFileName(op));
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

    /** 非家族 mtop / 非 HTTP disc 只计数，每满 100 写一条汇总（防静默漏、可见漂移）。 */
    private static final java.util.concurrent.ConcurrentHashMap<String, java.util.concurrent.atomic.AtomicLong>
            skippedCounts = new java.util.concurrent.ConcurrentHashMap<>();
    private static final java.util.concurrent.atomic.AtomicLong skippedTotal =
            new java.util.concurrent.atomic.AtomicLong();

    public static void noteSkipped(String key) {
        if (!isWithinWindow()) return;
        java.util.concurrent.atomic.AtomicLong c = skippedCounts.get(key);
        if (c == null) {
            c = new java.util.concurrent.atomic.AtomicLong();
            java.util.concurrent.atomic.AtomicLong prev = skippedCounts.putIfAbsent(key, c);
            if (prev != null) c = prev;
        }
        c.incrementAndGet();
        if (skippedTotal.incrementAndGet() % 100 != 0) return;
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (java.util.Map.Entry<String, java.util.concurrent.atomic.AtomicLong> e
                : skippedCounts.entrySet()) {
            if (!first) sb.append(",");
            first = false;
            sb.append("\"").append(jsonEsc(e.getKey())).append("\":").append(e.getValue().get());
        }
        sb.append("}");
        byte[] data = sb.toString().getBytes(StandardCharsets.UTF_8);
        File file = null;
        byte[] indexBytes = null;
        synchronized (CaptureStore.class) {
          try {
            if (!hasCapacity(data.length + 512)) return;
            String fileName = datedRelPath("skip_summary_" + RPC_TS.format(new Date())
                    + "_" + rpcSeq.incrementAndGet() + ".js");
            indexBytes = buildIndexLineBytes("skip_summary", "skipped counts",
                    data.length, md5Hex(data), "trigger", fileName);
            dirBytes += data.length + indexBytes.length;
            file = new File(DIR, fileName);
          } catch (Throwable ignored) {
          }
        }
        // 入队在锁外（2026-12-20）：队列满时 enqueueWrite 会等 2 秒再直写，
        // 旧版这三处在锁内入队，磁盘一堵就把抓包大锁一起堵死。
        if (file != null) {
            enqueueWrite(file, data, indexBytes);
        }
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
                String fileName = datedRelPath(mtopFileName(api));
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

 /** 待定厂商请求队列（v2.0.69 分车道）：只有 q32.c/xs1.c 路响应走 v22/es1
* 构造器可 FIFO 配对；q32.j/l（密封预取+Http.post）响应走协程返回值、
* 永不触发 v22，不进队列、立即按 status=-1 落盘，永不偷配对。 */
private static final class PendingHttp {
String url, method, body, query, headers, hook;
long queuedAtMs;
}
private static final java.util.ArrayDeque<PendingHttp> pendingHttpQueue =
new java.util.ArrayDeque<>();
private static final int PENDING_HTTP_CAP = 32;
private static final long PENDING_HTTP_TTL_MS = 180_000L;
private static String lastUnpairableFp;
private static long lastUnpairableAtMs;

/** 调用方持锁：过期队首刷 -1 收集待写。 */
private static void sweepPendingLocked(long now, java.util.List<Object[]> out) {
while (!pendingHttpQueue.isEmpty()
&& now - pendingHttpQueue.peekFirst().queuedAtMs > PENDING_HTTP_TTL_MS) {
PendingHttp ph = pendingHttpQueue.pollFirst();
Object[] r = buildHttpRecordLocked(ph.url, ph.method, ph.body, ph.query,
ph.headers, -1, "", "", "", ph.hook);
if (r!= null) out.add(r);
}
}

public static void noteHttpRequest(String url, String method, String body,
java.util.Map<?,?> query,
java.util.Map<?,?> headers) {
noteHttpRequest(url, method, body, query, headers, "xs1.c");
}

public static void noteHttpRequest(String url, String method, String body,
java.util.Map<?,?> query,
java.util.Map<?,?> headers, String hookLabel) {
if (url == null || url.isEmpty() ||!isWithinWindow()) {
return;
}
String hook = hookLabel == null || hookLabel.isEmpty()? "xs1.c": hookLabel;
java.util.List<Object[]> flushed = new java.util.ArrayList<>();
synchronized (CaptureStore.class) {
try {
long now = System.currentTimeMillis();
sweepPendingLocked(now, flushed);
PendingHttp ph = new PendingHttp();
ph.url = url;
ph.method = method == null? "": method;
ph.body = body == null? "": body;
ph.query = mapToJson(query);
ph.headers = mapToJson(headers);
ph.hook = hook;
ph.queuedAtMs = now;
if (hook.endsWith(".c")) {
while (pendingHttpQueue.size() >= PENDING_HTTP_CAP) {
PendingHttp old = pendingHttpQueue.pollFirst();
Object[] r = buildHttpRecordLocked(old.url, old.method, old.body,
old.query, old.headers, -1, "", "", "", old.hook);
if (r!= null) flushed.add(r);
}
pendingHttpQueue.addLast(ph);
} else {
// j/l 不可配对：续体重复触发指纹去重（2s），其余立即落盘
String fp = ph.url + "|" + ph.method + "|" + ph.body;
if (fp.equals(lastUnpairableFp) && now - lastUnpairableAtMs < 2000L) {
// duplicate resume fire, drop
} else {
lastUnpairableFp = fp;
lastUnpairableAtMs = now;
Object[] r = buildHttpRecordLocked(ph.url, ph.method, ph.body,
ph.query, ph.headers, -1, "", "", "", ph.hook);
if (r!= null) flushed.add(r);
}
}
} catch (Throwable ignored) {
}
}
for (Object[] r: flushed) {
enqueueWrite((File) r[0], (byte[]) r[1], (byte[]) r[2]);
}
}

/** Les1/v22.<init> before-hook：FIFO 取队首 c 路请求配对。 */
public static void captureHttpResponse(int status, String respBody,
java.util.Map<?,?> respHeaders,
java.util.List<?> setCookie) {
if (!isWithinWindow()) {
return;
}
java.util.List<Object[]> flushed = new java.util.ArrayList<>();
Object[] record = null;
synchronized (CaptureStore.class) {
try {
sweepPendingLocked(System.currentTimeMillis(), flushed);
PendingHttp ph = pendingHttpQueue.pollFirst();
record = buildHttpRecordLocked(
ph == null? "": ph.url,
ph == null? "": ph.method,
ph == null? "": ph.body,
ph == null? "{}": ph.query,
ph == null? "{}": ph.headers,
status, respBody == null? "": respBody,
mapToJson(respHeaders), listToJson(setCookie),
ph == null? null: ph.hook);
} catch (Throwable ignored) {
}
}
for (Object[] r: flushed) {
enqueueWrite((File) r[0], (byte[]) r[1], (byte[]) r[2]);
}
if (record!= null) {
enqueueWrite((File) record[0], (byte[]) record[1], (byte[]) record[2]);
}
}

    /** Lri3.call before-hook 调用（v2.0.9）：记 JS 层厂商 HTTP 调用意图
     * （区分码 + 方法名 + 原始参数字符串）。只记调用，不等响应；响应仍由
     * es1 抓。与 xs1.c 的 http 记录分开记（ri3_ 前缀），便于对照 JS 调了
     * 什么、下游 xs1.c 有没有真的发出去。 */
    public static void noteRi3Call(int discriminator, String methodName,
                                   String argsText) {
        if (!isWithinWindow()) {
            return;
        }
        try {
            StringBuilder sb = new StringBuilder();
            sb.append("{\"discriminator\":").append(discriminator);
            sb.append(",\"method\":\"").append(jsonEsc(methodName == null ? "" : methodName)).append("\"");
            sb.append(",\"args\":\"").append(jsonEsc(argsText == null ? "" : argsText)).append("\"");
            sb.append("}");
            byte[] data = sb.toString().getBytes(StandardCharsets.UTF_8);
            File file;
            byte[] indexBytes;
            synchronized (CaptureStore.class) {
                if (!hasCapacity(data.length + 512)) {
                    onCapacityHit();
                    return;
                }
                String md5 = md5Hex(data);
                String safeMethod = (methodName == null || methodName.isEmpty())
                        ? "ri3" : methodName.replaceAll("[^A-Za-z0-9._-]+", "_");
                String fileName = datedRelPath("ri3_" + safeMethod + "_"
                        + RPC_TS.format(new Date())
                        + "_" + rpcSeq.incrementAndGet() + ".js");
                indexBytes = buildIndexLineBytes("ri3.call",
                        "ri3 " + methodName, data.length, md5, "http", fileName);
                file = new File(DIR, fileName);
                dirBytes += data.length + indexBytes.length;
                capacityWarned = false;
            }
            enqueueWrite(file, data, indexBytes); // 锁外入队，见 noteSkipped
            // v2.0.12 诊断：ri3 真抓到过一次就标绿（证明钩子在工作，不只看装没装上）。
            // 只在状态变化时写一次文件，避免每次捕获都写盘。
            int[] st = hookPointStates.get("ri3");
            if (st == null || st[0] != HOOK_STATE_GREEN) {
                setHookPointState("ri3", HOOK_STATE_GREEN, "captured ri3.call");
            }
        } catch (Throwable t) {
            HookEntry.log("noteRi3Call failed: " + t);
        }
    }

    /** ri3.call 响应（v2.0.16）：afterHookedMethod 取返回值（响应体字符串）落盘。
     * 文件名 ri3_<方法>_resp_<时间>_<序号>.js，与请求文件只差 _resp 后缀、序号+1，
     * 时间基本相同，可一一对上。内容 {"discriminator":N,"method":"...","response":"..."}。 */
    public static void noteRi3Response(int discriminator, String methodName,
                                      String responseText) {
        if (!isWithinWindow()) {
            return;
        }
        try {
            StringBuilder sb = new StringBuilder();
            sb.append("{\"discriminator\":").append(discriminator);
            sb.append(",\"method\":\"").append(jsonEsc(methodName == null ? "" : methodName)).append("\"");
            sb.append(",\"response\":\"").append(jsonEsc(responseText == null ? "" : responseText)).append("\"");
            sb.append("}");
            byte[] data = sb.toString().getBytes(StandardCharsets.UTF_8);
            File file;
            byte[] indexBytes;
            synchronized (CaptureStore.class) {
                if (!hasCapacity(data.length + 512)) {
                    onCapacityHit();
                    return;
                }
                String md5 = md5Hex(data);
                String safeMethod = (methodName == null || methodName.isEmpty())
                        ? "ri3" : methodName.replaceAll("[^A-Za-z0-9._-]+", "_");
                String fileName = datedRelPath("ri3_" + safeMethod + "_resp_"
                        + RPC_TS.format(new Date())
                        + "_" + rpcSeq.incrementAndGet() + ".js");
                indexBytes = buildIndexLineBytes("ri3.call",
                        "ri3 " + methodName + " resp", data.length, md5, "http", fileName);
                file = new File(DIR, fileName);
                dirBytes += data.length + indexBytes.length;
                capacityWarned = false;
            }
            enqueueWrite(file, data, indexBytes); // 锁外入队，见 noteSkipped
        } catch (Throwable t) {
            HookEntry.log("noteRi3Response failed: " + t);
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
                                                  String setCookieJson, String hookLabel) {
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
            String fileName = datedRelPath(httpFileName(url));
            String name = (method == null || method.isEmpty() ? "?" : method)
                    + " " + url;
            byte[] indexBytes = buildIndexLineBytes(
                    hookLabel == null || hookLabel.isEmpty() ? "xs1.c" : hookLabel,
                    name, data.length,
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

    // ---- 小程序/小游戏全通道抓包记录（v2.0.8，§1.4） ----
    //
    // 移植自 gr MiniProgramCaptureHook 的记录落点：gr 原样只调 Log.debug，
    // 这里改为 CaptureStore 结构化记录——每条一个 JSON 文本文件 +
    // index 里 kind="minihttp"、name="<方法> <URL>"、hook=传入的 hookName。
    // 每条调用都是独立事件，不做 MD5 去重（与 RPC/Mtop 一致）。
    // 请求与响应配对只在通道本身提供两侧时做（OkHttp peekBody、JSAPI 的
    // DefaultBridgeCallback 响应配对、HttpURLConnection 的 Tee 流）；
    // 只观测到一侧的，记观测到的一侧：无响应的一方传空串、status 传 -1，
    // 不虚构状态码。响应体超过 64KB 时截断（沿用 gr 的
    // MAX_BODY_CAPTURE=65536 语义）。全文存（与 RPC/Mtop 一致，不做脱敏、
    // 不截断请求体）；量级只由容量上限控制。写盘走后台写盘器。

    /** gr 的响应体上限（MAX_BODY_CAPTURE），单位：字符。 */
    public static final int MAX_MINI_HTTP_BODY = 65536;

    /**
     * 记录一条小程序通道的 HTTP 调用：URL/方法/请求头/请求体 + 状态码/
     * 响应体 + 通道名。index 里 kind="minihttp"、name="<方法> <URL>"、
     * hook=传入的 hookName；tags 走现有 tagsFor。
     * channel 取值：okhttp / okhttp_ws / ariver_ws / jsapi /
     * h5transport / httpurlconnection / webview_js。
     * status=-1 且 responseBody 为空串表示无响应（不虚构状态码）。
     */
    public static void captureMiniHttp(String url, String method,
                                       org.json.JSONObject requestHeaders,
                                       String requestBody, int status,
                                       String responseBody, String channel,
                                       String hookName) {
        // 空 URL 也放行：无 URL 的 JSAPI/RPC 记录（SUB_RPC 的 op-only 记录、
        // JSAPI_CTX 无 URL 时）url 为 ""，是合法记录（method 里是接口/op 名），
        // 不能丢。miniHttpFileName 对空 host 已有 "minihttp" 兜底，name 为空 URL
        // 时只取 method，不留尾空格。
        if (url == null || !isWithinWindow()) {
            return;
        }
        Object[] record;
        synchronized (CaptureStore.class) {
            record = buildMiniHttpRecordLocked(url, method, requestHeaders,
                    requestBody, status, responseBody, channel, hookName);
        }
        if (record != null) {
            enqueueWrite((File) record[0], (byte[]) record[1], (byte[]) record[2]);
        }
    }

    /** 调用方已持有 CaptureStore.class 锁；只拼记录/算 md5/拼 index 行，
     * 返回 {文件, 内容字节, index 行字节}（容量满时返回 null），写盘由
     * 调用方在锁外丢进后台队列。 */
    private static Object[] buildMiniHttpRecordLocked(String url, String method,
                                                      org.json.JSONObject requestHeaders,
                                                      String requestBody, int status,
                                                      String responseBody, String channel,
                                                      String hookName) {
        try {
            String resp = responseBody == null ? "" : responseBody;
            if (resp.length() > MAX_MINI_HTTP_BODY) {
                resp = resp.substring(0, MAX_MINI_HTTP_BODY);
            }
            StringBuilder sb = new StringBuilder();
            sb.append("{\"url\":\"").append(jsonEsc(url)).append("\"");
            sb.append(",\"method\":\"").append(jsonEsc(method == null ? "" : method)).append("\"");
            sb.append(",\"requestHeaders\":")
                    .append(requestHeaders == null ? "{}" : requestHeaders.toString());
            sb.append(",\"requestBody\":\"")
                    .append(jsonEsc(requestBody == null ? "" : requestBody)).append("\"");
            sb.append(",\"status\":").append(status);
            sb.append(",\"responseBody\":\"").append(jsonEsc(resp)).append("\"");
            sb.append(",\"channel\":\"").append(jsonEsc(channel == null ? "" : channel)).append("\"}");
            byte[] data = sb.toString().getBytes(StandardCharsets.UTF_8);
            if (!hasCapacity(data.length + 512)) {
                onCapacityHit();
                return null;
            }
            String md5 = md5Hex(data);
            String fileName = datedRelPath(miniHttpFileName(url));
            String name = (method == null || method.isEmpty() ? "?" : method)
                    + (url == null || url.isEmpty() ? "" : " " + url);
            String hook = hookName == null || hookName.isEmpty() ? "minihttp" : hookName;
            byte[] indexBytes = buildIndexLineBytes(hook, name, data.length,
                    md5, "minihttp", fileName);
            File file = new File(DIR, fileName);
            dirBytes += data.length + indexBytes.length;
            capacityWarned = false;
            return new Object[]{file, data, indexBytes};
        } catch (Throwable t) {
            HookEntry.log("captureMiniHttp failed: " + t);
            return null;
        }
    }

    private static String miniHttpFileName(String url) {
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
            host = "minihttp";
        }
        return "minihttp_" + host + "_" + RPC_TS.format(new Date())
                + "_" + rpcSeq.incrementAndGet() + ".js";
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
        captureXlight(sceneCode, taskType, result, "", "");
    }

    /** v2.0.69：补 args[0] 场景码本体与 args[1] displayName。 */
    public static void captureXlight(String sceneCode, String taskType, String result,
                                     String argScene, String displayName) {
        if (!isWithinWindow()) {
            return;
        }
        byte[] indexBytes;
        synchronized (CaptureStore.class) {
            try {
                String name = "scene=" + safe(sceneCode) + " type=" + safe(taskType)
                        + " result=" + safe(result)
                        + " argScene=" + safe(argScene) + " display=" + safe(displayName);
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
     * "capacityMb":500,"unlimited":false,"paused":false}，时间均为设备本地时间 HH:mm。
     * v2.0：farmUncapped 字段删掉（农场50条开关去掉）；新增 capacityMb
     * （抓取目录总容量上限，MB，默认 500）与 unlimited（不限制容量）。
     * v2.0.29：新增 paused（手动暂停，UI 顶栏开关写；暂停时 hook 还挂着，只是不写文件）。
     * hook 侧缓存设置，每 2 秒检查一次文件 mtime，变了才重读；设置变更最迟 2 秒后生效。
     * 文件缺失、损坏或开关关闭时均为全天抓取（v1.6 行为）；老文件缺新字段时读作默认值。
     */
    public static final File SETTINGS_FILE = new File(DIR, "capture_settings.json");
    private static final long SETTINGS_RECHECK_MS = 2_000L;
    private static boolean settingsEnabled = false;
    /** v2.0.29：手动暂停（顶栏开始/暂停开关）。暂停时所有记录路径都不写文件，hook 保持挂载。 */
    private static boolean settingsPaused = false;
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
     * 手动暂停（v2.0.29）→ 一律不记录；开关关（默认）→ 全天放行；开关开 → 只在窗口内放行。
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
                if (settingsPaused) {
                    return false;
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

    /** v2.0.46：XR 4.0 四件套的容量判定（与普通抓取共用暂停/时间窗/容量上限）。
     * needBytes 为本组文件总字节估算；容量满时记一行提示并返回 false。 */
    public static boolean hasCapacityForXr40(long needBytes) {
        synchronized (CaptureStore.class) {
            if (!capacityInit) {
                ensureWriterStarted();
            }
            if (!hasCapacity(Math.max(0, needBytes) + 512)) {
                onCapacityHit();
                return false;
            }
            return true;
        }
    }

    /** v2.0.46：四件套落盘后把字节计入目录占用累计，并记一行 index 事件
     * （hook="xr40sealed"，供设置页计数与诊断；无文件）。
     * v2.0.53：kind 改 xrs 进「XR脚本」分类（此前误进 trigger），
     * name 写人话，四件套/aead_key/握手一眼能分。 */
    public static void noteXr40Capture(String groupId, long bytes) {
        synchronized (CaptureStore.class) {
            dirBytes += Math.max(0, bytes);
        }
        String id = groupId == null ? "" : groupId;
        String name;
        if (id.startsWith("group")) {
            name = "密封脚本四件套 " + id;
        } else if (id.startsWith("aead_key")) {
            name = "密封脚本 aead_key " + id.substring("aead_key".length());
        } else if (id.startsWith("aad")) {
            name = "密封脚本 aad " + id.substring("aad".length());
        } else if (id.startsWith("key_")) {
            name = "握手 enckey " + id.substring("key_".length());
        } else {
            name = "密封脚本 " + id;
        }
        noteSealedEvent("xr40sealed", name, "xrs");
    }

    // ---- 容量上限（v2.0；2026-12-20 改持久化计数，冷启动不扫目录） ----

    /**
     * 抓取目录总容量上限（MB），整个目录，不是每天。超了就停写新内容，
     * status.log 提示一句；清空后恢复。unlimited 勾上时忽略上限。
     *
     * 占用计数（2026-12-20，根因三）：旧版冷启动在写盘线程全目录逐文件
     * stat（分身 41,101 个、主应用 58,054 个平铺文件），更糟的是
     * hasCapacity 只要判超限就在 CaptureStore.class 锁内重扫一遍，而且
     * 满了之后每一条 capture 都会再扫一遍。现在：
     * - 基数读持久化计数文件 dir_bytes.txt（一行「字节 代次 校准时间」），
     *   之后每次写文件/写 index 在内存里累加，写盘线程每 10 秒至多落盘
     *   一次计数。CaptureIndexDb 用不了——它在工具 App 私有目录里，
     *   支付宝进程读不到，所以计数只能放抓取目录本身。
     * - 计数缺失（首次升级）或校准超过 7 天：延迟两分钟、低优先级线程
     *   全量数一次，避开冷启动；这期间按现有计数判断，宁可短暂多抓。
     * - 判满时不扫、不碰文件，只排一个后台检查（10 秒节流）：先看计数
     *   文件是不是被工具 App 重置过（清空/按分类删/手动重扫都会换代次
     *   写新基数），是就直接采用；不是且距上次全量校准超过 10 分钟，
     *   才后台全量数一次（外部手工删文件的纠正靠这条，代价是清空后
     *   最多晚十来分钟恢复，不再拿类加载和 capture 线程去换即时）。
     * - 多进程（主进程 + 小程序进程等）各记各的增量：落盘前先读文件，
     *   同代次时把本进程增量加在文件基数上，不互相覆盖；代次更新说明
     *   有人重置或校准过，整份采用文件值。进程被杀最多丢 10 秒增量，
     *   周校准和判满校准会把误差收回来。2026-12-20 审计补三道：采用
     *   只认更新代次（倒退的是慢进程写回的旧值）、写前再读一次发现
     *   竞态就放弃这一轮、全量扫描（冷启动校准 + 判满）只许主进程跑，
     *   子进程判满只查计数文件有没有被重置。
     * - 校准口径改为递归全目录（含日期子目录与 sealed/），旧版只数顶层
     *   文件、sealed 只在运行时累加，重启就丢；XR40Capture 是同级另一
     *   个目录，仍只在运行时累加（与旧版一致，重启/校准后不含它）。
     * status.log（自限 64KB）与点名册文件（覆盖写，几 KB）不计入累计值，
     * 但校准时包含在内，误差可忽略。
     */
    private static long dirBytes = 0;
    private static boolean capacityInit = false;
    private static boolean capacityWarned = false;
    /** 持久化容量计数（见上）。工具 App 的清空/重扫也写它，勿当抓取文件删。 */
    static final File CAPACITY_FILE = new File(DIR, "dir_bytes.txt");
    /** 计数代次：每次外部重置/全量校准换一个（毫秒时间戳），进程据此
     * 区分「别人推进了计数」和「计数被重置了」。只在抓包大锁内读写。 */
    private static long capacityGen = 0;
    private static volatile long capacityCalibratedAt = 0;
    /** 上次与计数文件对齐时的 dirBytes，落盘时算本进程增量用。 */
    private static long lastSyncedDirBytes = 0;
    private static final long CAPACITY_PERSIST_EVERY_MS = 10_000L;
    private static final long CAPACITY_CHECK_THROTTLE_MS = 10_000L;
    private static final long CAPACITY_SCAN_THROTTLE_MS = 10L * 60_000L;
    private static final long CAPACITY_CALIBRATE_DELAY_MS = 2L * 60_000L;
    private static final long CAPACITY_CALIBRATE_MAX_AGE_MS = 7L * 24 * 3600_000L;
    /** 写盘线程专用（persist 只在写盘线程跑）。 */
    private static long lastCapacityPersistAt = 0;
    private static volatile long lastCapacityCheckAt = 0;
    private static volatile long lastCapacityScanAt = 0;
    private static final java.util.concurrent.atomic.AtomicBoolean capacityCheckScheduled =
            new java.util.concurrent.atomic.AtomicBoolean();
    private static volatile boolean capacityCheckUrgent = false;
    private static volatile boolean capacityScanWanted = false;

    /** 还能不能再写 needBytes 字节（调用方持有抓包大锁）。unlimited 时
     * 永远能写。判满只排后台检查，锁内绝不扫目录、绝不读文件。 */
    private static boolean hasCapacity(long needBytes) {
        if (settingsUnlimited) {
            return true;
        }
        long capMb = settingsCapacityMb <= 0 ? DEFAULT_CAPACITY_MB : settingsCapacityMb;
        long capBytes = capMb * 1024L * 1024L;
        if (dirBytes + needBytes > capBytes) {
            scheduleCapacityCheck(0, false);
            return false;
        }
        return true;
    }

    /** 读计数文件，返回 {字节, 代次, 校准时间}；缺失/损坏返回 null。 */
    private static long[] readCapacityCounter() {
        try {
            if (!CAPACITY_FILE.exists()) {
                return null;
            }
            String text = new String(readAllBytes(CAPACITY_FILE), StandardCharsets.UTF_8).trim();
            String[] parts = text.split("\\s+");
            if (parts.length < 3) {
                return null;
            }
            long bytes = Long.parseLong(parts[0]);
            if (bytes < 0) {
                return null;
            }
            return new long[]{bytes, Long.parseLong(parts[1]), Long.parseLong(parts[2])};
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void writeCapacityCounterFile(long bytes, long gen, long calibratedAt) {
        try {
            ensureDir();
            writeFileAtomic(CAPACITY_FILE,
                    (bytes + " " + gen + " " + calibratedAt + "\n")
                            .getBytes(StandardCharsets.UTF_8));
        } catch (Throwable ignored) {
        }
    }

    /** 工具 App 侧：清空/按分类删/手动重扫后把实测占用写成新一代计数，
     * 支付宝进程下次落盘或判满检查时整份采用，不用重启。 */
    public static void resetCapacityCounter(long bytes) {
        long now = System.currentTimeMillis();
        writeCapacityCounterFile(Math.max(0, bytes), now, now);
    }

    /** 计数文件里的占用字节；没有计数返回 -1（设置页显示用，免得每次扫目录）。 */
    public static long readCapacityCounterBytes() {
        long[] c = readCapacityCounter();
        return c == null || c[2] == 0 ? -1 : c[0];
    }

    /** 工具 App 显示用的全目录占用：主页与设置页共用这一个口径
     * （2026-12-20 审计，原在 SettingsActivity 里，主页走的是数据库
     * meta 的增量累计——只加 index 行的大小、漏 index 本身与 sealed，
     * 两页数字对不上）。先读持久化容量计数，有就不扫目录；没计数
     * （首次升级、校准还没跑）才递归实测一次，顺带把计数写上，
     * 所以全量扫描至多发生一次。只准后台线程调。 */
    static long dirTotalBytes() {
        long counted = readCapacityCounterBytes();
        if (counted >= 0) {
            return counted;
        }
        long total = scanDirBytesRecursive(DIR);
        resetCapacityCounter(total);
        return total;
    }

    /** 计数文件代次更新才整份采用（外部重置/别的进程校准过）；采用了
     * 返回 true。只认「更新」不认「不同」（2026-12-20 审计）：慢进程
     * 可能把旧代次写回文件盖掉新代次（写前再读只能收窄这个窗口、
     * 消不掉），本进程要是把倒退的代次也整份采用，清空前的占用就
     * 复活了。旧代次文件由 persist 当过期处理，用本进程的新代次盖回。 */
    private static boolean adoptCapacityCounterIfReset(long[] counter) {
        if (counter == null) {
            return false;
        }
        synchronized (CaptureStore.class) {
            if (counter[1] <= capacityGen) {
                return false;
            }
            dirBytes = counter[0];
            capacityGen = counter[1];
            capacityCalibratedAt = counter[2];
            lastSyncedDirBytes = counter[0];
            capacityWarned = false;
            return true;
        }
    }

    /** 写盘线程：到点把计数落盘（10 秒至多一次）。先读文件再合并，
     * 多进程增量不互相覆盖；文件 IO 全在锁外，锁内只做算术。 */
    private static void persistCapacityCounterIfDue() {
        long now = System.currentTimeMillis();
        if (now - lastCapacityPersistAt < CAPACITY_PERSIST_EVERY_MS) {
            return;
        }
        lastCapacityPersistAt = now;
        long[] file = readCapacityCounter();
        if (adoptCapacityCounterIfReset(file)) {
            return;
        }
        if (file == null && capacityCalibratedAt == 0) {
            // 还没校准过（首次升级）：别把本进程这点增量写成「计数」，
            // 设置页会把接近 0 当真占用显示。等延迟校准写第一份。
            return;
        }
        long toWrite;
        long mergeAdjust;
        long gen;
        long calibratedAt;
        synchronized (CaptureStore.class) {
            if (!capacityInit) {
                return;
            }
            // 只有同代次的文件才配当基数。文件代次更旧 = 慢进程把重置/
            // 校准前的值写回来了，拿它合并等于让清空前的占用复活；这时
            // 只写本进程的值，把新代次盖回去。合并先只算不落账：下面
            // 写前再读发现竞态要放弃这一轮，提前改了 dirBytes 的话，
            // 下一轮会把别人推进的那段再加一遍。
            boolean sameGen = file != null && file[1] == capacityGen;
            long merged = dirBytes;
            if (sameGen && file[0] > lastSyncedDirBytes) {
                // 别的进程推进过：本进程增量加在文件基数上。
                merged = file[0] + Math.max(0, dirBytes - lastSyncedDirBytes);
            }
            if (sameGen && merged == lastSyncedDirBytes && merged == file[0]) {
                return; // 没变化，不写盘
            }
            toWrite = merged;
            mergeAdjust = merged - dirBytes;
            gen = capacityGen;
            calibratedAt = capacityCalibratedAt;
        }
        // 写前再读一次（2026-12-20 审计）：读—算—写之间别人可能已
        // 重置/校准（换代次）或推进同代次，照旧值写下去就是拿旧基数
        // 盖新事实。代次变新 → 放弃写、整份采用；同代次字节变了 →
        // 放弃这一轮，下一轮重新合并（增量还在 dirBytes/lastSynced 的
        // 差里，没落账就不会重复计）。再读仍消不掉竞态（两次读与写
        // 之间总有缝），但 adopt 只认更新代次 + 旧文件不作基数，保证
        // 被盖掉的新代次会在持有它的进程下一轮落盘时盖回来。
        long[] latest = readCapacityCounter();
        if (latest != null && latest[1] > gen) {
            adoptCapacityCounterIfReset(latest);
            return;
        }
        synchronized (CaptureStore.class) {
            if (gen != capacityGen) {
                return; // 本进程内刚校准/采用过，这一轮的基数已过期
            }
        }
        if (latest != null && latest[1] == gen
                && (file == null || file[1] != gen || latest[0] != file[0])) {
            return;
        }
        writeCapacityCounterFile(toWrite, gen, calibratedAt);
        synchronized (CaptureStore.class) {
            if (gen == capacityGen) {
                // 写出去了才把合并落账；算账期间新抓的增量在 dirBytes
                // 里，只加调整量不会把它们抹掉。
                dirBytes += mergeAdjust;
                lastSyncedDirBytes = toWrite;
            }
        }
    }

    /** 排一次后台容量检查。delayMs>0 是冷启动延迟校准，期间来了判满的
     * 立即请求会把等待打断；同一时刻至多一个检查线程。 */
    private static void scheduleCapacityCheck(final long delayMs, boolean forceScan) {
        if (delayMs <= 0) {
            long now = System.currentTimeMillis();
            if (now - lastCapacityCheckAt < CAPACITY_CHECK_THROTTLE_MS) {
                return;
            }
            lastCapacityCheckAt = now;
        }
        if (capacityCheckScheduled.getAndSet(true)) {
            if (delayMs <= 0) {
                capacityCheckUrgent = true;
            }
            if (forceScan) {
                capacityScanWanted = true;
            }
            return;
        }
        capacityScanWanted = forceScan;
        capacityCheckUrgent = delayMs <= 0;
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    long deadline = System.currentTimeMillis() + Math.max(0, delayMs);
                    while (!capacityCheckUrgent
                            && System.currentTimeMillis() < deadline) {
                        Thread.sleep(500);
                    }
                    // 先看工具 App 是不是重置过（清空/重扫）：是就不用扫。
                    // 这半边每个进程都跑——子进程判满后靠它在清空后恢复。
                    if (adoptCapacityCounterIfReset(readCapacityCounter())) {
                        return;
                    }
                    // 全量扫描只许主进程（2026-12-20 审计，判满扫描与
                    // 冷启动校准同一道门）：五万文件逐个 stat 不该每个
                    // 抓包子进程各来一遍，还各换一代次。子进程判满且
                    // 没人重置时就停在满状态，等主进程校准/用户清空后
                    // 下次判满检查采用新代次。进程判定放后台线程里做，
                    // hasCapacity 在抓包大锁内只排队、不读 cmdline。
                    if (!isMainProcess()) {
                        return;
                    }
                    long now = System.currentTimeMillis();
                    if (!capacityScanWanted
                            && now - lastCapacityScanAt < CAPACITY_SCAN_THROTTLE_MS) {
                        return;
                    }
                    lastCapacityScanAt = now;
                    long genBefore;
                    synchronized (CaptureStore.class) {
                        genBefore = capacityGen;
                    }
                    long scanned = scanDirBytesRecursive(DIR);
                    // 扫描要跑好几秒，期间工具 App 可能清空并换了代次；
                    // 扫到的数横跨清空前后，不能拿它盖重置值。发现更新
                    // 代次就放弃这次扫描、整份采用。
                    long[] latest = readCapacityCounter();
                    if (latest != null && latest[1] > genBefore) {
                        adoptCapacityCounterIfReset(latest);
                        return;
                    }
                    long gen = System.currentTimeMillis();
                    synchronized (CaptureStore.class) {
                        // 扫描期间新写的记录要么已被扫到、要么差几条，
                        // 整份采用实测值（误差由下次校准收），换代次让
                        // 其它进程也整份采用，不再各自累加旧基数。
                        dirBytes = scanned;
                        capacityGen = gen;
                        capacityCalibratedAt = gen;
                        lastSyncedDirBytes = scanned;
                        capacityWarned = false;
                    }
                    writeCapacityCounterFile(scanned, gen, gen);
                } catch (Throwable ignored) {
                } finally {
                    capacityScanWanted = false;
                    capacityCheckUrgent = false;
                    capacityCheckScheduled.set(false);
                }
            }
        }, "XRScriptCapture-capacity");
        t.setDaemon(true);
        t.setPriority(Thread.MIN_PRIORITY);
        t.start();
    }

    /** 递归数目录占用（日期子目录、sealed/ 都含）。只准在后台线程调：
     * 延迟校准、判满校准、工具 App 的重扫/清空后重算。冷启动和 capture
     * 路径不许碰它。每数 2,000 个文件让一次 CPU，磁盘忙时不跟前台抢。 */
    static long scanDirBytesRecursive(File dir) {
        long[] acc = new long[]{0, 0}; // {字节, 文件数}
        scanDirBytesRecursive(dir, 0, acc);
        return acc[0];
    }

    private static void scanDirBytesRecursive(File dir, int depth, long[] acc) {
        if (dir == null || depth > 4) {
            return;
        }
        File[] files;
        try {
            files = dir.listFiles();
        } catch (Throwable ignored) {
            return;
        }
        if (files == null) {
            return;
        }
        for (File f : files) {
            if (f.isDirectory()) {
                scanDirBytesRecursive(f, depth + 1, acc);
            } else if (f.isFile()) {
                acc[0] += f.length();
                if (++acc[1] % 2000 == 0) {
                    Thread.yield();
                }
            }
        }
    }

    // ---- 日期子目录（2026-12-20）：新抓包进 yyyy-MM-dd/，旧平铺不动 ----

    /**
     * 新内容文件写进日期子目录，index 的 file 字段存相对路径
     * （如 2026-12-20/rpc_....js）。这是兼容的关键：所有按 index 读文件
     * 的路径本来就是 new File(DIR, e.file)，相对路径带斜杠直接成立
     * （sealed/ 密文早就这么存了）；旧记录的 file 是平铺文件名，同样
     * 成立，旧数据不用搬、不会重传（去重认 md5，不认路径）。只有扫目录
     * 的几处要认子目录，统一走 listTopAndDatedFiles。
     * 不进日期子目录的：index/status/设置/计数等顶层小文件、点名册
     * （每天每进程一个，覆盖写）、sealed/（已有自己的目录与去重标记）、
     * XR40Capture/data 四件套（同级另一目录，上传器按平铺配组+删文件，
     * 量级由上传清理控制，动它收益小风险大）。
     */
    private static volatile String cachedDayDir = null;
    private static volatile long cachedDayDirUntil = 0;
    private static final Object DAY_DIR_LOCK = new Object();

    /** 今天的日期子目录名（系统时区，缓存到午夜；capture 高频调，
     * 不能每次拼 SimpleDateFormat + 反射读时区）。 */
    static String dayDirName() {
        long now = System.currentTimeMillis();
        String day = cachedDayDir;
        if (day != null && now < cachedDayDirUntil) {
            return day;
        }
        synchronized (DAY_DIR_LOCK) {
            day = cachedDayDir;
            if (day != null && now < cachedDayDirUntil) {
                return day;
            }
            return computeDayDirLocked(now);
        }
    }

    private static String computeDayDirLocked(long now) {
        String day;
        java.util.Calendar cal = java.util.Calendar.getInstance(systemTimeZone());
        cal.setTimeInMillis(now);
        day = String.format(Locale.US, "%04d-%02d-%02d",
                cal.get(java.util.Calendar.YEAR),
                cal.get(java.util.Calendar.MONTH) + 1,
                cal.get(java.util.Calendar.DAY_OF_MONTH));
        cal.set(java.util.Calendar.HOUR_OF_DAY, 0);
        cal.set(java.util.Calendar.MINUTE, 0);
        cal.set(java.util.Calendar.SECOND, 0);
        cal.set(java.util.Calendar.MILLISECOND, 0);
        cal.add(java.util.Calendar.DAY_OF_MONTH, 1);
        cachedDayDir = day;
        cachedDayDirUntil = cal.getTimeInMillis();
        return day;
    }

    /** 内容文件名 → 带日期子目录的相对路径（index 与落盘共用同一个串）。 */
    private static String datedRelPath(String fileName) {
        return dayDirName() + "/" + fileName;
    }

    /** 是不是日期子目录名（yyyy-MM-dd，月日范围也验，免得把别的目录当抓包目录）。 */
    static boolean isDateDirName(String name) {
        if (name == null || name.length() != 10
                || name.charAt(4) != '-' || name.charAt(7) != '-') {
            return false;
        }
        for (int i = 0; i < 10; i++) {
            if (i == 4 || i == 7) {
                continue;
            }
            char c = name.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        int month = (name.charAt(5) - '0') * 10 + (name.charAt(6) - '0');
        int day = (name.charAt(8) - '0') * 10 + (name.charAt(9) - '0');
        return month >= 1 && month <= 12 && day >= 1 && day <= 31;
    }

    /** 相对路径是不是日期子目录里的文件（如 2026-12-20/x.js）。 */
    static boolean isDatedRelPath(String rel) {
        return rel != null && rel.length() > 11 && rel.charAt(10) == '/'
                && isDateDirName(rel.substring(0, 10))
                && rel.indexOf('/', 11) < 0;
    }

    /** 列顶层文件 + 日期子目录里的文件，键是相对路径（旧平铺就是文件名）。
     * sealed/ 不进来（它有自己的索引语义，扫目录对账本来就跳过含 / 的
     * 记录）。只准后台线程调，目录大时这趟本身不便宜。 */
    static java.util.LinkedHashMap<String, File> listTopAndDatedFiles(File dir) {
        java.util.LinkedHashMap<String, File> out = new java.util.LinkedHashMap<>();
        if (dir == null) {
            return out;
        }
        File[] top = dir.listFiles();
        if (top == null) {
            return out;
        }
        for (File f : top) {
            if (f.isFile()) {
                out.put(f.getName(), f);
            } else if (f.isDirectory() && isDateDirName(f.getName())) {
                File[] inner = f.listFiles();
                if (inner != null) {
                    for (File g : inner) {
                        if (g.isFile()) {
                            out.put(f.getName() + "/" + g.getName(), g);
                        }
                    }
                }
            }
        }
        return out;
    }

    /** 文件相对抓取目录的路径（上传队列持久化用）；不在目录下退回文件名。 */
    static String relativePath(File f) {
        if (f == null) {
            return "";
        }
        String base = DIR.getAbsolutePath() + "/";
        String path = f.getAbsolutePath();
        return path.startsWith(base) ? path.substring(base.length()) : f.getName();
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
        if (mtime < 0) {
            settingsFileMtime = mtime;
            settingsEnabled = false;
            settingsPaused = false;
            settingsCapacityMb = DEFAULT_CAPACITY_MB;
            settingsUnlimited = false;
            settingsStartMin = 0;
            settingsEndMin = 0;
            logSettingsLocked(); // 文件被删：回到全天抓取
            return;
        }
        try {
            String json = new String(readAllBytes(SETTINGS_FILE), StandardCharsets.UTF_8);
            String trimmed = json.trim();
            if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
                // v2.0.46：解析失败不推进 mtime、不覆盖旧值，下次检查重读
                //（跨进程写一半/文件损坏时不把设置误清成默认）。
                return;
            }
            boolean enabled = false;
            boolean paused = false;
            int capacityMb = DEFAULT_CAPACITY_MB;
            boolean unlimited = false;
            int startMin = 0;
            int endMin = 0;
            int i = json.indexOf("\"enabled\"");
            if (i >= 0) {
                int c = json.indexOf(':', i + 9);
                if (c >= 0) {
                    enabled = json.substring(c + 1).trim().startsWith("true");
                }
            }
            int pi = json.indexOf("\"paused\"");
            if (pi >= 0) {
                int c = json.indexOf(':', pi + 8);
                if (c >= 0) {
                    paused = json.substring(c + 1).trim().startsWith("true");
                }
            }
            int cap = extractNumber(json, "capacityMb", DEFAULT_CAPACITY_MB);
            if (cap > 0) {
                capacityMb = cap;
            }
            int ui = json.indexOf("\"unlimited\"");
            if (ui >= 0) {
                int c = json.indexOf(':', ui + 11);
                if (c >= 0) {
                    unlimited = json.substring(c + 1).trim().startsWith("true");
                }
            }
            int sm = parseTimeMin(extractField(json, "start"));
            int em = parseTimeMin(extractField(json, "end"));
            if (enabled && (sm < 0 || em < 0)) {
                enabled = false; // 时间写坏了就放行，不静默停抓
            } else {
                if (sm >= 0) {
                    startMin = sm;
                }
                if (em >= 0) {
                    endMin = em;
                }
            }
            settingsFileMtime = mtime;
            settingsEnabled = enabled;
            settingsPaused = paused;
            settingsCapacityMb = capacityMb;
            settingsUnlimited = unlimited;
            settingsStartMin = startMin;
            settingsEndMin = endMin;
        } catch (Throwable ignored) {
            return; // 读失败：保留旧值、不推进 mtime，下次重读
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
        String key = (settingsPaused ? "paused " : "") + (settingsEnabled
                ? "on " + formatTimeMin(settingsStartMin) + "-" + formatTimeMin(settingsEndMin)
                        + " cap:" + cap
                : "off cap:" + cap);
        if (key.equals(settingsLoggedKey)) {
            return;
        }
        settingsLoggedKey = key;
        status((settingsPaused ? "手动抓包已暂停（hook 还挂着，只是不写文件）；" : "")
                + "定时抓取：" + (settingsEnabled
                ? "只在 " + formatTimeMin(settingsStartMin) + "–"
                        + formatTimeMin(settingsEndMin) + "（本地时间）内记录"
                : "已关闭，全天抓取")
                + "；容量上限 " + cap);
    }

    /** 手动暂停状态（v2.0.29）：UI 侧读当前值（带缓存重读判定）。 */
    public static boolean isPaused() {
        synchronized (CaptureStore.class) {
            long now = System.currentTimeMillis();
            if (now - settingsLastCheckMs >= SETTINGS_RECHECK_MS) {
                settingsLastCheckMs = now;
                loadSettingsLocked();
            }
            return settingsPaused;
        }
    }

    /** 直接读文件里的 paused 值（saveSettings 保存定时设置时保留手动暂停状态，不被覆盖）。 */
    public static boolean readPaused() {
        try {
            if (!SETTINGS_FILE.exists()) {
                return false;
            }
            String json = new String(readAllBytes(SETTINGS_FILE), StandardCharsets.UTF_8);
            int pi = json.indexOf("\"paused\"");
            if (pi < 0) {
                return false;
            }
            int c = json.indexOf(':', pi + 8);
            if (c < 0) {
                return false;
            }
            return json.substring(c + 1).trim().startsWith("true");
        } catch (Throwable ignored) {
            return false;
        }
    }

    /** UI 侧设置手动暂停（v2.0.29）：立即写文件，保留定时/容量设置；hook 侧最迟 2 秒后读到。 */
    public static boolean setPaused(boolean paused) {
        synchronized (CaptureStore.class) {
            try {
                ensureDir();
                String[] s = readSettings();
                boolean enabled = Boolean.parseBoolean(s[0]);
                String start = s[1];
                String end = s[2];
                int capacityMb = DEFAULT_CAPACITY_MB;
                try {
                    capacityMb = Integer.parseInt(s[3]);
                } catch (Throwable ignored) {
                }
                boolean unlimited = Boolean.parseBoolean(s[4]);
                boolean ok = writeSettingsFile(enabled, start, end, capacityMb, unlimited, paused);
                settingsLastCheckMs = 0; // 本进程下次判定立即重读
                return ok;
            } catch (Throwable ignored) {
                return false;
            }
        }
    }

    /** UI 侧保存设置：立即写文件；hook 侧最迟 2 秒后读到新值。 */
    public static boolean saveSettings(boolean enabled, String start, String end,
                                    int capacityMb, boolean unlimited) {
        synchronized (CaptureStore.class) {
            try {
                ensureDir();
                if (capacityMb <= 0) {
                    capacityMb = DEFAULT_CAPACITY_MB;
                }
                // 保留手动暂停状态：改定时设置不该把顶栏的开始/暂停开关复位。
                boolean paused = readPaused();
                boolean ok = writeSettingsFile(enabled, start, end, capacityMb, unlimited, paused);
                settingsLastCheckMs = 0; // 本进程下次判定立即重读
                return ok;
            } catch (Throwable ignored) {
                return false;
            }
        }
    }

    /** 写 capture_settings.json 全量字段（含 v2.0.29 的 paused）。 */
    private static boolean writeSettingsFile(boolean enabled, String start, String end,
                                          int capacityMb, boolean unlimited, boolean paused) {
        try {
            String json = "{\"enabled\":" + enabled
                    + ",\"start\":\"" + jsonEsc(start == null ? "00:00" : start) + "\""
                    + ",\"end\":\"" + jsonEsc(end == null ? "00:00" : end) + "\""
                    + ",\"capacityMb\":" + capacityMb
                    + ",\"unlimited\":" + unlimited
                    + ",\"paused\":" + paused + "}";
            writeFileAtomic(SETTINGS_FILE, json.getBytes(StandardCharsets.UTF_8));
            return true;
        } catch (Throwable ignored) {
            return false;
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
    /** v2.0.8 新增大类：小程序（gr 小程序 hook 的 6 个通道）。 */
    public static final String HOOK_MINI = "mini";
    public static final String[] HOOK_KEYS = {
            HOOK_RPC, HOOK_MTOP, HOOK_SCRIPT, HOOK_HTTP, HOOK_XLIGHT, HOOK_H5,
            HOOK_TRIGGER, HOOK_MINI};
    /** 勾选框上的中文名，与 HOOK_KEYS 一一对应。 */
    public static final String[] HOOK_LABELS = {
            "RPC", "Mtop", "脚本", "厂商 HTTP", "xlight", "H5", "触发", "小程序"};
    public static final File HOOKS_FILE = new File(DIR, "hooks.json");
    private static long hooksFileMtime = -2; // -2 = 从未读过/保存后强制重读
    /** 上次真去 stat hooks.json 的时刻（nanoTime，只在抓包大锁内读写）。 */
    private static long hooksLastStatNanos = 0;
    private static final long HOOKS_STAT_THROTTLE_NANOS = 2_000_000_000L;
    private static boolean[] hooksEnabled = {true, true, true, true, true, true, true, true};

    // ---- Hook 点模型（v2.0.8，§4.2/§4.3；v2.0.46 下线 3.7.6 专用点） ----
    //
    // v2.0.46（Tim 定）：下线仅 3.7.6 的 nn4/p01、疑似废弃的 qexec（nn4 下游
    // 复述）、0 记录的 qce；h25/f14 旧名子钩删除，点改名 pw0（只挂 pw0.y）。
    // 总数一律以 HOOK_POINT_KEYS.length 为准，界面/文案不许再写死数字。
    // XR4.0 完善项9：qj3、sealedForceMiss 已证无效，下线——保留名册键/行与
    // 历史计数映射（不破存量 hooks.json/index/界面），但实际注册已移除、
    // 开关强制关（见 isRetiredHookPoint），预设也不开。pw0、mtop、ii3
    // （xlight）、m_ok（OkHttp）未证实：默认关 + 降为备用（Tier 3）+ 标注
    // 未证实，手动开仍可用（存量 hooks.json 显式 true 不被默认值覆盖）。
    public static final String[] HOOK_POINT_KEYS = {
            "qj3", "pw0",
            "ob", "mtop", "ii3", "xs1", "es1", "ri3", "h5", "rj3",
            "m_ok", "m_ws", "m_api", "m_h5", "m_huc", "m_js", "sealed",
            "sealedForceMiss", "xr40sealed"};
    /** 点级默认值：Tier 1/2 为 true；Tier 3 为 false——qj3/sealedForceMiss
     * 已证无效（强制关），pw0/mtop/ii3（xlight）/m_ok（OkHttp）未证实（默认关）。 */
    public static final boolean[] HOOK_POINT_DEFAULTS = {
            false, false,
            true, true, true, true, true, true, true, true,
            false, true, true, true, true, true, true,
            false, true};
    /** 1=核心 / 2=常用 / 3=备用，与 HOOK_POINT_KEYS 对齐。 */
    public static final int[] HOOK_POINT_TIERS = {
            3, 3,
            1, 2, 2, 1, 1, 1, 2, 2,
            3, 2, 2, 2, 2, 2, 1,
            3, 1};

    /** 已证无效、已下线的点（完善项9）：名册键保留供历史计数与老
     * hooks.json 兼容，但判定一律关、保存一律写 false、HookEntry 不再
     * 注册对应 hook。qj3 的 n44.getSealedModule 不受影响（归 sealed）。 */
    public static boolean isRetiredHookPoint(String pointKey) {
        return "qj3".equals(pointKey) || "sealedForceMiss".equals(pointKey);
    }

    /** 点所属大类 key（HOOK_KEYS 里的值），与 HOOK_POINT_KEYS 对齐。 */
    public static final String[] HOOK_POINT_CATEGORIES = {
            HOOK_SCRIPT, HOOK_SCRIPT,
            HOOK_RPC, HOOK_MTOP, HOOK_XLIGHT, HOOK_HTTP, HOOK_HTTP, HOOK_HTTP, HOOK_H5, HOOK_TRIGGER,
            HOOK_MINI, HOOK_MINI, HOOK_MINI, HOOK_MINI, HOOK_MINI, HOOK_MINI, HOOK_SCRIPT,
            HOOK_SCRIPT, HOOK_SCRIPT};
    /** 显示名，供 UI 用；4.0 新名优先，旧名只在说明里标注。 */
    public static final String[] HOOK_POINT_NAMES = {
            "qj3.getModuleBytecode / n44【已证无效·已下线】", "pw0.y【未证实·默认关】",
            "ob.F / rd.N", "MtopService.syncRequestFastJson+sendMtopJsapiRequest", "ii3.call / y24 xlight(id=13)", "xs1.c / q32.c", "es1 / v22",
            "ri3.call / i34.call",
            "loadUrl / shouldInterceptRequest", "rj3.E / o44",
            "OkHttp HTTP / WS【未证实·默认关】", "Ariver WS JSAPI", "JSAPI 网络与子进程 RPC",
            "原生 H5 传输层", "HttpURLConnection", "页内 JS 注入", "vo.d / nw4.r / executeSealed / r86.w",
            "强制冷 miss（密封）【已证无效·已下线】", "XR 4.0 四件套（executeSealed/握手）"};
    /** 用途说明，供 UI 用。守门归属写清：n44.getSealedModule 与 q32.j/l 归 sealed。 */
    public static final String[] HOOK_POINT_DESCS = {
            "【已证无效·已下线】不再注册 getModuleBytecode（qj3/n44 两路），开关强制关；保留本行与历史已抓计数。原用途：模块按名取字节码；n44.getSealedModule 不归本点，归 sealed 点守门、不受下线影响",
            "【默认关】XR 4.0 解码字符串（pw0.y 签名 dex 已证）；噪声千级，只记 index 不落文件，专门调试再手动开",
            "XR 的共享 RPC 执行器，全部 XR RPC 的 op 与请求/响应；4.0 类名 rd、方法 N",
            "XR 的 Mtop 调用：syncRequestFastJson（Map 形）+ sendMtopJsapiRequest（accountSite 路）；XR 4 家族全记，其余 mtop 只计数汇总",
            "xlight 插件调用，广告互动；4.0 类名 y24、判别 id=13（dex 三处闭环，8 在 4.0 是闲鱼续期）",
            "XR 的厂商 HTTP 请求（gamesapi2 等）：URL、方法、请求体、请求头；4.0 类名 q32、方法 c。密封预取 q32.j/l 不归本点，归 sealed 点守门",
            "厂商 HTTP 响应，与 xs1.c/q32.c 配对；4.0 类名 v22",
            "JS 厂商 HTTP 桥入口，Http.get/post/postForm 的原生入口；xs1/q32 的上游，定性 JS 调没调 Http；4.0 候选类名 i34，方法名改从参数读",
            "WebView 加载与拦截，只记 URL，不碰 body",
            "任务触发日志；4.0 类名 o44",
            "【默认关】支付宝侧 OkHttp 流量（internal RealCall execute/enqueue 候选全挂，含 WS）；类可加载、内部方法名不匹配已证实，手动开验证",
            "小程序 WS 的 JSAPI 调用与回调",
            "小程序 JSAPI 的 request/上传/RPC/mtop 调用参数 + 响应",
            "H5NetworkManager / HttpManager 等，请求/响应体",
            "Unity / Cocos 原生 SDK 的 HTTP 请求/响应体",
            "WebView 内 fetch / XHR / WebSocket 的请求体 + 响应体",
            "XR 4.0 密封脚本：vo.d 解密明文、nw4.r 解密后 String、executeSealed 执行入口、n44/QuickJSContext$3 的 getSealedModule 结果与密文备份、r86.w 预取结果、q32.j/l 预取 HTTP、mw4.b 会话密钥与上下文、d52.g 响应信封、performSealedHandshake/kemHandshakeNative 的 KEM 密钥。以上全部由本点守门",
            "【已证无效·已下线】不再谎称 NOT_IN_SNAPSHOT 逼冷加载，开关强制关，预设也不开；保留本行、历史已抓计数与 sealed_forced.txt 记录。原机制：对没逼过的版本谎称快照里没有，逼 XR 重新拉取解密",
            "XR 4.0 sealed 四件套抓取：executeSealed 全重载抓 cipher/iv 与参数组（params）、aead_key 由 native 接入 AeadKeySink 成组落盘（encKey 已证伪不作解密钥匙） XR40Capture/data 并可自动上传 Web 服务离线验签解密。受 4.0 设置页总开关、本点、手动暂停/定时窗口与容量上限共同控制；原 sealed 点的明文/预取抓取不受影响"};
    /** 点所属来源（设置页来源徽标用），与 HOOK_POINT_KEYS 对齐。 */
    public static final String[] HOOK_POINT_SOURCES = {
            "XR", "XR",
            "XR", "支付宝", "XR", "XR", "XR", "XR", "支付宝", "XR",
            "支付宝", "支付宝", "支付宝", "支付宝", "支付宝", "支付宝", "XR",
            "XR", "XR"};
    /** 当前点级判定结果（loadHooksLocked 算好），与 HOOK_POINT_KEYS 对齐。 */
    private static boolean[] hookPoints = HOOK_POINT_DEFAULTS.clone();
    /** 文件里是否写了该点的点键（points 对象里有没有该键）。 */
    private static boolean[] hookPointExplicit = new boolean[HOOK_POINT_KEYS.length];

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

    /**
     * 某 hook 点是否启用（v2.0.8，§4.3 判定规则；结果由 loadHooksLocked
     * 按规则预先算进 hookPoints，这里只查表）：
     * ① 文件里有点键 → 用点键的值；
     * ② 没有点键 → 该点所属大类的键值 AND 该点的 tier 默认值；
     * ③ 大类键也没有 → tier 默认值（大类缺失时读作 true，true AND
     * tier 默认值 = tier 默认值，与规则 ③ 同值）；
     * ④ 文件缺失/损坏 → tier 默认值（大类全读作 true，同上）。
     * 例外（§4.4 的验收要求压过规则 ③ 的字面读法）：mini 是 v2.0.8
     * 新增大类，老文件里根本没有 mini 键；若按规则 ③ 把缺失的 mini
     * 键读作 true，6 个小程序点会随升级悄悄全开，老“只抓脚本”文件
     * 就会悄悄多开小程序点。所以文件存在、但没有 mini 键时，
     * mini 大类读作 false（升级不悄悄开新功能）；文件缺失/损坏时
     * 仍按规则 ④ 走 tier 默认值（新装机默认开，见 loadHooksLocked）。
     * 关键情形：老文件只有大类键时，script:true 其余 false 解析为
     * 脚本大类里 tier 默认开的点（sealed/xr40sealed；qj3 已下线强制关，
     * pw0/sealedForceMiss tier 默认关，仍关）。老文件 points 里的已下线
     * 点键（nn4/qexec/p01/h25/qce）直接忽略，不再出现在名册里；
     * qj3/sealedForceMiss 键仍在名册里（历史计数），但显式 true 也强制关。
     */
    public static boolean isHookPointEnabled(String pointKey) {
        if (isRetiredHookPoint(pointKey)) {
            return false;
        }
        synchronized (CaptureStore.class) {
            loadHooksLocked();
            for (int i = 0; i < HOOK_POINT_KEYS.length; i++) {
                if (HOOK_POINT_KEYS[i].equals(pointKey)) {
                    return hookPoints[i];
                }
            }
            return true; // 未知点：放行
        }
    }

    /** UI 侧读取当前点级勾选，长度与顺序与 HOOK_POINT_KEYS 一致。 */
    public static boolean[] readHookPointSettings() {
        synchronized (CaptureStore.class) {
            loadHooksLocked();
            boolean[] out = hookPoints.clone();
            for (int i = 0; i < HOOK_POINT_KEYS.length && i < out.length; i++) {
                if (isRetiredHookPoint(HOOK_POINT_KEYS[i])) {
                    out[i] = false;
                }
            }
            return out;
        }
    }

    // ---- Hook 点诊断状态（v2.0.10，图形化诊断页用） ----
    //
    // hook 进程（支付宝内）维护每个点的实时状态，写 hook_status.json；
    // UI 进程（抓取工具 App）读它渲染红/黄/绿/灰灯。
    // 状态：0=灰（未启用，hooks.json 关了），1=绿（已装上，正常），
    // 2=黄（装失败，重试中），3=红（重试跑完仍没装上，已断开）。
    // 排序优先级：红 > 黄 > 绿 > 灰。
    public static final int HOOK_STATE_GRAY = 0;
    public static final int HOOK_STATE_GREEN = 1;
    public static final int HOOK_STATE_YELLOW = 2;
    public static final int HOOK_STATE_RED = 3;
    // v2.0.13: 黑色 = 配置里未启用（hooks.json 关掉），排最后、不闪烁。
    // 灰色 = 已启用但类还没加载（未加载），闪烁。
    public static final int HOOK_STATE_BLACK = 4;
    public static final File HOOK_STATUS_FILE = new File(DIR, "hook_status.json");
    /** 点 key → 状态（hook 进程内维护）。 */
    private static final java.util.Map<String, int[]> hookPointStates =
            new java.util.HashMap<>();
    /** 点 key → 备注（hook 进程内维护，如 "hooked xs1.c"）。 */
    private static final java.util.Map<String, String> hookPointDetails =
            new java.util.HashMap<>();

    /** 队列里是否已有一份待写的 hook_status 快照（合并用）。 */
    private static final java.util.concurrent.atomic.AtomicBoolean hookStatusQueued =
            new java.util.concurrent.atomic.AtomicBoolean();

    /** hook 进程调用：更新某点的诊断状态并排队落盘（供 UI 读）。
     * 2026-12-20：旧版在抓包大锁里原子写 + fsync，而它常在类加载锁里
     * 被调（maybeHookClass 装完一个点就标灯）——和 status() 同一条
     * ANR 链，只是文件更小。现在只更新内存、往写盘队列丢一个「写最新
     * 快照」的标记；队列里已有标记就合并（写盘时才取快照，取的必然是
     * 最新状态），队列满就丢这次，心跳 60 秒后会再排。 */
    public static void setHookPointState(String pointKey, int state, String detail) {
        if (pointKey == null || pointKey.isEmpty()) {
            return;
        }
        synchronized (CaptureStore.class) {
            hookPointStates.put(pointKey, new int[]{state, (int) (System.currentTimeMillis() / 1000)});
            hookPointDetails.put(pointKey, detail == null ? "" : detail);
        }
        enqueueHookStatus();
    }

    private static void enqueueHookStatus() {
        if (hookStatusQueued.getAndSet(true)) {
            return; // 已有一份在排队，写的时候取最新快照
        }
        if (!writeQueue.offer(WriteTask.hookStatus())) {
            hookStatusQueued.set(false);
        }
        // 与 status() 同规矩：诊断入队不拉写盘线程。否则子进程标一次灯、
        // 或心跳 60 秒一到，writerInit 照样在 :push/:tools 里跑起来，
        // status 那半边修了也白修。主进程在 handleLoadPackage 已拉起，
        // 子进程的灯等它第一次真抓包时随队列落盘（没抓包的子进程本来
        // 也没什么可上报的，整文件覆盖的 hook_status 归主进程写更对）。
    }

    /** 心跳（v2.0.35）：hook 进程每 60 秒调一次，只刷新 hook_status.json
     * 的 updated 时间戳，证明 hook 还活着。UI 侧据此判新鲜度——模块在
     * LSPosed 里停用后 hook 不跑、心跳停，旧文件里的绿灯再也不会被当成
     * “已激活”。只重写文件，不改各点状态。 */
    public static void touchHookStatus() {
        enqueueHookStatus();
    }

    /** hook 进程调用：读某点当前状态（没上报过返回灰灯）。v2.0.14：重试收尾
     * 标红前用它判断——只有黄灯（装过但失败）才标红，从没加载过的保持灰灯。 */
    public static int getHookPointState(String pointKey) {
        if (pointKey == null || pointKey.isEmpty()) {
            return HOOK_STATE_GRAY;
        }
        synchronized (CaptureStore.class) {
            int[] st = hookPointStates.get(pointKey);
            return st == null ? HOOK_STATE_GRAY : st[0];
        }
    }

    /** 写盘线程专用：把内存里的点状态写成 hook_status.json。先清排队
     * 标记再取快照——快照之后来的更新会重新排一份，不会丢。快照在锁内
     * 拼（纯内存），写文件在锁外。 */
    private static void writeHookStatusNow() {
        hookStatusQueued.set(false);
        byte[] data;
        synchronized (CaptureStore.class) {
            StringBuilder sb = new StringBuilder();
            sb.append("{\"updated\":").append(System.currentTimeMillis());
            sb.append(",\"points\":{");
            boolean first = true;
            for (int i = 0; i < HOOK_POINT_KEYS.length; i++) {
                String key = HOOK_POINT_KEYS[i];
                int[] st = hookPointStates.get(key);
                int state = st == null ? HOOK_STATE_GRAY : st[0];
                String detail = hookPointDetails.get(key);
                if (detail == null) detail = "";
                if (!first) sb.append(",");
                first = false;
                sb.append("\"").append(jsonEsc(key)).append("\":{\"state\":").append(state);
                sb.append(",\"detail\":\"").append(jsonEsc(detail)).append("\"}");
            }
            sb.append("}}");
            data = sb.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
        }
        try {
            ensureDir();
            writeFileAtomic(HOOK_STATUS_FILE, data);
        } catch (Throwable ignored) {
        }
    }

    /** UI 进程调用：读 hook_status.json 原文（不存在返回 ""）。 */
    public static String readHookStatusJson() {
        try {
            if (!HOOK_STATUS_FILE.exists()) {
                return "";
            }
            byte[] data = new byte[(int) HOOK_STATUS_FILE.length()];
            java.io.FileInputStream in = new java.io.FileInputStream(HOOK_STATUS_FILE);
            try {
                int off = 0;
                while (off < data.length) {
                    int n = in.read(data, off, data.length - off);
                    if (n < 0) break;
                    off += n;
                }
            } finally {
                in.close();
            }
            return new String(data, java.nio.charset.StandardCharsets.UTF_8);
        } catch (Throwable ignored) {
            return "";
        }
    }

    /** UI 侧保存点级勾选：立即写 hooks.json（同时写大类键与 points 对象，
     * 保持老版本可读）；本进程下次判定立即重读。
     * 大类键的写法：该大类任一点开着，大类键即为 true（OR）；新版本读
     * 点时以 points 对象为准，大类键只供老版本与规则 ② 的回退用。 */
    public static boolean saveHookPointSettings(boolean[] values) {
        synchronized (CaptureStore.class) {
            try {
                ensureDir();
                boolean[] pts = new boolean[HOOK_POINT_KEYS.length];
                for (int i = 0; i < pts.length; i++) {
                    // 已下线点（qj3/sealedForceMiss）保存一律写 false。
                    pts[i] = values != null && i < values.length && values[i]
                            && !isRetiredHookPoint(HOOK_POINT_KEYS[i]);
                }
                boolean[] cats = deriveCategoriesFromPoints(pts);
                writeHooksFileLocked(cats, pts);
                hooksEnabled = cats;
                hookPoints = pts.clone();
                boolean[] exp = new boolean[pts.length];
                java.util.Arrays.fill(exp, true);
                hookPointExplicit = exp;
                hooksFileMtime = -2; // 强制下次重读
                hooksLastStatNanos = 0; // 强制重读不吃 2 秒节流
                return true;
            } catch (Throwable ignored) {
                return false;
            }
        }
    }

    /** 点级值 → 大类值：大类任一点开着即为 true。 */
    private static boolean[] deriveCategoriesFromPoints(boolean[] pts) {
        boolean[] cats = new boolean[HOOK_KEYS.length];
        for (int i = 0; i < HOOK_POINT_KEYS.length; i++) {
            if (pts != null && i < pts.length && pts[i]) {
                int c = categoryIndexForPoint(i);
                if (c >= 0) {
                    cats[c] = true;
                }
            }
        }
        return cats;
    }

    /** 点下标 → 其所属大类在 HOOK_KEYS 里的下标；找不到返回 -1。 */
    private static int categoryIndexForPoint(int pointIdx) {
        if (pointIdx < 0 || pointIdx >= HOOK_POINT_CATEGORIES.length) {
            return -1;
        }
        String cat = HOOK_POINT_CATEGORIES[pointIdx];
        for (int i = 0; i < HOOK_KEYS.length; i++) {
            if (HOOK_KEYS[i].equals(cat)) {
                return i;
            }
        }
        return -1;
    }

    /** UI 侧读取当前勾选：boolean[7]，顺序与旧 HOOK_KEYS 前 7 项一致；
     * 文件缺失时全 true。v2.0.8：兼容入口，mini 位不在这 7 项里
     * （读点级用 readHookPointSettings）。 */
    public static boolean[] readHookSettings() {
        synchronized (CaptureStore.class) {
            loadHooksLocked();
            boolean[] out = new boolean[7];
            for (int i = 0; i < 7; i++) {
                out[i] = hooksEnabled[i];
            }
            return out;
        }
    }

    /** UI 侧保存勾选：立即写 hooks.json；本进程下次判定立即重读。
     * v2.0.8：兼容入口，内部转调点级实现——按 §4.3 规则 ② 把 7 个大类
     * 值派生为点值（大类值 AND tier 默认值），再与大类键一起写入；
     * 第 8 个大类 mini 旧入口没有，写 true（默认开）。 */
    public static boolean saveHookSettings(boolean[] enabled) {
        synchronized (CaptureStore.class) {
            try {
                ensureDir();
                boolean[] cats = new boolean[HOOK_KEYS.length];
                for (int i = 0; i < cats.length; i++) {
                    if (i < 7) {
                        cats[i] = enabled != null && i < enabled.length && enabled[i];
                    } else {
                        cats[i] = true; // mini：旧入口没有，默认 true
                    }
                }
                boolean[] pts = new boolean[HOOK_POINT_KEYS.length];
                for (int i = 0; i < pts.length; i++) {
                    int c = categoryIndexForPoint(i);
                    pts[i] = c >= 0 && cats[c] && HOOK_POINT_DEFAULTS[i];
                }
                writeHooksFileLocked(cats, pts);
                hooksEnabled = cats;
                hookPoints = pts.clone();
                boolean[] exp = new boolean[pts.length];
                java.util.Arrays.fill(exp, true);
                hookPointExplicit = exp;
                hooksFileMtime = -2; // 强制下次重读
                hooksLastStatNanos = 0; // 强制重读不吃 2 秒节流
                return true;
            } catch (Throwable ignored) {
                return false;
            }
        }
    }

    /** 调用方已持有 CaptureStore.class 锁。写 hooks.json：8 个大类键 +
     * points 对象（点键与 HOOK_POINT_KEYS 等长），一次写完。 */
    private static void writeHooksFileLocked(boolean[] cats, boolean[] pts)
            throws Exception {
        StringBuilder sb = new StringBuilder("{");
        for (int i = 0; i < HOOK_KEYS.length; i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append('"').append(HOOK_KEYS[i]).append("\":")
                    .append(cats != null && i < cats.length && cats[i]);
        }
        sb.append(",\"points\":{");
        for (int i = 0; i < HOOK_POINT_KEYS.length; i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append('"').append(HOOK_POINT_KEYS[i]).append("\":")
                    .append(pts != null && i < pts.length && pts[i]);
        }
        sb.append("}}");
        writeFileAtomic(HOOKS_FILE, sb.toString().getBytes(StandardCharsets.UTF_8));
    }

    /** 各 Hook 类别已抓条数 int[8]，顺序同 HOOK_KEYS；供设置页勾选框标签用。
     * 口径与 MainActivity 的列表一致：index 有记录但文件已不存在的不算；
     * 目录里没进 index 的文件按后缀归类（.dis.txt→dis，.js→js，.bin→bin），
     * 其中 minihttp_*.js 归 mini（第 8 位）；v2.0.8：kind="minihttp" 记入 mini 位。 */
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
        // 2026-12-20：顶层平铺 + 日期子目录一起数，indexed 里存的是
        // 相对路径，旧记录就是文件名，两边口径一致。
        {
            for (java.util.Map.Entry<String, File> entry : listTopAndDatedFiles(DIR).entrySet()) {
                File f = entry.getValue();
                String n = f.getName();
                if (indexed.contains(entry.getKey()) || n.equals("index.jsonl")
                        || n.equals("status.log") || n.equals("capture_settings.json")
                        || n.equals("hooks.json") || n.equals("dir_bytes.txt")
                        || n.startsWith("rpc_census_")) {
                    continue;
                }
                String kind;
                if (n.endsWith(".dis.txt")) {
                    kind = "dis";
                } else if (n.startsWith("minihttp_") && n.endsWith(".js")) {
                    kind = "minihttp";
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

    /** 各 hook 点已抓条数，长度与顺序同 HOOK_POINT_KEYS；供配置页用。
     * 口径：index 里 hook 字段按 hookMatchesPoint 映射记入该点（只读当前
     * 索引，不做文件存在性校验——点级计数只关心“该 hook 触发过几次”）。
     * v2.0.46 补齐 ri3/sealed/sealedForceMiss/xr40sealed 与 4.0 新名
     * （rd.N/q32.c/i34 经 ri3.call 标签/q32.j/l 归 sealed/pw0.y）；
     * pw0 另认旧 index 的 h25.F/f14.H（历史记录计数不丢，hook 本身已删）。
     * es1 与 xs1 共享同一条 http 记录（请求+响应配对，hook 为 xs1.c/q32.c）；
     * q32.j/l 的预取记录 hook 为 "q32.j/l"，只计 sealed、不计 xs1/es1。 */
    public static int[] countHookPoints() {
        int[] counts = new int[HOOK_POINT_KEYS.length];
        File index = new File(DIR, "index.jsonl");
        if (!index.exists()) {
            return counts;
        }
        try (BufferedReader r = new BufferedReader(
                new InputStreamReader(new FileInputStream(index), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty()) {
                    continue;
                }
                String hook = extractStringField(line, "hook");
                if (hook == null || hook.isEmpty()) {
                    continue;
                }
                String kind = extractStringField(line, "kind");
                for (int i = 0; i < HOOK_POINT_KEYS.length; i++) {
                    if (hookMatchesPoint(hook, kind, i)) {
                        counts[i]++;
                        break;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return counts;
    }

    /** index 里一条记录的 hook/kind 是否属于第 pointIdx 个点。 */
    private static boolean hookMatchesPoint(String hook, String kind, int pointIdx) {
        String key = HOOK_POINT_KEYS[pointIdx];
        if (key.startsWith("m_")) {
            return "minihttp".equals(kind) && key.equals(hook);
        }
        if ("pw0".equals(key)) {
            return "pw0.y".equals(hook) || "h25.F".equals(hook) || "f14.H".equals(hook);
        }
        if ("ii3".equals(key)) {
            return "xlightPlugin".equals(hook);
        }
        if ("h5".equals(key)) {
            return "H5".equals(hook);
        }
        if ("xs1".equals(key) || "es1".equals(key)) {
            return ("xs1.c".equals(hook) || "q32.c".equals(hook)) && "http".equals(kind);
        }
        if ("qj3".equals(key)) {
            return "qj3.getModuleBytecode".equals(hook);
        }
        if ("ob".equals(key)) {
            return "ob.F".equals(hook) || "rd.N".equals(hook);
        }
        if ("mtop".equals(key)) {
            return "Mtop.syncRequestFastJson".equals(hook)
                    || "Mtop.sendMtopJsapiRequest".equals(hook);
        }
        if ("ri3".equals(key)) {
            return "ri3.call".equals(hook);
        }
        if ("rj3".equals(key)) {
            return "rj3.E".equals(hook);
        }
        if ("sealed".equals(key)) {
            return "vo.d".equals(hook) || "nw4.r".equals(hook)
                    || "QuickJS.executeSealed".equals(hook) || "r86.w".equals(hook)
                    || "n44.getSealedModule".equals(hook)
                    || "qjs3.getSealedModule".equals(hook)
                    || "q32.j/l".equals(hook)
                    || "sealed-cipher".equals(hook) || "sealed-key".equals(hook);
        }
        if ("sealedForceMiss".equals(key)) {
            return "sealed-forcemiss".equals(hook);
        }
        if ("xr40sealed".equals(key)) {
            return "xr40sealed".equals(hook);
        }
        return false;
    }

    /** kind → Hook 类别下标；脚本类 kind（js/bin/dis/xrs）都算“脚本”。 */
    private static int hookIndexForKind(String kind) {
        if ("rpc".equals(kind)) {
            return 0;
        }
        if ("mtop".equals(kind)) {
            return 1;
        }
        if ("js".equals(kind) || "bin".equals(kind) || "dis".equals(kind)
                || "xrs".equals(kind)) {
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
        if ("minihttp".equals(kind)) {
            return 7;
        }
        return -1;
    }

    /** 取一行 JSON 里的字符串字段；取不到返回 null。
     * v2.0.8：改为包内可见，供 MainActivity 的 P0-2 字段抽取复用。 */
    static String extractStringField(String json, String key) {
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

    /** 文件 mtime 未变时不解析；文件缺失/损坏时回到全 true（大类）与
     * tier 默认值（点级）。v2.0.8：同时解析 points 对象，按 §4.3 规则
     * 预先算好 hookPoints（isHookPointEnabled 只查表）。
     * 注意 "mtop" 既是大类键又是点键：大类值只从 points 对象之前的
     * 部分取（jsonBeforePoints），点值只从 points 对象内取，两边
     * 互不串——否则新文件 {"mtop":false,"points":{"mtop":true}} 会
     * 把点值误读成大类值。
     * 2026-12-20 审计：连 mtime 检查一起 2 秒节流。旧版每次
     * isHookPointEnabled 都 exists()+lastModified() 两次 stat，而它常在
     * 类加载锁里被连着调（装一个类要问好几个点），磁盘一慢就全堵在
     * 后面；文件损坏时更糟，mtime 不推进、每次调用都把文件重读一遍。
     * 节流用 nanoTime（改系统时间不影响）；hooksLastStatNanos=0 表示
     * 不节流（首次读、保存后清零强制重读），尝试过一次就记时刻，
     * 所以首次读就碰上损坏文件也不会绕过节流反复重读。代价：外部
     * 改 hooks.json 最多晚 2 秒生效，而开关本来就只在类加载时决定
     * 装不装，不差这两秒。 */
    private static void loadHooksLocked() {
        long nowNanos = System.nanoTime();
        if (hooksLastStatNanos != 0
                && nowNanos - hooksLastStatNanos < HOOKS_STAT_THROTTLE_NANOS) {
            return;
        }
        hooksLastStatNanos = nowNanos == 0 ? 1 : nowNanos;
        long mtime = HOOKS_FILE.exists() ? HOOKS_FILE.lastModified() : -1;
        if (mtime == hooksFileMtime) {
            return;
        }
        boolean[] def = {true, true, true, true, true, true, true, true};
        if (mtime < 0) {
            hooksFileMtime = mtime;
            hooksEnabled = def;
            resetHookPointsToDefaults();
            return;
        }
        try {
            String json = new String(readAllBytes(HOOKS_FILE), StandardCharsets.UTF_8);
            String trimmed = json.trim();
            if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
                return; // v2.0.46：解析失败保留旧值、不推进 mtime，下次重读
            }
            String headJson = jsonBeforePoints(json);
            boolean[] v = new boolean[HOOK_KEYS.length];
            for (int i = 0; i < HOOK_KEYS.length; i++) {
                v[i] = extractBool(headJson, HOOK_KEYS[i], true);
            }
            // v2.0.8：mini 是新大类；文件存在、但没有 mini 键时 mini 读作
            // false（见 isHookPointEnabled 注释里的例外：升级不悄悄开新功能，
            // §4.4 要求老文件升级后不悄悄多开小程序点）。
            // 文件缺失/损坏时走上面的全 true（规则 ④，新装机默认开）。
            if (headJson.indexOf("\"" + HOOK_MINI + "\"") < 0) {
                v[HOOK_KEYS.length - 1] = false;
            }
            hooksFileMtime = mtime;
            hooksEnabled = v;
            parseHookPointsLocked(json);
        } catch (Throwable ignored) {
            // 读失败：保留旧值、不推进 mtime（旧版会误清成全默认）
        }
    }

    /** 点级回到 tier 默认值（文件缺失/损坏时），explicit 全 false。 */
    private static void resetHookPointsToDefaults() {
        hookPoints = HOOK_POINT_DEFAULTS.clone();
        hookPointExplicit = new boolean[HOOK_POINT_KEYS.length];
    }

    /** 按 §4.3 规则算 hookPoints：points 对象里有点键 → 用点键的值；
     * 没有点键 → 大类值 AND tier 默认值（大类缺失读作 true，即 tier 默认值）。 */
    private static void parseHookPointsLocked(String json) {
        String pointsJson = extractObjectField(json, "points");
        boolean[] pts = new boolean[HOOK_POINT_KEYS.length];
        boolean[] exp = new boolean[HOOK_POINT_KEYS.length];
        for (int i = 0; i < HOOK_POINT_KEYS.length; i++) {
            if (pointsJson != null
                    && pointsJson.indexOf("\"" + HOOK_POINT_KEYS[i] + "\"") >= 0) {
                exp[i] = true;
                pts[i] = extractBool(pointsJson, HOOK_POINT_KEYS[i],
                        HOOK_POINT_DEFAULTS[i]);
            } else {
                exp[i] = false;
                int c = categoryIndexForPoint(i);
                boolean cat = c >= 0 && c < hooksEnabled.length && hooksEnabled[c];
                pts[i] = cat && HOOK_POINT_DEFAULTS[i];
            }
            if (isRetiredHookPoint(HOOK_POINT_KEYS[i])) {
                pts[i] = false; // 已下线：显式 true 也不开
            }
        }
        hookPoints = pts;
        hookPointExplicit = exp;
    }

    /** 取 JSON 里 "points" 之前（不含）的部分，供大类键解析用。 */
    private static String jsonBeforePoints(String json) {
        int i = json.indexOf("\"points\"");
        return i >= 0 ? json.substring(0, i) : json;
    }

    /** 取 JSON 里 key 对应的 {...} 对象子串（含花括号）；取不到返回 null。
     * 花括号按深度配对（points 对象里只有布尔值，不用处理字符串内括号）。 */
    private static String extractObjectField(String json, String key) {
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
            int open = json.indexOf('{', c + 1);
            if (open < 0) {
                return null;
            }
            int depth = 0;
            for (int j = open; j < json.length(); j++) {
                char ch = json.charAt(j);
                if (ch == '{') {
                    depth++;
                } else if (ch == '}') {
                    depth--;
                    if (depth == 0) {
                        return json.substring(open, j + 1);
                    }
                }
            }
            return null;
        } catch (Throwable ignored) {
            return null;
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

    /** v2.0.46：只建目录。旧版顺带置 indexLoaded 并同步读 index 重建去重集，
     * 会让写盘线程的 writerInit 被跳过/去重集不完整；索引与容量初始化只归
     * writerInit（awaitIndexLoaded 保证 capture 路径等它完成）。 */
    private static void ensureDir() {
        if (!DIR.exists()) {
            DIR.mkdirs();
        }
    }

    /** v2.0.8：改为包内可见，供 MainActivity 的 P0-2 字段抽取复用。 */
    static String extractField(String json, String key) {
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
        // 2026-12-20：新抓包进日期子目录，父目录可能还没建（跨天第一条）。
        // 只在写盘线程（或队列堵死 2 秒的兜底直写）里跑，调用线程不碰。
        File parent = f.getParentFile();
        if (parent != null && !parent.exists()) {
            parent.mkdirs();
        }
        try (FileOutputStream out = new FileOutputStream(f)) {
            out.write(data);
        }
    }

    /** 追加写（sealed/contexts.jsonl、vt0.jsonl），写盘线程专用。 */
    private static void appendFile(File f, byte[] data) throws Exception {
        File parent = f.getParentFile();
        if (parent != null && !parent.exists()) {
            parent.mkdirs();
        }
        try (FileOutputStream out = new FileOutputStream(f, true)) {
            out.write(data);
        }
    }

    /** v2.0.46：跨进程配置文件原子写：同目录 tmp 写完 fsync 后 rename，
     * 读方永远只看到旧版或新版完整文件，不会读到写一半的内容。 */
    static void writeFileAtomic(File f, byte[] data) throws Exception {
        File parent = f.getParentFile();
        if (parent != null && !parent.exists()) {
            parent.mkdirs();
        }
        File tmp = new File(parent, f.getName() + ".tmp-" + android.os.Process.myPid()
                + "-" + Thread.currentThread().getId());
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write(data);
            out.flush();
            try { out.getFD().sync(); } catch (Throwable ignored) { }
        }
        if (!tmp.renameTo(f)) {
            // rename 失败（跨文件系统等）：回落直写并清 tmp，不静默丢保存
            try {
                writeFile(f, data);
            } finally {
                tmp.delete();
            }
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
