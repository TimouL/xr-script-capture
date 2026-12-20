package com.tim.xrscriptcapture;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Base64;
import java.util.Date;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * 新 bin 自动上传到 GitHub 仓库（v2.0.8，spec §6）。
 *
 * <p>触发点：新 bin 写入本地并记入 index 之后，CaptureStore 的 bin 捕获路径调
 * {@link #onNewBin(File, String, String, String)}；上传只在后台线程跑，绝不阻塞
 * 抓取线程 / 写盘线程，失败也绝不影响抓取。
 *
 * <p>配置存储（与 hooks.json 同模式）：上传跑在支付宝进程里（Xposed 侧），设置页跑在
 * 工具自己的 App 进程里，两边进程不同，所以配置不放 SharedPreferences（进程间不
 * 共享），而是写成 JSON 文件放在抓取目录 {@link CaptureStore#DIR}，与 hooks.json
 * 同目录、两边都能读写。文件 {@code upload_settings.json}，内容
 * {@code {"enabled":false,"repo":"TimouL/xr-reverse-research","token":"...",
 * "lastStatus":"...","proxyEnabled":false,"proxyAddress":"127.0.0.1:7890"}}。
 * 开关默认关，仓库名默认 {@link #DEFAULT_REPO}，token 默认空；代理开关默认关，
 * 代理地址默认 {@link #DEFAULT_PROXY_ADDRESS}（手机 Clash 代理）。
 * token 在该文件里，与 hooks.json 的可见性一致（抓取目录对有存储权限的应用可见）；
 * token 绝不记日志、不写进任何抓取文件、不拼进任何 URL。
 * 注意：这一点与 spec §6.5 正文“token 存在工具的私有配置里”有出入——按任务要求，
 * 跨进程可见优先，沿用 hooks.json 的文件模式（见上）。
 *
 * <p>去重：两边查——① 启动时拉仓库 tree 同步的已知 hash 集（8 位短 hash，
 * {@link #syncKnownHashes()}）；② 本地“已上传”记录文件
 * {@code uploaded_md5.txt}（同一目录，每行一个完整 MD5，成功后追加）。
 * 任一边命中即跳过，不重复传。
 *
 * <p>网络只用 {@link HttpURLConnection}，不引入新依赖；超时 15 秒连接 / 30 秒读取。
 * base64 用 {@link Base64}（minSdk 28，API 26+ 可用）。
 */
public final class RepoUploader {

    private RepoUploader() {
    }

    /** 默认仓库（spec §6.5；可由设置页改成别的 owner/repo，绝不写死在上传路径里）。 */
    public static final String DEFAULT_REPO = "TimouL/xr-reverse-research";

    /** 默认代理地址（v2.0.10）：手机 Clash 代理监听地址。 */
    public static final String DEFAULT_PROXY_ADDRESS = "127.0.0.1:7890";

    /** 配置文件：抓取目录下，与 hooks.json 同目录（见类注释：跨进程共享）。 */
    private static final File SETTINGS_FILE = new File(CaptureStore.DIR, "upload_settings.json");
    /** 本地“已上传”记录：每行一个完整 MD5，上传成功后追加。 */
    private static final File UPLOADED_FILE = new File(CaptureStore.DIR, "uploaded_md5.txt");
    /** v2.0.46 待上传队列（持久化）：每行 md5|文件名|脚本名|XR版本。
     * 上传失败保留，下次新 bin/启动同步时重试，不再“失败就丢”。 */
    private static final File PENDING_FILE = new File(CaptureStore.DIR, "upload_pending.txt");
    /** 单线程上传执行器：串行上传，防多 bin 同时 PUT 互相覆盖状态。 */
    private static final java.util.concurrent.ExecutorService UPLOAD_EXEC =
            java.util.concurrent.Executors.newSingleThreadExecutor(r -> {
                Thread t = new Thread(r, "XRScriptCapture-RepoUpload");
                t.setDaemon(true);
                return t;
            });
    private static final java.util.Set<String> queuedMd5s = new HashSet<>();

    private static final int CONNECT_TIMEOUT_MS = 15000;
    private static final int READ_TIMEOUT_MS = 30000;
    private static final String API_BASE = "https://api.github.com";
    private static final String BIN_DIR_PATH = "scripts/bin/";

    private static final Object LOCK = new Object();

    // ---- 配置缓存（按文件 mtime 重读，保证两进程互相可见） ----
    private static long settingsMtime = -1;
    private static boolean cachedEnabled = false;
    private static String cachedRepo = DEFAULT_REPO;
    private static String cachedToken = "";
    private static String cachedLastStatus = "尚未上传";
    /** 代理设置缓存（v2.0.10）：开关默认关，地址默认 DEFAULT_PROXY_ADDRESS。 */
    private static boolean cachedProxyEnabled = false;
    private static String cachedProxyAddress = DEFAULT_PROXY_ADDRESS;

    // ---- 已知 hash 集（仓库 tree 同步来的 8 位短 hash，小写） ----
    private static final Set<String> knownHashes = new HashSet<>();
    private static boolean treeSynced = false;

    // ---- 本地已上传记录（完整 MD5，小写） ----
    private static final Set<String> uploadedMd5s = new HashSet<>();
    private static boolean uploadedLoaded = false;

    // ================= 对外 API =================

    /**
     * 新 bin 入口。调用方（CaptureStore 的 bin 捕获路径）在新 bin 写入本地并记入
     * index 之后调一次。本方法立即返回：内部自己开后台线程跑上传。
     * 开关关着、或仓库名/token 没填、或该 MD5 已在已知 hash 集或本地“已上传”
     * 记录里 → 跳过。任何情况下不抛异常到调用方、不阻塞调用线程。
     *
     * @param binFile    本地 .bin 文件
     * @param scriptName 脚本名（如 AntFarm），用于拼仓库文件名
     * @param xrVersion  抓取时 XR 应用的 versionName，空时用 "unknown"
     * @param md5        bin 文件内容的完整 MD5（小写/大写均可）
     */
    public static void onNewBin(final File binFile, final String scriptName,
                                final String xrVersion, final String md5) {
        try {
            if (binFile == null || md5 == null) {
                return;
            }
            final String md5Norm = md5.trim().toLowerCase(Locale.US);
            if (md5Norm.isEmpty()) {
                return;
            }
            // 2026-12-20：存相对路径而不是文件名。新抓包在日期子目录里，
            // 只存文件名的话上传时 new File(DIR, fileName) 找不到文件，
            // 待上传队列还会把这条当「文件没了」清掉。旧队列里的平铺
            // 文件名本身就是相对路径，照样成立；去重认 md5，不会重传。
            enqueuePending(CaptureStore.relativePath(binFile),
                    scriptName == null ? "" : scriptName,
                    xrVersion == null ? "" : xrVersion, md5Norm);
        } catch (Throwable ignored) {
            // 绝不抛到调用方。
        }
    }

    /** 入待上传队列（持久化+去重）并排到单线程执行器。 */
    private static void enqueuePending(String fileName, String script,
                                       String version, String md5) {
        synchronized (LOCK) {
            if (!queuedMd5s.add(md5)) {
                return;
            }
            appendPendingLocked(fileName, script, version, md5);
        }
        UPLOAD_EXEC.execute(() -> {
            try {
                uploadWithRetry(new File(CaptureStore.DIR, fileName), script, version, md5);
            } catch (Throwable ignored) {
            } finally {
                synchronized (LOCK) {
                    queuedMd5s.remove(md5);
                }
            }
        });
    }

    /** 启动/同步后把持久化队列里没传完的重新排队（文件还在才排）。 */
    private static void drainPending() {
        java.util.List<String[]> rows = new java.util.ArrayList<>();
        synchronized (LOCK) {
            if (!PENDING_FILE.exists()) return;
            try {
                String text = new String(readAllBytes(PENDING_FILE), StandardCharsets.UTF_8);
                for (String line : text.split("\n")) {
                    String[] parts = line.split("\\|", -1);
                    if (parts.length >= 4 && !parts[0].isEmpty()) {
                        rows.add(parts);
                    }
                }
            } catch (Throwable ignored) {
                return;
            }
        }
        for (String[] r : rows) {
            if (new File(CaptureStore.DIR, r[1]).exists()) {
                enqueuePending(r[1], r[2], r[3], r[0]);
            } else {
                removePending(r[0]);
            }
        }
    }

    private static void appendPendingLocked(String fileName, String script,
                                            String version, String md5) {
        try {
            ensureDir();
            if (PENDING_FILE.exists()) {
                String text = new String(readAllBytes(PENDING_FILE), StandardCharsets.UTF_8);
                for (String line : text.split("\n")) {
                    if (line.startsWith(md5 + "|")) return;
                }
            }
            String row = md5 + "|" + sanitizePending(fileName) + "|"
                    + sanitizePending(script) + "|" + sanitizePending(version) + "\n";
            try (FileOutputStream out = new FileOutputStream(PENDING_FILE, true)) {
                out.write(row.getBytes(StandardCharsets.UTF_8));
            }
        } catch (Throwable ignored) {
        }
    }

    private static String sanitizePending(String v) {
        return v == null ? "" : v.replace("|", "_").replace("\n", " ").replace("\r", " ");
    }

    private static void removePending(String md5) {
        synchronized (LOCK) {
            try {
                if (!PENDING_FILE.exists()) return;
                String text = new String(readAllBytes(PENDING_FILE), StandardCharsets.UTF_8);
                StringBuilder sb = new StringBuilder();
                for (String line : text.split("\n")) {
                    if (!line.isEmpty() && !line.startsWith(md5 + "|")) {
                        sb.append(line).append("\n");
                    }
                }
                CaptureStore.writeFileAtomic(PENDING_FILE,
                        sb.toString().getBytes(StandardCharsets.UTF_8));
            } catch (Throwable ignored) {
            }
        }
    }

    /** 上传重试：网络/5xx 最多 3 次（间隔 10s/30s，单线程内），仍失败留队列。 */
    private static void uploadWithRetry(File binFile, String script, String version, String md5) {
        for (int attempt = 1; attempt <= 3; attempt++) {
            int result = uploadBin(binFile, script, version, md5);
            if (result == UPLOAD_DONE) {
                removePending(md5);
                return;
            }
            if (result == UPLOAD_SKIP) {
                // 开关关/未配置：留队列，配置好后下次触发再传
                return;
            }
            if (attempt < 3) {
                try { Thread.sleep(attempt * 10000L); } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
        logWarn("自动上传多次失败，已留待上传队列，下次触发重试");
    }

    private static final int UPLOAD_DONE = 0;
    private static final int UPLOAD_RETRY = 1;
    private static final int UPLOAD_SKIP = 2;

    /**
     * 拉仓库 tree 同步已知 hash 集。GET /repos/{owner}/{repo}/git/trees/main?recursive=1，
     * 从 scripts/bin/ 下所有文件名里按 §6.2 规则抠 hash（两种命名都认）。
     * 后台线程、尽力而为，失败只记日志。
     */
    public static void syncKnownHashes() {
        try {
            UPLOAD_EXEC.execute(() -> {
                try {
                    syncKnownHashesNow();
                } catch (Throwable ignored) {
                }
                drainPending();
            });
        } catch (Throwable ignored) {
        }
    }

    public static boolean isUploadEnabled() {
        synchronized (LOCK) {
            loadSettingsLocked();
            return cachedEnabled;
        }
    }

    public static boolean setUploadEnabled(boolean enabled) {
        synchronized (LOCK) {
            loadSettingsLocked();
            cachedEnabled = enabled;
            return saveSettingsLocked();
        }
    }

    public static String getRepo() {
        synchronized (LOCK) {
            loadSettingsLocked();
            return cachedRepo;
        }
    }

    public static boolean setRepo(String repo) {
        synchronized (LOCK) {
            loadSettingsLocked();
            cachedRepo = repo == null ? "" : repo.trim();
            return saveSettingsLocked();
        }
    }

    public static String getToken() {
        synchronized (LOCK) {
            loadSettingsLocked();
            return cachedToken;
        }
    }

    public static boolean setToken(String token) {
        synchronized (LOCK) {
            loadSettingsLocked();
            cachedToken = token == null ? "" : token.trim();
            return saveSettingsLocked();
        }
    }

    /** 代理开关（v2.0.10）：开时 GitHub 上传、tree 同步、测试连接都走代理。 */
    public static boolean isProxyEnabled() {
        synchronized (LOCK) {
            loadSettingsLocked();
            return cachedProxyEnabled;
        }
    }

    public static boolean setProxyEnabled(boolean enabled) {
        synchronized (LOCK) {
            loadSettingsLocked();
            cachedProxyEnabled = enabled;
            return saveSettingsLocked();
        }
    }

    /** 代理地址（v2.0.10），如 "127.0.0.1:7890"；用户可填带 http:// 前缀的形式。 */
    public static String getProxyAddress() {
        synchronized (LOCK) {
            loadSettingsLocked();
            return cachedProxyAddress;
        }
    }

    public static boolean setProxyAddress(String address) {
        synchronized (LOCK) {
            loadSettingsLocked();
            cachedProxyAddress = address == null ? "" : address.trim();
            return saveSettingsLocked();
        }
    }

    /** 最近一次上传的结果，如“成功 AntFarm-3.7.6-4f56eb5a.bin 2026-12-05 00:12”或“尚未上传”。 */
    public static String getLastUploadStatus() {
        synchronized (LOCK) {
            loadSettingsLocked();
            return cachedLastStatus == null || cachedLastStatus.isEmpty()
                    ? "尚未上传" : cachedLastStatus;
        }
    }

    /**
     * 用填好的仓库名 + token 调一次仓库 API（GET /repos/{owner}/{repo}）验连通性。
     * 返回可直接显示的文本：“连通”或“失败（HTTP 状态）”/“失败（网络错误）”。
     * 不记 token、不贴响应体。同步调用——调用方不要在 UI 线程上调。
     */
    public static String testConnection(String repo, String token) {
        try {
            if (repo == null || repo.trim().isEmpty()
                    || repo.trim().indexOf('/') < 0) {
                return "失败（仓库名格式错误）";
            }
            if (token == null || token.trim().isEmpty()) {
                return "失败（token 未填）";
            }
            HttpURLConnection conn = openGet(
                    API_BASE + "/repos/" + repo.trim(), token.trim());
            try {
                int code = conn.getResponseCode();
                // 响应体不读、不记、不贴，只看状态码。
                if (code == HttpURLConnection.HTTP_OK) {
                    return "连通";
                }
                return "失败（HTTP " + code + "）";
            } finally {
                conn.disconnect();
            }
        } catch (Throwable ignored) {
            return "失败（网络错误）";
        }
    }

    // ================= 上传主流程（后台线程内） =================

    private static int uploadBin(File binFile, String scriptName,
                                    String xrVersion, String md5) {
        if (!isUploadEnabled()) {
            return UPLOAD_SKIP; // 开关关着：留队列，开启后下次触发再传
        }
        String repo;
        String token;
        synchronized (LOCK) {
            loadSettingsLocked();
            repo = cachedRepo;
            token = cachedToken;
        }
        if (repo == null || repo.trim().isEmpty()
                || repo.trim().indexOf('/') < 0 || token == null || token.isEmpty()) {
            // 开关开了但仓库名/token 没填（spec §6.5）：记一条警告，跳过本次，不弹错。
            logWarn("自动上传跳过：仓库名或 token 未填");
            return UPLOAD_SKIP;
        }
        repo = repo.trim();

        String shortHash = md5.length() >= 8 ? md5.substring(0, 8) : md5;
        if (isAlreadyKnown(md5, shortHash)) {
            return UPLOAD_DONE;
        }
        // 还没同步过仓库 tree 时先同步一次（后台线程内同步做，不阻塞抓取），
        // 再查一遍，避免首个 bin 在同步完成前重复传。
        if (!treeSynced) {
            syncKnownHashesNow();
            if (isAlreadyKnown(md5, shortHash)) {
                return UPLOAD_DONE;
            }
        }

        String version = xrVersion == null || xrVersion.trim().isEmpty()
                ? "unknown" : sanitizeFilePart(xrVersion.trim());
        String script = sanitizeFilePart(scriptName);
        if (script.isEmpty()) {
            script = "script";
        }
        String fileName = script + "-" + version + "-" + shortHash + ".bin";

        byte[] bytes;
        try {
            bytes = readAllBytes(binFile);
        } catch (Throwable e) {
            setLastStatus("失败 " + fileName + " " + nowStr() + "（本地文件读取失败）");
            logWarn("自动上传失败 " + fileName + "（本地文件读取失败）");
            return UPLOAD_RETRY;
        }
        if (bytes == null || bytes.length == 0) {
            setLastStatus("失败 " + fileName + " " + nowStr() + "（文件为空）");
            logWarn("自动上传失败 " + fileName + "（文件为空）");
            return UPLOAD_RETRY;
        }

        String message = "Add " + script + " " + version + " " + shortHash
                + " (auto-captured " + nowStr() + ")";
        String body = "{\"message\":" + jsonQuote(message)
                + ",\"content\":" + jsonQuote(Base64.getEncoder().encodeToString(bytes)) + "}";

        int code = -1;
        try {
            HttpURLConnection conn = openConnection(
                    API_BASE + "/repos/" + repo + "/contents/" + BIN_DIR_PATH + fileName,
                    "PUT", token, body.getBytes(StandardCharsets.UTF_8));
            try {
                code = conn.getResponseCode();
                // 响应体不读内容、不记日志（只看状态码）。
                drainQuietly(conn);
            } finally {
                conn.disconnect();
            }
        } catch (Throwable e) {
            setLastStatus("失败 " + fileName + " " + nowStr() + "（网络错误）");
            logWarn("自动上传失败 " + fileName + "（网络错误）");
            return UPLOAD_RETRY;
        }

        if (code == HttpURLConnection.HTTP_CREATED || code == HttpURLConnection.HTTP_OK) {
            markUploaded(md5);
            setLastStatus("成功 " + fileName + " " + nowStr());
            log("自动上传成功 " + fileName);
            return UPLOAD_DONE;
        } else if (code == 422) {
            // v2.0.46：422 不直接算成功——先 GET 确认仓库里真有同名同大小文件，
            // 确认了才标已上传；确认不了按失败重试（防校验错误被误标成功丢数据）。
            if (confirmRemoteExists(repo, token, fileName, bytes.length)) {
                markUploaded(md5);
                setLastStatus("成功 " + fileName + " " + nowStr() + "（仓库已存在，已确认）");
                log("自动上传跳过 " + fileName + "（仓库已存在，HTTP 422，已确认）");
                return UPLOAD_DONE;
            }
            setLastStatus("失败 " + fileName + " " + nowStr() + "（HTTP 422 且未确认存在）");
            logWarn("自动上传失败 " + fileName + "（HTTP 422 且未确认存在）");
            return UPLOAD_RETRY;
        } else {
            setLastStatus("失败 " + fileName + " " + nowStr() + "（HTTP " + code + "）");
            logWarn("自动上传失败 " + fileName + "（HTTP " + code + "）");
            return (code >= 500 || code == 429) ? UPLOAD_RETRY : UPLOAD_SKIP;
        }
    }

    /** 422 后确认：GET contents 同路径，200 且 size 与本地一致才算真存在。 */
    private static boolean confirmRemoteExists(String repo, String token,
                                               String fileName, int localSize) {
        HttpURLConnection conn = null;
        try {
            conn = openGet(API_BASE + "/repos/" + repo + "/contents/"
                    + BIN_DIR_PATH + fileName, token);
            int code = conn.getResponseCode();
            if (code != HttpURLConnection.HTTP_OK) {
                drainQuietly(conn);
                return false;
            }
            String body = readAllText(conn.getInputStream());
            int size = -1;
            int i = body.indexOf("\"size\":");
            if (i >= 0) {
                int j = i + 7;
                while (j < body.length() && Character.isWhitespace(body.charAt(j))) j++;
                int k = j;
                while (k < body.length() && Character.isDigit(body.charAt(k))) k++;
                if (k > j) size = Integer.parseInt(body.substring(j, k));
            }
            return size == localSize;
        } catch (Throwable e) {
            return false;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static boolean isAlreadyKnown(String fullMd5, String shortHash) {
        synchronized (LOCK) {
            loadUploadedLocked();
            if (uploadedMd5s.contains(fullMd5)) {
                return true;
            }
            return knownHashes.contains(shortHash);
        }
    }

    // ================= 仓库 tree 同步 =================

    private static void syncKnownHashesNow() {
        String repo;
        String token;
        synchronized (LOCK) {
            loadSettingsLocked();
            repo = cachedRepo;
            token = cachedToken;
        }
        if (repo == null || repo.trim().isEmpty() || repo.trim().indexOf('/') < 0) {
            return;
        }
        repo = repo.trim();
        try {
            HttpURLConnection conn = openGet(
                    API_BASE + "/repos/" + repo + "/git/trees/main?recursive=1",
                    token == null ? "" : token);
            String body;
            int code;
            try {
                code = conn.getResponseCode();
                body = code == HttpURLConnection.HTTP_OK
                        ? readAllText(conn.getInputStream()) : null;
            } finally {
                conn.disconnect();
            }
            if (code != HttpURLConnection.HTTP_OK || body == null) {
                logWarn("同步仓库已知 hash 失败（HTTP " + code + "）");
                return;
            }
            int added = 0;
            synchronized (LOCK) {
                int from = 0;
                while (true) {
                    int p = body.indexOf("\"path\":\"" + BIN_DIR_PATH, from);
                    if (p < 0) {
                        break;
                    }
                    int start = p + ("\"path\":\"" + BIN_DIR_PATH).length();
                    int end = body.indexOf('"', start);
                    if (end < 0) {
                        break;
                    }
                    String name = body.substring(start, end);
                    String hash = extractHash(name);
                    if (hash != null && knownHashes.add(hash)) {
                        added++;
                    }
                    from = end + 1;
                }
                treeSynced = true;
            }
            log("同步仓库已知 hash 完成，新增 " + added + " 个");
        } catch (Throwable e) {
            logWarn("同步仓库已知 hash 失败（网络错误）");
        }
    }

    /**
     * 从 bin 文件名里抠 hash（spec §6.2）：统一取 .bin 之前最后一段连续 8 位十六进制串。
     * 两种命名都认：AntFarm.js_2da442dd.bin → 2da442dd；
     * AntFarm-3.7.6-4f56eb5a.bin → 4f56eb5a。抠不出返回 null。
     */
    static String extractHash(String fileName) {
        if (fileName == null) {
            return null;
        }
        String base = fileName;
        if (base.endsWith(".bin")) {
            base = base.substring(0, base.length() - 4);
        }
        // 从后往前找最后一段连续十六进制串，长度 >= 8 时取其最后 8 位。
        int end = base.length();
        while (end > 0) {
            int i = end - 1;
            while (i >= 0 && isHex(base.charAt(i))) {
                i--;
            }
            int runLen = end - 1 - i;
            if (runLen >= 8) {
                return base.substring(end - 8, end).toLowerCase(Locale.US);
            }
            end = i;
        }
        return null;
    }

    private static boolean isHex(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    // ================= 配置持久化 =================

    /** 读配置：文件 mtime 变化（或从未读过）才重读；缺失/损坏时用默认值。 */
    private static void loadSettingsLocked() {
        long mtime = SETTINGS_FILE.exists() ? SETTINGS_FILE.lastModified() : -1;
        if (mtime == settingsMtime && settingsMtime != -1) {
            return;
        }
        if (mtime < 0) {
            settingsMtime = mtime;
            cachedEnabled = false;
            cachedRepo = DEFAULT_REPO;
            cachedToken = "";
            cachedLastStatus = "尚未上传";
            cachedProxyEnabled = false;
            cachedProxyAddress = DEFAULT_PROXY_ADDRESS;
            return;
        }
        try {
            String json = new String(readAllBytes(SETTINGS_FILE), StandardCharsets.UTF_8);
            String trimmed = json.trim();
            if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
                return; // v2.0.46：解析失败保留旧缓存、不推进 mtime，下次重读
            }
            Boolean enabled = extractBoolean(json, "enabled");
            String repo = extractString(json, "repo");
            String token = extractString(json, "token");
            String last = extractString(json, "lastStatus");
            Boolean proxyEnabled = extractBoolean(json, "proxyEnabled");
            String proxyAddress = extractString(json, "proxyAddress");
            if (enabled != null) {
                cachedEnabled = enabled;
            }
            if (repo != null) {
                cachedRepo = repo;
            }
            if (token != null) {
                cachedToken = token;
            }
            if (last != null) {
                cachedLastStatus = last;
            }
            if (proxyEnabled != null) {
                cachedProxyEnabled = proxyEnabled;
            }
            if (proxyAddress != null) {
                cachedProxyAddress = proxyAddress;
            }
            settingsMtime = mtime;
        } catch (Throwable ignored) {
            // 文件损坏/读一半：保持当前缓存值、不推进 mtime，下次重读。
        }
    }

    private static boolean saveSettingsLocked() {
        try {
            ensureDir();
            String json = "{\"enabled\":" + cachedEnabled
                    + ",\"repo\":" + jsonQuote(cachedRepo == null ? "" : cachedRepo)
                    + ",\"token\":" + jsonQuote(cachedToken == null ? "" : cachedToken)
                    + ",\"lastStatus\":" + jsonQuote(cachedLastStatus == null ? "" : cachedLastStatus)
                    + ",\"proxyEnabled\":" + cachedProxyEnabled
                    + ",\"proxyAddress\":" + jsonQuote(cachedProxyAddress == null ? "" : cachedProxyAddress)
                    + "}";
            CaptureStore.writeFileAtomic(SETTINGS_FILE, json.getBytes(StandardCharsets.UTF_8));
            settingsMtime = SETTINGS_FILE.lastModified();
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static void setLastStatus(String status) {
        synchronized (LOCK) {
            loadSettingsLocked();
            cachedLastStatus = status;
            saveSettingsLocked();
        }
    }

    // ================= 本地“已上传”记录 =================

    private static void loadUploadedLocked() {
        if (uploadedLoaded) {
            return;
        }
        uploadedLoaded = true;
        if (!UPLOADED_FILE.exists()) {
            return;
        }
        try {
            String text = new String(readAllBytes(UPLOADED_FILE), StandardCharsets.UTF_8);
            for (String line : text.split("\n")) {
                String m = line.trim().toLowerCase(Locale.US);
                if (!m.isEmpty()) {
                    uploadedMd5s.add(m);
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static void markUploaded(String fullMd5) {
        synchronized (LOCK) {
            loadUploadedLocked();
            if (!uploadedMd5s.add(fullMd5)) {
                return;
            }
            try {
                ensureDir();
                FileOutputStream out = new FileOutputStream(UPLOADED_FILE, true);
                try {
                    out.write((fullMd5 + "\n").getBytes(StandardCharsets.UTF_8));
                } finally {
                    out.close();
                }
            } catch (Throwable ignored) {
                // 记录写失败不影响本次上传成功与否的判定。
            }
        }
    }

    // ================= HTTP / 文件 / JSON 小工具 =================

    /**
     * 解析代理地址（v2.0.10）：接受 "127.0.0.1:7890"，也接受带 scheme 的
     * "http://127.0.0.1:7890"（去掉 scheme 再拆 host:port，末尾路径也去掉）。
     * 非法（拆不出 host/port、端口不是数字、端口越界）返回 null，调用方按直连处理。
     */
    private static InetSocketAddress parseProxyAddress(String raw) {
        if (raw == null) {
            return null;
        }
        String s = raw.trim();
        if (s.isEmpty()) {
            return null;
        }
        int scheme = s.indexOf("://");
        if (scheme >= 0) {
            s = s.substring(scheme + 3);
        }
        int slash = s.indexOf('/');
        if (slash >= 0) {
            s = s.substring(0, slash);
        }
        int colon = s.lastIndexOf(':');
        if (colon <= 0 || colon == s.length() - 1) {
            return null;
        }
        String host = s.substring(0, colon).trim();
        String portStr = s.substring(colon + 1).trim();
        if (host.isEmpty() || portStr.isEmpty()) {
            return null;
        }
        int port;
        try {
            port = Integer.parseInt(portStr);
        } catch (NumberFormatException e) {
            return null;
        }
        if (port < 1 || port > 65535) {
            return null;
        }
        // createUnresolved：域名解析留到真正建连时做，解析本身不阻塞、不抛异常。
        return InetSocketAddress.createUnresolved(host, port);
    }

    /**
     * 当前代理（v2.0.10）：开关开且地址合法时返回 HTTP 代理，否则返回 null（直连）。
     * 地址非法时记一条日志并按直连处理，绝不抛异常、不丢上传。
     */
    private static Proxy resolveProxy() {
        if (!isProxyEnabled()) {
            return null;
        }
        InetSocketAddress addr = parseProxyAddress(getProxyAddress());
        if (addr == null) {
            logWarn("代理地址无效，按直连处理");
            return null;
        }
        return new Proxy(Proxy.Type.HTTP, addr);
    }

    /** 建 HTTP 连接：代理开着走代理，否则直连。 */
    private static HttpURLConnection openHttp(String url) throws Exception {
        Proxy proxy = resolveProxy();
        if (proxy != null) {
            return (HttpURLConnection) new URL(url).openConnection(proxy);
        }
        return (HttpURLConnection) new URL(url).openConnection();
    }

    /** 建 GET 连接（v2.0.18：应用更新检查复用同一套代理/请求头/超时）。
     * token 为空时不带 Authorization（公开库的 Release 不需要 token）。 */
    static HttpURLConnection openGet(String url, String token) throws Exception {
        HttpURLConnection conn = openHttp(url);
        conn.setRequestMethod("GET");
        conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
        conn.setReadTimeout(READ_TIMEOUT_MS);
        conn.setRequestProperty("Accept", "application/vnd.github+json");
        conn.setRequestProperty("User-Agent", "XRScriptCapture");
        if (token != null && !token.isEmpty()) {
            conn.setRequestProperty("Authorization", "Bearer " + token);
        }
        return conn;
    }

    private static HttpURLConnection openConnection(String url, String method,
                                                    String token, byte[] body) throws Exception {
        HttpURLConnection conn = openHttp(url);
        conn.setRequestMethod(method);
        conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
        conn.setReadTimeout(READ_TIMEOUT_MS);
        conn.setDoOutput(true);
        conn.setRequestProperty("Accept", "application/vnd.github+json");
        conn.setRequestProperty("Content-Type", "application/json; charset=UTF-8");
        conn.setRequestProperty("User-Agent", "XRScriptCapture");
        // token 只放请求头，绝不记日志、不进 URL、不写文件。
        conn.setRequestProperty("Authorization", "Bearer " + token);
        OutputStream out = conn.getOutputStream();
        try {
            out.write(body);
        } finally {
            out.close();
        }
        return conn;
    }

    /** 消费掉响应体（不读内容、不记日志），只为复用连接/释放资源。 */
    private static void drainQuietly(HttpURLConnection conn) {
        try {
            InputStream in = conn.getErrorStream() != null
                    ? conn.getErrorStream() : conn.getInputStream();
            if (in != null) {
                byte[] buf = new byte[1024];
                while (in.read(buf) >= 0) {
                    // 丢弃。
                }
                in.close();
            }
        } catch (Throwable ignored) {
        }
    }

    private static String readAllText(InputStream in) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) >= 0) {
            out.write(buf, 0, n);
        }
        in.close();
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }

    private static byte[] readAllBytes(File f) throws Exception {
        FileInputStream in = new FileInputStream(f);
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) >= 0) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        } finally {
            in.close();
        }
    }

    private static void ensureDir() {
        File dir = CaptureStore.DIR;
        if (!dir.exists()) {
            dir.mkdirs();
        }
    }

    private static String sanitizeFilePart(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                    || c == '_' || c == '-' || c == '.') {
                sb.append(c);
            } else {
                sb.append('_');
            }
        }
        return sb.toString();
    }

    private static String nowStr() {
        return new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(new Date());
    }

    private static String jsonQuote(String s) {
        if (s == null) {
            return "\"\"";
        }
        StringBuilder sb = new StringBuilder("\"");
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
                    break;
            }
        }
        return sb.append('"').toString();
    }

    /** 从扁平 JSON 里取字符串字段（只读本文件自己写的配置格式，够用即可）。 */
    private static String extractString(String json, String key) {
        int k = json.indexOf("\"" + key + "\"");
        if (k < 0) {
            return null;
        }
        int colon = json.indexOf(':', k + key.length() + 2);
        if (colon < 0) {
            return null;
        }
        int i = colon + 1;
        while (i < json.length() && Character.isWhitespace(json.charAt(i))) {
            i++;
        }
        if (i >= json.length() || json.charAt(i) != '"') {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        i++;
        while (i < json.length()) {
            char c = json.charAt(i);
            if (c == '"') {
                return sb.toString();
            }
            if (c == '\\' && i + 1 < json.length()) {
                char e = json.charAt(i + 1);
                switch (e) {
                    case '"':
                        sb.append('"');
                        break;
                    case '\\':
                        sb.append('\\');
                        break;
                    case 'n':
                        sb.append('\n');
                        break;
                    case 'r':
                        sb.append('\r');
                        break;
                    case 't':
                        sb.append('\t');
                        break;
                    case 'u':
                        if (i + 5 < json.length()) {
                            try {
                                sb.append((char) Integer.parseInt(json.substring(i + 2, i + 6), 16));
                            } catch (NumberFormatException ignored) {
                            }
                            i += 4;
                        }
                        break;
                    default:
                        sb.append(e);
                        break;
                }
                i += 2;
            } else {
                sb.append(c);
                i++;
            }
        }
        return null;
    }

    private static Boolean extractBoolean(String json, String key) {
        int k = json.indexOf("\"" + key + "\"");
        if (k < 0) {
            return null;
        }
        int colon = json.indexOf(':', k + key.length() + 2);
        if (colon < 0) {
            return null;
        }
        String rest = json.substring(colon + 1).trim();
        if (rest.startsWith("true")) {
            return Boolean.TRUE;
        }
        if (rest.startsWith("false")) {
            return Boolean.FALSE;
        }
        return null;
    }

    // ================= 日志（经 HookEntry.log 进 status.log，不含 token） =================

    private static void log(String msg) {
        try {
            HookEntry.log("[RepoUploader] " + msg);
        } catch (Throwable ignored) {
        }
    }

    private static void logWarn(String msg) {
        log(msg);
    }
}
