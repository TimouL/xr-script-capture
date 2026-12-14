package com.tim.xrscriptcapture.xr40;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.os.Process;
import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 上传四件套到 Web 服务，带来源标记（main/clone 由 user id 决定）。
 * v2.0.46 自审修复：
 * - 单线程调度器 + 2 秒合并窗口：不再每次命中开一条线程边写边传；
 *   握手钥匙与紧随其后的 cipher/iv/params 能攒进同一次上传成组。
 * - .bin 与 params_*.txt 成对上传（旧版只传 .bin，params 永不上传）；
 *   .tmp 半成品不传。上传前把 data 快照 rename 进 queue/batch-*，
 *   成功删批、失败留批下次重试（queue 目录真正用起来）。
 * - 连接/读取超时；失败自动重试（同轮最多 3 次，间隔递增），
 *   仍失败保留文件等下一次命中/启动触发。
 * - 来源按 uid/100000 判 user id（旧版 UserHandle.hashCode 不可靠）。
 */
public class Uploader {
    private static final ScheduledExecutorService EXEC =
            Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "xr40-uploader");
                t.setDaemon(true);
                return t;
            });
    private static final AtomicBoolean scheduled = new AtomicBoolean(false);
    private static volatile Context appCtx;

    public static void maybeUpload(Context ctx) {
        if (ctx != null) appCtx = ctx.getApplicationContext();
        if (appCtx == null) return;
        if (!scheduled.compareAndSet(false, true)) return; // 已排队，合并
        EXEC.schedule(() -> {
            scheduled.set(false);
            try {
                uploadOnceWithRetry();
            } catch (Exception e) {
                android.util.Log.e("xr40", "upload: " + e.getClass().getSimpleName() + ": " + e);
            }
        }, 2, TimeUnit.SECONDS);
    }

    public interface Callback { void onDone(String msg); }

    /** 手动触发上传（设置页按钮）：不受自动上传开关/仅Wi-Fi限制，立即传待上传队列。 */
    public static void uploadNow(Context ctx, Callback cb) {
        if (ctx != null) appCtx = ctx.getApplicationContext();
        EXEC.execute(() -> {
            String msg;
            try {
                msg = tryUpload(true);
            } catch (Exception e) {
                msg = "上传失败：" + e.getClass().getSimpleName();
            }
            if (cb != null) cb.onDone(msg);
        });
    }

    private static void uploadOnceWithRetry() {
        for (int attempt = 1; attempt <= 3; attempt++) {
            if (tryUpload(false) == null) return;
            if (attempt < 3) {
                try { Thread.sleep(attempt * 5000L); } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
    }

    /** 自动：null=无需再试，非null=可重试失败。手动：返回结果文案。 */
    private static String tryUpload(boolean manual) {
        Context ctx = appCtx;
        if (ctx == null) return manual ? "上传失败：无上下文" : null;
        Config cfg = Config.load();
        if (!manual && !cfg.autoUpload) return null;
        String base = cfg.server == null ? "" : cfg.server.trim();
        if (base.isEmpty()) return manual ? "未填服务地址，未上传" : null;
        while (base.endsWith("/")) base = base.substring(0, base.length() - 1);
        if (!base.startsWith("http://") && !base.startsWith("https://")) {
            android.util.Log.e("xr40", "upload: server url invalid");
            return manual ? "服务地址格式不对，未上传" : null;
        }
        if (!manual && cfg.wifiOnly && !onWifi(ctx)) return null; // 留文件，等 Wi-Fi 时下次触发

        List<File> batches = collectBatches();
        List<File> files = new ArrayList<>();
        for (File batch : batches) {
            File[] fs = batch.listFiles((d, n) -> isUploadable(n));
            if (fs != null) files.addAll(Arrays.asList(fs));
        }
        if (files.isEmpty()) {
            for (File batch : batches) batch.delete();
            // 手动点上传但没文件时也同步一次脚本名映射，回填旧组标题。
            int backfilled = manual ? syncGroupNames(base) : 0;
            return manual ? (backfilled > 0
                    ? "没有待上传文件，已回填 " + backfilled + " 个旧组脚本名"
                    : "没有待上传文件") : null;
        }
        files.sort(Comparator.comparing(File::getName));
        String source = Process.myUid() / 100000 == 0 ? "main" : "clone";
        // v2.0.56：必须整批一次传完，不能分批。服务端只在单次请求内配组
        // （同组号/邻近 ts 配对），按文件名分批会把四件套拆到不同请求，
        // 配组为 0 还删文件。积压上百个也只有约 1MB，读超时放宽 120 秒。
        String err = uploadChunk(base, source, files);
        if (err != null) {
            android.util.Log.e("xr40", "upload fail: " + err + ", keep " + files.size());
            if (manual) return "上传失败：" + err + "，文件已保留";
            return err.startsWith("HTTP 4") && !err.startsWith("HTTP 429") ? null : "retry";
        }
        for (File f : files) {
            // sealed 备份对上传成功写标记，原件保留不重传。
            if (f.getName().endsWith(".cipher")) {
                String sealedBase = f.getName().substring(
                        0, f.getName().length() - ".cipher".length());
                try {
                    Files.write(new File(sealedDir(), sealedBase + ".emitted").toPath(),
                            "sealed-upload".getBytes("UTF-8"));
                } catch (Exception ignored) { }
            }
            f.delete();
        }
        for (File batch : batches) batch.delete();
        syncGroupNames(base);
        return manual ? "上传成功：" + files.size() + " 个文件" : null;
    }

    /** 传一批；成功返回 null，失败返回人话原因。 */
    private static String uploadChunk(String base, String source, List<File> chunk) {
        String boundary = "xr40" + System.currentTimeMillis();
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(base + "/api/upload").openConnection();
            c.setConnectTimeout(10000);
            c.setReadTimeout(120000);
            c.setDoOutput(true);
            c.setRequestMethod("POST");
            c.setRequestProperty("Content-Type", "multipart/form-data; boundary=" + boundary);
            try (OutputStream o = c.getOutputStream()) {
                o.write(("--" + boundary + "\r\nContent-Disposition: form-data; "
                        + "name=\"source\"\r\n\r\n" + source + "\r\n").getBytes("UTF-8"));
                for (File f : chunk) {
                    o.write(("--" + boundary + "\r\nContent-Disposition: form-data; "
                            + "name=\"files\"; filename=\"" + f.getName()
                            + "\"\r\nContent-Type: application/octet-stream\r\n\r\n")
                            .getBytes("UTF-8"));
                    o.write(Files.readAllBytes(f.toPath()));
                    o.write("\r\n".getBytes("UTF-8"));
                }
                o.write(("--" + boundary + "--\r\n").getBytes("UTF-8"));
            }
            int code = c.getResponseCode();
            if (code >= 200 && code < 300) {
                // v2.0.65：响应 results[] 带脚本名回填（group/tid/ts
                // + name），记进 script_names.json 给组行当标题。
                // 旧面板无 group 字段时 ScriptNames 内部跳过不报错；
                // 记名失败也不影响上传成败判定。
                ScriptNames.recordFromUploadResponse(readBody(c));
                return null;
            }
            drain(c);
            return "HTTP " + code;
        } catch (Exception e) {
            android.util.Log.e("xr40", "upload: " + e.getClass().getSimpleName() + ": " + e);
            String detail = e.getMessage();
            return e.getClass().getSimpleName()
                    + (detail == null || detail.isEmpty() ? "" : "（" + detail + "）");
        } finally {
            if (c != null) c.disconnect();
        }
    }

    /** 拉面板全量组->脚本名映射回填旧组标题（完善项13）。
     *  旧面板无此接口时静默返回 0，不影响上传成败。 */
    private static int syncGroupNames(String base) {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(base + "/api/group-names").openConnection();
            c.setConnectTimeout(10000);
            c.setReadTimeout(30000);
            if (c.getResponseCode() != 200) return 0;
            return ScriptNames.recordFromGroupNames(readBody(c));
        } catch (Exception e) {
            android.util.Log.e("xr40", "group names sync: "
                    + e.getClass().getSimpleName());
            return 0;
        } finally {
            if (c != null) c.disconnect();
        }
    }

    private static boolean isUploadable(String n) {
        return (n.endsWith(".bin") || n.endsWith(".txt")
                || n.endsWith(".cipher") || n.endsWith(".json"))
                && !n.contains(".tmp");
    }

    /** sealed 备份目录（与 XR40Capture 同级，CaptureStore.DIR/sealed）。 */
    private static File sealedDir() {
        return new File(Paths.base().getParentFile(), "XRScriptCapture/sealed");
    }

    /** data 里的完整文件 rename 进 queue 新批 + 已有旧批，一起上传。 */
    private static List<File> collectBatches() {
        List<File> batches = new ArrayList<>();
        File queue = Paths.queueDir();
        File[] old = queue.listFiles(f -> f.isDirectory() && f.getName().startsWith("batch-"));
        if (old != null) batches.addAll(Arrays.asList(old));
        File[] fs = Paths.dataDir().listFiles((d, n) -> isUploadable(n));
        // v2.0.70：共享模块 sealed 备份纳入上传兜底——还没合成四件套组
        // （无 .emitted 标记，如 hostId 缺失）的 .cipher+.json 拷贝进批，
        // 面板支持该格式拼 AAD；原件保留，上传成功后写标记防重传。
        List<File> sealedPairs = new ArrayList<>();
        File[] sealed = sealedDir().listFiles((d, n) -> n.endsWith(".cipher"));
        if (sealed != null) {
            for (File c : sealed) {
                String base = c.getName().substring(
                        0, c.getName().length() - ".cipher".length());
                File side = new File(sealedDir(), base + ".json");
                if (!new File(sealedDir(), base + ".emitted").exists()
                        && side.exists()) {
                    sealedPairs.add(c);
                    sealedPairs.add(side);
                }
            }
        }
        if ((fs != null && fs.length > 0) || !sealedPairs.isEmpty()) {
            File batch = new File(queue, "batch-" + System.currentTimeMillis()
                    + "-" + Process.myPid());
            if (batch.mkdirs() || batch.exists()) {
                int moved = 0;
                if (fs != null) {
                    for (File f : fs) {
                        if (f.renameTo(new File(batch, f.getName()))) moved++;
                    }
                }
                for (File f : sealedPairs) {
                    try {
                        Files.copy(f.toPath(), new File(batch, f.getName()).toPath());
                        moved++;
                    } catch (Exception e) {
                        android.util.Log.e("xr40", "sealed copy: " + f.getName());
                    }
                }
                if (moved > 0) batches.add(batch);
                else batch.delete();
            }
        }
        return batches;
    }

    /** 读成功响应体（上限 1MB，results 清单远小于此）；读不到返回空串。 */
    private static String readBody(HttpURLConnection c) {
        try {
            InputStream in = c.getInputStream();
            if (in == null) return "";
            java.io.ByteArrayOutputStream bos =
                    new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) >= 0) {
                bos.write(buf, 0, n);
                if (bos.size() > 1024 * 1024) break;
            }
            in.close();
            return new String(bos.toByteArray(), "UTF-8");
        } catch (Exception e) {
            return "";
        }
    }

    private static void drain(HttpURLConnection c) {
        try {
            InputStream in = c.getErrorStream() != null ? c.getErrorStream() : c.getInputStream();
            if (in != null) {
                byte[] buf = new byte[4096];
                while (in.read(buf) >= 0) { }
                in.close();
            }
        } catch (Exception ignored) {
        }
    }

    private static boolean onWifi(Context ctx) {
        ConnectivityManager cm = (ConnectivityManager)
                ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
        NetworkCapabilities nc = cm == null ? null
                : cm.getNetworkCapabilities(cm.getActiveNetwork());
        return nc != null && nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI);
    }
}
