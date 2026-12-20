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
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.json.JSONArray;
import org.json.JSONObject;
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

        // 旧未确认标记迁移（幂等，规则见 SealedMarks）：sealed-upload
        // 删掉、组后缀转 .pending。四个公共模块就是被这种标记挡住的，
        // 迁移完这轮收集就能把原件重新带上，不用手动删手机文件。
        int migrated = SealedMarks.migrateAll(sealedDir());
        if (migrated > 0) {
            android.util.Log.i("xr40", "sealed legacy marks migrated: " + migrated);
        }
        List<File> batches = collectBatches(manual);
        List<File> files = new ArrayList<>();
        for (File batch : batches) {
            File[] fs = batch.listFiles((d, n) -> isUploadable(n));
            if (fs != null) files.addAll(Arrays.asList(fs));
        }
        // 待确认的公共模块映射在过滤和上传之前快照：上传途中又重合成
        // 新组时，这批里的旧组成功了照样能对上号写标记。
        List<SealedMarks.Pending> pendings = SealedMarks.pendingAll(sealedDir());
        // 冷却里的公共模块这轮不带（规则见 mayRetrySealed）。普通任务
        // 组和握手 enckey 每次落盘都触发上传，没有这道过滤，同一组
        // 失败的密文会跟着每一轮原样重传。被扣下的文件留在旧批里不动。
        files = holdCoolingSealed(files, pendings, manual);
        if (files.isEmpty()) {
            // 手动上传从不扣组，空就是真没有；自动的还可能是只剩冷却
            // 组，这时不发空请求，batch.delete() 只删得掉空目录，
            // 留着冷却文件的批删不掉，正好。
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
        UploadReply reply = uploadChunk(base, source, files);
        if (reply.error != null) {
            String err = reply.error;
            android.util.Log.e("xr40", "upload fail: " + err + ", keep " + files.size());
            if (manual) return "上传失败：" + err + "，文件已保留";
            return err.startsWith("HTTP 4") && !err.startsWith("HTTP 429") ? null : "retry";
        }
        Set<String> unconfirmed = settleSealed(reply.body, files, pendings);
        for (File batch : batches) batch.delete(); // 还留着重试文件的批删不掉，正好
        syncGroupNames(base);
        if (!manual) return null;
        // 未确认数的是模块，不是留在队列里的组：兜底组失败时拷贝会被
        // 删掉、队列里什么都不留，旧版只数合成组，这种轮次就会假报
        // 「上传成功」。文案说「没完成入库确认」，也罩住面板 ok 了但
        // 确认标记没写成、组文件还留着的那种。
        return !unconfirmed.isEmpty()
                ? "上传完成：" + files.size() + " 个文件，其中 " + unconfirmed.size()
                        + " 个公共模块还没完成入库确认，已保留下次重试"
                : "上传成功：" + files.size() + " 个文件";
    }

    /**
     * 一组公共模块这轮准不准再试（合成组过滤和兜底重拷共用这一处）。
     * 准试的只有四种情况：
     * - 手动上传：用户点了就照传，不拿冷却挡他。
     * - 本批带了新 aead_key：钥匙正是这组上次缺的东西，攒进同一次
     *   请求面板才配得上。收集到的文件里只要有 aead_key 就算新——
     *   2xx 结算会删掉传过的钥匙，还留在 data/旧批里的，要么刚抓到，
     *   要么还没在一次成功请求里被面板试过。握手的 enckey 不算，
     *   那不是解密钥匙。
     * - cipher_name 换了新会话的组：冷却记录按 cipher_name 认，
     *   新组没被记过，天然不在冷却里。
     * - 冷却到期（六小时，见 SealedMarks）。
     * 后两种都落到 isCoolingDown 返回 false，这里不用再分开判。
     */
    private static boolean mayRetrySealed(String base, String cipherName,
                                          boolean manual,
                                          boolean hasNewAeadKey) {
        return manual || hasNewAeadKey
                || !SealedMarks.isCoolingDown(sealedDir(), base, cipherName);
    }

    /** AeadKeySink 落的真钥匙：aead_key_<组>_<tid>_<ts>.bin。 */
    private static boolean isAeadKey(String name) {
        return name.startsWith("aead_key_") && name.endsWith(".bin");
    }

    /**
     * 把冷却里的公共模块组从这轮上传清单里扣下，文件留在旧批里不动。
     * 合成组按 .pending 认三件套，兜底组认 <base>.cipher+.json——
     * 兜底拷贝一般在 collectBatches 就被挡住不重拷，这里再扣一次，
     * 是为了手动上传或带钥匙那轮网络失败、拷贝留在旧批里的情况：
     * 不扣的话下轮自动上传又把它原样带上。普通任务组和钥匙一律不扣。
     */
    private static List<File> holdCoolingSealed(List<File> files,
                                                List<SealedMarks.Pending> pendings,
                                                boolean manual) {
        boolean hasNewAeadKey = false;
        Set<String> present = new HashSet<>();
        for (File f : files) {
            present.add(f.getName());
            if (isAeadKey(f.getName())) hasNewAeadKey = true;
        }
        Set<String> heldNames = new HashSet<>();
        Set<String> heldModules = new LinkedHashSet<>();
        for (SealedMarks.Pending p : pendings) {
            if (!present.contains(p.cipherName())
                    || SealedMarks.isConfirmed(sealedDir(), p.base)
                    || mayRetrySealed(p.base, p.cipherName(),
                            manual, hasNewAeadKey)) {
                continue;
            }
            heldNames.addAll(Arrays.asList(p.fileNames()));
            heldModules.add(p.base);
        }
        for (File f : files) {
            if (!f.getName().endsWith(".cipher")) continue;
            String sealedBase = f.getName().substring(
                    0, f.getName().length() - ".cipher".length());
            if (SealedMarks.isConfirmed(sealedDir(), sealedBase)
                    || mayRetrySealed(sealedBase, f.getName(),
                            manual, hasNewAeadKey)) {
                continue;
            }
            heldNames.add(f.getName());
            heldNames.add(sealedBase + ".json");
            heldModules.add(sealedBase);
        }
        if (heldNames.isEmpty()) return files;
        android.util.Log.i("xr40", "sealed modules in retry cooldown, held back: "
                + heldModules);
        List<File> out = new ArrayList<>();
        for (File f : files) {
            if (!heldNames.contains(f.getName())) out.add(f);
        }
        return out;
    }

    /**
     * HTTP 2xx 之后逐组结算（2026-12-20，公共模块进不了库的正修）。
     *
     * 面板 /api/upload 的真实响应（backend/app.py）：results[] 每组
     * 一条，带 cipher_name 和 status（ok / tag_no_hit），ok 的还带
     * name/md5；整批没钥匙的组在 missing_aead_key[] 里；压根配不成
     * 组的（缺 iv/params/钥匙候选）两个清单里都没有。所以「响应里
     * 找不到这组」跟 tag_no_hit 一样算没确认，绝不能当成功。
     *
     * 结算规则：
     * - 公共模块只认逐组 ok：合成组按 .pending 映射对 cipher_name，
     *   兜底组直接对 <base>.cipher。ok 了才写 ok1 确认标记，而且
     *   标记真写成才清映射、删组文件；写失败就整组留着下轮再来，
     *   不能落到「没标记、没映射、没组文件」。
     * - 合成组没确认就整组留在队列里。钥匙常在同一会话稍后才抓到，
     *   带新钥匙的那轮把旧批和钥匙攒进同一次请求，面板就能验过；
     *   旧版 2xx 就删文件，这组当场就没了。
     * - 兜底的 .cipher/.json 是 sealed/ 原件的拷贝，没确认就删拷贝
     *   没关系，原件还在，准重试时收集会重新拷。
     * - 没被面板确认的组逐组记进 .retry 冷却（合成和兜底都记，
     *   见 mayRetrySealed）。面板 ok 了但标记没写成的不记冷却：
     *   那组该尽快再来一轮把标记写上，不是面板不认它。
     * - 普通任务脚本组维持旧行为（2xx 即删）：这批只修公共模块，
     *   任务组失败重试是另一件事，没在这次动它。
     * 返回这轮试过、但还没完成入库确认的模块集合。按模块数，不按
     * 队列里留下的组数：兜底失败时拷贝已删、队列里什么都不留，
     * 按组数会假报成功。合成组只剩 iv/params 没密文的残组没真试过，
     * 不进这个集合，文件照旧留着等下次触发重合成顶掉。
     */
    private static Set<String> settleSealed(String body, List<File> files,
                                            List<SealedMarks.Pending> pendings) {
        Map<String, JSONObject> byCipher = parseGroupResults(body);
        Set<String> uploaded = new HashSet<>();
        for (File f : files) uploaded.add(f.getName());

        // 先算哪些模块这轮真试过、哪些被面板确认了（两条路任意一条
        // ok 都算），再决定文件去留，免得兜底 ok 了还把合成组留着
        // 白重试。attempted 按模块记这轮带出去的 cipher_name，合成组
        // 和兜底组撞在同一批时两条都在，未确认计数和冷却都靠它。
        Map<String, List<String>> attempted = new LinkedHashMap<>();
        Map<String, JSONObject> panelOk = new LinkedHashMap<>();
        Map<String, SealedMarks.Pending> pendingByBase = new HashMap<>();
        Map<String, SealedMarks.Pending> pendingByFile = new HashMap<>();
        for (SealedMarks.Pending p : pendings) {
            if (SealedMarks.isConfirmed(sealedDir(), p.base)) continue;
            pendingByBase.put(p.base, p);
            for (String name : p.fileNames()) pendingByFile.put(name, p);
            if (!uploaded.contains(p.cipherName())) continue;
            attempted.computeIfAbsent(p.base, k -> new ArrayList<>())
                    .add(p.cipherName());
            JSONObject r = byCipher.get(p.cipherName());
            if (isOk(r)) panelOk.put(p.base, r);
        }
        Map<String, String> fallbackByFile = new HashMap<>();
        for (File f : files) {
            if (!f.getName().endsWith(".cipher")) continue;
            String sealedBase = f.getName().substring(
                    0, f.getName().length() - ".cipher".length());
            // 早就确认过的拷贝（确认后才被收集撞上的旧批）不算这轮
            // 试过，直接按普通文件删掉，不进未确认数也不记冷却。
            if (SealedMarks.isConfirmed(sealedDir(), sealedBase)) continue;
            fallbackByFile.put(f.getName(), sealedBase);
            fallbackByFile.put(sealedBase + ".json", sealedBase);
            List<String> ciphers = attempted.computeIfAbsent(
                    sealedBase, k -> new ArrayList<>());
            if (!ciphers.contains(f.getName())) ciphers.add(f.getName());
            JSONObject r = byCipher.get(f.getName());
            if (isOk(r) && !panelOk.containsKey(sealedBase)) {
                panelOk.put(sealedBase, r);
            }
        }

        // 面板 ok 还不算结算完：确认标记真写成了才清映射、清冷却，
        // 下面也才准删组文件。写失败的整组留着，下轮原样再来。
        Set<String> confirmed = new HashSet<>();
        Set<String> markFailed = new HashSet<>();
        for (Map.Entry<String, JSONObject> e : panelOk.entrySet()) {
            JSONObject r = e.getValue();
            if (!SealedMarks.writeConfirmed(sealedDir(), e.getKey(),
                    r.optString("cipher_name", ""), r.optString("name", ""),
                    r.optString("md5", ""))) {
                markFailed.add(e.getKey());
                // 旧冷却记录也要清：手动或带钥匙那轮放行的组，.retry
                // 里还留着上次失败的时间，不清的话下轮自动上传又被
                // 扣住，标记一直写不上。
                SealedMarks.clearRetry(sealedDir(), e.getKey());
                android.util.Log.e("xr40", "sealed module ok in library but"
                        + " confirm mark write failed, keep group: "
                        + e.getKey());
                continue;
            }
            confirmed.add(e.getKey());
            SealedMarks.Pending p = pendingByBase.get(e.getKey());
            if (p != null) SealedMarks.clearPendingIf(sealedDir(), p.base, p.suffix);
            SealedMarks.clearRetry(sealedDir(), e.getKey());
            android.util.Log.i("xr40", "sealed module confirmed in library: "
                    + e.getKey() + " via " + r.optString("cipher_name", ""));
        }

        Set<String> unconfirmed = new LinkedHashSet<>();
        for (Map.Entry<String, List<String>> e : attempted.entrySet()) {
            if (confirmed.contains(e.getKey())) continue;
            unconfirmed.add(e.getKey());
            if (markFailed.contains(e.getKey())) continue; // 面板认了，不进冷却
            StringBuilder status = new StringBuilder();
            for (String cipher : e.getValue()) {
                if (!SealedMarks.recordUnconfirmed(sealedDir(), e.getKey(), cipher)) {
                    android.util.Log.w("xr40", "sealed retry mark write failed: "
                            + e.getKey() + " " + cipher);
                }
                JSONObject r = byCipher.get(cipher);
                if (status.length() > 0) status.append(", ");
                status.append(cipher).append('=')
                        .append(r == null ? "not-in-results"
                                : r.optString("status", "?"));
            }
            android.util.Log.w("xr40", "sealed module not confirmed, cooldown: "
                    + e.getKey() + " " + status);
        }

        for (File f : files) {
            SealedMarks.Pending p = pendingByFile.get(f.getName());
            if (p != null && !confirmed.contains(p.base)) {
                continue; // 合成组整组留队列，等钥匙/下个会话重合成顶掉
            }
            String fallbackBase = fallbackByFile.get(f.getName());
            if (fallbackBase != null && markFailed.contains(fallbackBase)) {
                continue; // 面板 ok 了但标记没写成，拷贝也留着下轮再来
            }
            f.delete();
        }
        return unconfirmed;
    }

    private static boolean isOk(JSONObject r) {
        return r != null && "ok".equals(r.optString("status", ""));
    }

    /**
     * 响应 JSON -> cipher_name 到逐组结果。results[] 为主，
     * missing_aead_key[] 补没进 results 的；同名重复时 ok 优先。
     * 解析不了（旧面板/响应截断）返回空表：公共模块一组都不算确认，
     * 合成组留着重试，宁可多传一轮也不假标成功。
     */
    private static Map<String, JSONObject> parseGroupResults(String body) {
        Map<String, JSONObject> out = new HashMap<>();
        if (body == null || body.isEmpty()) return out;
        try {
            JSONObject root = new JSONObject(body);
            for (String key : new String[]{"results", "missing_aead_key"}) {
                JSONArray arr = root.optJSONArray(key);
                if (arr == null) continue;
                for (int i = 0; i < arr.length(); i++) {
                    JSONObject r = arr.optJSONObject(i);
                    if (r == null) continue;
                    String cipher = r.optString("cipher_name", "");
                    if (cipher.isEmpty()) continue;
                    if (!out.containsKey(cipher)
                            || (isOk(r) && !isOk(out.get(cipher)))) {
                        out.put(cipher, r);
                    }
                }
            }
        } catch (Exception e) {
            android.util.Log.e("xr40", "upload response parse: "
                    + e.getClass().getSimpleName()
                    + " (sealed groups kept for retry)");
            return new HashMap<>();
        }
        return out;
    }

    /** 一次上传的结果：error 非空是失败原因，body 是 2xx 的响应原文。 */
    private static final class UploadReply {
        final String error;
        final String body;

        UploadReply(String error, String body) {
            this.error = error;
            this.body = body;
        }
    }

    /** 传一批；2xx 带回响应原文供逐组结算，失败带人话原因。 */
    private static UploadReply uploadChunk(String base, String source, List<File> chunk) {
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
                // 记名失败也不影响上传成败判定。响应原文还要带回去
                // 逐组结算公共模块（2xx 不等于每组都入库了）。
                String body = readBody(c);
                ScriptNames.recordFromUploadResponse(body);
                return new UploadReply(null, body);
            }
            drain(c);
            return new UploadReply("HTTP " + code, "");
        } catch (Exception e) {
            android.util.Log.e("xr40", "upload: " + e.getClass().getSimpleName() + ": " + e);
            String detail = e.getMessage();
            return new UploadReply(e.getClass().getSimpleName()
                    + (detail == null || detail.isEmpty() ? "" : "（" + detail + "）"), "");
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

    /** data 里的完整文件 rename 进 queue 新批 + 已有旧批，一起上传。
     *  manual 只影响兜底原件的冷却判断，收集本身手动自动一样。 */
    private static List<File> collectBatches(boolean manual) {
        List<File> batches = new ArrayList<>();
        File queue = Paths.queueDir();
        File[] old = queue.listFiles(f -> f.isDirectory() && f.getName().startsWith("batch-"));
        if (old != null) batches.addAll(Arrays.asList(old));
        File[] fs = Paths.dataDir().listFiles((d, n) -> isUploadable(n));
        // v2.0.70：共享模块 sealed 备份纳入上传兜底，.cipher+.json 拷贝
        // 进批，面板支持该格式拼 AAD；原件保留。
        // 2026-12-20 三条收紧：只有面板确认过（ok1 标记）的才不重拷，
        // 旧未确认标记已在上传前迁移掉；队列旧批里已经有这份拷贝时不
        // 再拷第二份（网络失败留批时旧版会同名传两份）；已有一组合成组
        // 在队列里等确认时也不拷原件，那组是更新会话的密文，原件这轮
        // 只会多挨一次 tag_no_hit，合成组残了原件自然接上。
        // 还有一条冷却：兜底组刚被面板拒过就先不重拷，判断跟合成组
        // 过滤共用 mayRetrySealed。在这里挡住而不是拷完再过滤，是
        // 免得冷却组在队列里留一份拷贝、之后每轮都得再扣一次。
        Set<String> queued = new HashSet<>();
        for (File batch : batches) {
            String[] names = batch.list();
            if (names != null) queued.addAll(Arrays.asList(names));
        }
        // 这轮会带出去的文件里有没有新钥匙：旧批里的加上 data 里
        // 马上要 rename 进来的，都算（为什么只要有就算新，见
        // mayRetrySealed）。钥匙 rename 真失败的极端情况，这轮会
        // 白试一次兜底组并重新记冷却，不丢东西。
        boolean hasNewAeadKey = false;
        for (String name : queued) {
            if (isAeadKey(name)) hasNewAeadKey = true;
        }
        if (fs != null) {
            for (File f : fs) {
                if (isAeadKey(f.getName())) hasNewAeadKey = true;
            }
        }
        List<File> sealedPairs = new ArrayList<>();
        File[] sealed = sealedDir().listFiles((d, n) -> n.endsWith(".cipher"));
        if (sealed != null) {
            for (File c : sealed) {
                String base = c.getName().substring(
                        0, c.getName().length() - ".cipher".length());
                File side = new File(sealedDir(), base + ".json");
                if (SealedMarks.isConfirmed(sealedDir(), base)
                        || !side.exists() || queued.contains(c.getName())) {
                    continue;
                }
                SealedMarks.Pending p = SealedMarks.readPending(sealedDir(), base);
                if (p != null && SealedMarks.groupFilesPresent(sealedDir(), p)) {
                    continue;
                }
                if (!mayRetrySealed(base, c.getName(), manual, hasNewAeadKey)) {
                    continue;
                }
                sealedPairs.add(c);
                sealedPairs.add(side);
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
