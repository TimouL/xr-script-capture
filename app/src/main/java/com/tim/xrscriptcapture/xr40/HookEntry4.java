package com.tim.xrscriptcapture.xr40;

import android.content.Context;
import android.os.Process;
import com.tim.xrscriptcapture.CaptureStore;
import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;
import java.io.File;
import java.io.FileOutputStream;
import java.lang.reflect.Method;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * XR 4.0 四件套抓取：executeSealed 全重载（cipher/iv + 参数组 params）、
 * performSealedHandshake + kemHandshakeNative 全挂（encKey）。
 * v2.0.46 自审修复：
 * - 安装不再只靠 Application.onCreate 一次：HookEntry 类加载卡点见到
 *   QuickJSContext 时补装，scheduleRetry 也周期重试；按方法签名去重，
 *   重复补装不会重复挂。
 * - 守门：4.0 总开关 AND xr40sealed 点 AND 手动暂停/定时窗口 AND 容量上限。
 * - 成组落盘：同一次 executeSealed 的 cipher/iv/params 共用 groupId
 *   （文件名 <tag>_<seq>_<tid>_<ts>，后端 parse_name 取末两段 tid/ts 不变），
 *   tmp 写完 rename，上传只看完整文件；params 随组一起上传。
 * - 握手双挂去重：同一 encKey 2 秒内只存一次（perform 与 native 双触发）。
 *   encKey 已证伪不是解密钥匙（验签 0/14），落盘改名 enckey_ 不进验签候选；
 *   真钥匙 aead_key（0xf33d4 入口栈指针解引用 32B，研究记录 §12）
 *   只在 native，接入落点见 AeadKeySink（线路2）。
 * - executeSealed before 按线程压武装帧、after 弹帧，native 同线程命中
 *   调 AeadKeySink.onAeadKey(key) 即与本组 cipher/iv/params 同后缀落盘。
 *   2 重载委托嵌套时只建内层 native 组（外层延迟落盘、被取代则不落），
 *   修一组齐一组缺钥匙交替（根因见 AeadKeySink 帧栈注释）。
 * AAD 由 params 重建（21:41 同轮实证与 native 原文逐字节一致）。
 */
public class HookEntry4 implements IXposedHookLoadPackage {
    static final AtomicInteger hits = new AtomicInteger();
    static final AtomicInteger crashes = new AtomicInteger();
    private static volatile Context appCtx;
    private static final AtomicInteger seq = new AtomicInteger();
    /** group 号带进程启动时间戳（秒）前缀，跨重启不碰撞（C1）；
     *  后端以 tid+ts 配组为准、group 仅优先提示。 */
    private static final long GROUP_BASE = System.currentTimeMillis() / 1000L * 100000L;
    private static long nextGroup() { return GROUP_BASE + seq.incrementAndGet(); }
    /** 已挂方法签名（类名+方法名+参数类型），补装去重。 */
    private static final Set<String> hookedMethods = new HashSet<>();
    private static volatile boolean installedExecute;
    private static volatile boolean installedHandshake;
    private static volatile boolean installedNative;
    /** encKey md5 → 上次落盘时间，握手双触发去重。 */
    private static final ConcurrentHashMap<String, Long> recentKeys =
            new ConcurrentHashMap<>();

    /** 4.0 并入主线：由原 HookEntry.handleLoadPackage 调用，不另起 xposed_init。 */
    public static void installFrom(XC_LoadPackage.LoadPackageParam lp) {
        new HookEntry4().handleLoadPackage(lp);
    }

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lp) {
        if (!"com.eg.android.AlipayGphone".equals(lp.packageName)) return;
        try {
            XposedHelpers.findAndHookMethod("android.app.Application", lp.classLoader,
                    "onCreate", new XC_MethodHook() {
                        @Override protected void afterHookedMethod(MethodHookParam p) {
                            appCtx = (Context) p.thisObject;
                            install(lp.classLoader);
                        }
                    });
            // onCreate 可能已过/类已加载：立刻也试一次，失败由卡点与重试补装
            install(lp.classLoader);
        } catch (Throwable t) {
            crashes.incrementAndGet();
            XposedBridge.log("xr40 install failed: " + t.getClass().getSimpleName() + ": " + t);
            reportState();
        }
    }

    /** HookEntry 类加载卡点见到 QuickJSContext 时调用（v2.0.46）。 */
    public static void onQuickJsClass(Class<?> clazz) {
        try {
            new HookEntry4().installOnClass(clazz);
        } catch (Throwable t) {
            XposedBridge.log("xr40 onQuickJsClass: " + t.getClass().getSimpleName());
        }
    }

    /** HookEntry.scheduleRetry 周期调用（v2.0.46），装上后自动停。 */
    public static void retryInstall(ClassLoader cl) {
        if ((isInstalled() && installedNative) || cl == null) return;
        // native 补装不依赖 QuickJSContext 类解析：初装时 so 常未进 maps，
        // 重试的 cl 又解析不到 XR 的类，必须独立重试 native，否则永远装不上。
        if (!installedNative) {
            try {
                installedNative = NativeAeadHook.install(AeadKeySink.class);
                if (installedNative) reportStateStatic();
            } catch (Throwable ignored) {
            }
        }
        if (isInstalled()) return;
        try {
            new HookEntry4().install(cl);
        } catch (Throwable ignored) {
        }
    }

    public static boolean isInstalled() {
        return installedExecute && installedHandshake;
    }

    private boolean enabled(long needBytes) {
        return enabledForAeadKey(needBytes);
    }

    /** AeadKeySink 共用同一守门：总开关 AND xr40sealed AND 窗口 AND 容量。 */
    static boolean enabledForAeadKey(long needBytes) {
        return Config.load().master
                && CaptureStore.isHookPointEnabled("xr40sealed")
                && CaptureStore.isWithinWindow()
                && CaptureStore.hasCapacityForXr40(needBytes);
    }

    static android.content.Context appContext() { return appCtx; }

    private void reportState() { reportStateStatic(); }

    /** data 目录里已落盘的 aead_key 组数（v2.0.53）。hook_status.json
     * 各进程整文件覆盖，只看本进程计数会让子进程的黄灯盖掉主进程绿灯；
     * 落盘文件是跨进程共享事实，有即绿，任一进程上报都不降级。 */
    private static int aeadKeyOnDisk() {
        try {
            String[] names = Paths.dataDir().list((dir, name) ->
                    name.startsWith("aead_key_") && name.endsWith(".bin"));
            return names == null ? 0 : names.length;
        } catch (Throwable ignored) {
            return 0;
        }
    }

    /** 状态上报的合并标记：已有线程在跑时只置 again，不再起新线程。 */
    private static final java.util.concurrent.atomic.AtomicBoolean reportRunning =
            new java.util.concurrent.atomic.AtomicBoolean();
    private static final java.util.concurrent.atomic.AtomicBoolean reportAgain =
            new java.util.concurrent.atomic.AtomicBoolean();

    /** 上报四件套点状态（2026-12-20 审计：改后台合并执行）。旧版在调用
     * 线程上 Config.load() 读文件 + aeadKeyOnDisk() 列整个 data 目录，
     * 而它常在 HookEntry 的类加载锁里被调（onQuickJsClass → installOnClass
     * → reportState），磁盘一慢全进程类加载都堵着；executeSealed 每抓
     * 一组也调一次，同样不该在 XR 的执行线程上列目录。现在调用方只置
     * 标记就返回，daemon 线程读最新状态上报；跑期间又来的请求合并成
     * 再跑一遍，不丢最后一次状态，也不起一堆线程。先置 again 再抢
     * running，线程收尾时复查 again，两头都堵住丢请求的缝。 */
    static void reportStateStatic() {
        reportAgain.set(true);
        if (!reportRunning.compareAndSet(false, true)) {
            return;
        }
        Thread t = new Thread(new Runnable() {
            @Override public void run() {
                try {
                    while (reportAgain.getAndSet(false)) {
                        reportStateNow();
                    }
                } finally {
                    reportRunning.set(false);
                    if (reportAgain.get()) {
                        reportStateStatic();
                    }
                }
            }
        }, "xr40-report-state");
        t.setDaemon(true);
        t.start();
    }

    private static void reportStateNow() {
        try {
            boolean on = Config.load().master
                    && CaptureStore.isHookPointEnabled("xr40sealed");
            int onDisk = on ? aeadKeyOnDisk() : 0;
            if (!on) {
                CaptureStore.setHookPointState("xr40sealed",
                        CaptureStore.HOOK_STATE_BLACK,
                        "disabled (4.0 master or xr40sealed off)");
            } else if (onDisk > 0
                    || (isInstalled() && AeadKeySink.aeadKeyHits.get() > 0)) {
                CaptureStore.setHookPointState("xr40sealed",
                        CaptureStore.HOOK_STATE_GREEN,
                        "hooked executeSealed+handshake+aead_key, hits=" + hits.get()
                                + " aeadKeyHits=" + AeadKeySink.aeadKeyHits.get()
                                // data 目录上传后即清，这个数是待上传钥匙文件数，
                                // 不是累计抓到的会话钥匙数，别按累计读。
                                + " aeadKeyPendingFiles=" + onDisk
                                + " installed=" + isInstalled());
            } else if (isInstalled()) {
                // Java 侧已挂但 aead_key 未接入/未命中：不假绿（线路2 待接入）
                CaptureStore.setHookPointState("xr40sealed",
                        CaptureStore.HOOK_STATE_YELLOW,
                        "hooked executeSealed+handshake, awaiting aead_key (native), hits="
                                + hits.get() + " aeadKeyHits=0");
            } else {
                CaptureStore.setHookPointState("xr40sealed",
                        CaptureStore.HOOK_STATE_YELLOW,
                        "install pending/retrying (execute=" + installedExecute
                                + " handshake=" + installedHandshake + ")");
            }
        } catch (Throwable ignored) {
        }
    }

    private synchronized void install(ClassLoader cl) {
        if (isInstalled() && installedNative) return;
        try {
            Class<?> c = XposedHelpers.findClass(
                    "com.whl.quickjs.wrapper.QuickJSContext", cl);
            installOnClass(c);
        } catch (Throwable t) {
            XposedBridge.log("xr40 class not ready: " + t.getClass().getSimpleName());
            reportState();
        }
    }

    private synchronized void installOnClass(Class<?> clazz) {
        hookExecuteSealed(clazz);
        hookHandshake(clazz);
        // native aead_key hook：QuickJSContext 加载卡点装 0xf33d4 hook，
        // 命中经 AeadKeySink.onAeadKey 交付；so 未加载时失败由 retryInstall 补装。
        try {
            installedNative = NativeAeadHook.install(AeadKeySink.class);
        } catch (Throwable t) {
            XposedBridge.log("xr40 native install: " + t.getClass().getSimpleName());
        }
        reportState();
    }

    private static boolean markHooked(Method m) {
        StringBuilder sb = new StringBuilder(m.getDeclaringClass().getName());
        sb.append('#').append(m.getName());
        for (Class<?> t : m.getParameterTypes()) sb.append('/').append(t.getName());
        synchronized (hookedMethods) {
            return hookedMethods.add(sb.toString());
        }
    }

    private void hookExecuteSealed(Class<?> clazz) {
        int n = 0;
        for (Method m : clazz.getDeclaredMethods()) {
            if (!"executeSealed".equals(m.getName())) continue;
            if (!markHooked(m)) { n++; continue; }
            try {
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override protected void beforeHookedMethod(MethodHookParam p) {
                        // 先压帧再决策：守门关/异常也压 inert 帧，after 弹栈
                        // 恒配平，不误弹外层武装（旧单槽 disarm 有此洞）。
                        AeadKeySink.Frame outer = AeadKeySink.peekFrame();
                        int depth = AeadKeySink.depth();
                        AeadKeySink.Frame frame = new AeadKeySink.Frame();
                        AeadKeySink.pushFrame(frame);
                        try {
                            List<String> strs = new ArrayList<>();
                            List<byte[]> blobs = new ArrayList<>();
                            long total = 0;
                            for (Object a : p.args) {
                                if (a instanceof String) {
                                    strs.add((String) a);
                                    total += ((String) a).length() * 2L;
                                } else if (a instanceof byte[]) {
                                    blobs.add((byte[]) a);
                                    total += ((byte[]) a).length;
                                }
                            }
                            if (blobs.size() == 2) {
                                frame.cipherRef = blobs.get(0);
                                frame.ivRef = blobs.get(1);
                            }
                            if (!enabled(total)) {
                                XposedBridge.log("xr40 executeSealed inert depth=" + depth
                                        + " strs=" + strs.size() + " gate off pid="
                                        + Process.myPid() + " tid=" + Process.myTid());
                                return;
                            }
                            long ts = System.currentTimeMillis();
                            int tid = Process.myTid();
                            frame.suffix = "_" + nextGroup() + "_" + tid + "_" + ts;
                            frame.strs = strs;
                            // 拷贝暂存：外层组延迟到 after 落盘，防 native
                            // 执行期原地改 cipher byte[]。
                            frame.blobs = new ArrayList<>();
                            for (byte[] b : blobs) frame.blobs.add(b.clone());
                            // 委托判重：内层与外层 cipher/iv 同一引用 =
                            // 外层 Java 重载委托内层 native 重载，同一次
                            // 执行只建内层组（5 String），外层组不落盘。
                            // 旧单槽 arm 下两组都建、钥匙只落内层组，
                            // 即一组齐一组缺交替的根因（见 AeadKeySink）。
                            boolean delegation = outer != null
                                    && outer.suffix != null && !outer.superseded
                                    && frame.cipherRef != null
                                    && outer.cipherRef == frame.cipherRef
                                    && outer.ivRef == frame.ivRef;
                            XposedBridge.log("xr40 executeSealed depth=" + depth
                                    + " strs=" + strs.size() + " blobs=" + blobs.size()
                                    + " delegation=" + delegation
                                    + " suffix=" + frame.suffix
                                    + " pid=" + Process.myPid() + " tid=" + tid);
                            if (depth > 0) {
                                // 内层（委托的 native 组或真重入）立即落盘；
                                // 落盘成功后才取代外层，失败外层仍兜底。
                                saveGroup(frame);
                                frame.saved = true;
                                if (delegation) outer.superseded = true;
                            }
                            // depth==0 外层组延迟到 after 落盘：若期间内层
                            // 委托组取代之，外层不落盘，只出一组。
                        } catch (Throwable t) {
                            crashes.incrementAndGet();
                            XposedBridge.log("xr40 executeSealed: "
                                    + t.getClass().getSimpleName() + ": " + t);
                        }
                    }
                    @Override protected void afterHookedMethod(MethodHookParam p) {
                        AeadKeySink.Frame frame = AeadKeySink.popFrame();
                        if (frame == null || frame.suffix == null
                                || frame.saved || frame.superseded
                                || frame.strs == null || frame.blobs == null) return;
                        try {
                            saveGroup(frame);
                            frame.saved = true;
                        } catch (Throwable t) {
                            crashes.incrementAndGet();
                            XposedBridge.log("xr40 executeSealed after save: "
                                    + t.getClass().getSimpleName() + ": " + t);
                        }
                    }
                });
                n++;
            } catch (Throwable t) {
                XposedBridge.log("xr40 hook executeSealed failed: "
                        + t.getClass().getSimpleName());
            }
        }
        if (n > 0) installedExecute = true;
    }

    /** 落一组 cipher/iv/params 并记账（内层 before 或外层 after 调用）。 */
    private void saveGroup(AeadKeySink.Frame frame) throws Exception {
        String suffix = frame.suffix;
        List<String> strs = frame.strs;
        List<byte[]> blobs = frame.blobs;
        long bytes = 0;
        long cipherLen = -1;
        long ivLen = -1;
        // 签名审计（registerNatives 还原表+jadx）：executeSealed
        // (J,I,5xString,[B,[B)，末两参依次 cipher、iv。
        // 按位置取，不按长度猜（C2）；形状不符才回退长度并记日志。
        if (blobs.size() == 2) {
            save("jfull_cipher" + suffix + ".bin", blobs.get(0));
            save("aead_iv" + suffix + ".bin", blobs.get(1));
            cipherLen = blobs.get(0).length;
            ivLen = blobs.get(1).length;
            bytes += blobs.get(0).length + blobs.get(1).length;
            if (blobs.get(1).length != 24) {
                XposedBridge.log("xr40 iv len=" + blobs.get(1).length
                        + " (expect 24, kept by position)");
            }
        } else {
            XposedBridge.log("xr40 executeSealed byte[] count="
                    + blobs.size() + " (expect 2, fallback by length)");
            int cipherIdx = 0;
            int ivIdx = 0;
            for (byte[] b : blobs) {
                String tag = b.length == 24
                        ? "aead_iv" + (ivIdx++ == 0 ? "" : String.valueOf(ivIdx))
                        : "jfull_cipher" + (cipherIdx++ == 0 ? "" : String.valueOf(cipherIdx));
                save(tag + suffix + ".bin", b);
                bytes += b.length;
            }
        }
        if (strs.size() != 5) {
            XposedBridge.log("xr40 params strings=" + strs.size()
                    + " (expect 5 for AAD rebuild)");
        }
        byte[] params = String.join("\n", strs).getBytes("UTF-8");
        save("params" + suffix + ".txt", params);
        bytes += params.length;
        hits.incrementAndGet();
        // v2.0.60：组记录带每件大小，主界面聚合行逐件显示。
        CaptureStore.noteXr40Capture("group" + suffix
                + " cipher=" + cipherLen + " iv=" + ivLen
                + " params=" + params.length, bytes);
        reportState();
        Uploader.maybeUpload(appCtx);
    }

    private void hookHandshake(Class<?> clazz) {
        XC_MethodHook hook = new XC_MethodHook() {
            @Override protected void afterHookedMethod(MethodHookParam p) {
                try {
                    Object r = p.getResult();
                    if (r == null) return;
                    Object k = XposedHelpers.callMethod(r, "getEncKey");
                    if (!(k instanceof byte[]) || ((byte[]) k).length == 0) return;
                    byte[] key = (byte[]) k;
                    if (!enabled(key.length)) return;
                    // performSealedHandshake 内部调 kemHandshakeNative，双挂会双触发：
                    // 同一钥匙 2 秒内只存一次；之后的新会话照常存（后端按时间配组）。
                    String hash = md5Hex(key);
                    long now = System.currentTimeMillis();
                    Long last = recentKeys.put(hash, now);
                    if (last != null && now - last < 2000) return;
                    if (recentKeys.size() > 64) {
                        for (java.util.Map.Entry<String, Long> e : recentKeys.entrySet()) {
                            if (now - e.getValue() > 60000) recentKeys.remove(e.getKey());
                        }
                    }
                    long group = nextGroup();
                    save("enckey_" + hash.substring(0, 8) + "_" + group + "_"
                            + Process.myTid() + "_" + now + ".bin", key);
                    hits.incrementAndGet();
                    CaptureStore.noteXr40Capture("key_" + hash.substring(0, 8), key.length);
                    reportState();
                    Uploader.maybeUpload(appCtx);
                    maybeAutoTriggerAfterHandshake();
                } catch (Throwable t) {
                    crashes.incrementAndGet();
                    XposedBridge.log("xr40 handshake: " + t.getClass().getSimpleName() + ": " + t);
                }
            }
        };
        int n = 0;
        for (String name : new String[]{"performSealedHandshake", "kemHandshakeNative"}) {
            for (Method m : clazz.getDeclaredMethods()) {
                if (!name.equals(m.getName())) continue;
                if (!markHooked(m)) { n++; continue; }
                try {
                    XposedBridge.hookMethod(m, hook);
                    n++;
                } catch (Throwable t) {
                    XposedBridge.log("xr40 hook " + name + " failed: "
                            + t.getClass().getSimpleName());
                }
            }
        }
        if (n > 0) installedHandshake = true;
    }

    /** 握手后自动触发一轮（v2.0.57，开关默认关）：新会话握手后延迟 20 秒
     *  强制触发全部 script 任务，每进程只跑一次（防双挂/重握手重复触发）；
     *  只在支付宝主进程发，子进程不重复。 */
    private static final java.util.concurrent.atomic.AtomicBoolean autoTriggered =
            new java.util.concurrent.atomic.AtomicBoolean();

    private static void maybeAutoTriggerAfterHandshake() {
        try {
            Config cfg = Config.load();
            if (!cfg.master || !cfg.autoTriggerAfterHandshake) return;
            if (appCtx == null) return;
            String proc = android.app.Application.getProcessName();
            if (!TaskTrigger.ALIPAY_PACKAGE.equals(proc)) return;
            if (!autoTriggered.compareAndSet(false, true)) return;
            final Context ctx = appCtx;
            new Thread(new Runnable() {
                @Override public void run() {
                    try {
                        Thread.sleep(20000);
                        // 完善项12：握手后 XR 本地库可能还没写好任务清单，
                        // 空清单重试几轮，别一次 0 就把本进程机会用掉。
                        int n = 0;
                        for (int attempt = 1; attempt <= 4 && n == 0; attempt++) {
                            java.util.List<TaskTrigger.Task> tasks =
                                    TaskTrigger.loadTasks(ctx);
                            n = TaskTrigger.sendForce(ctx, TaskTrigger.allIds(tasks),
                                    TriggerLog.KIND_HANDSHAKE_AUTO);
                            if (n == 0 && attempt < 4) Thread.sleep(15000);
                        }
                        XposedBridge.log("xr40 auto trigger after handshake, tasks=" + n);
                        if (n == 0) autoTriggered.set(false); // 下次握手再试
                    } catch (Throwable t) {
                        XposedBridge.log("xr40 auto trigger: "
                                + t.getClass().getSimpleName() + ": " + t);
                    }
                }
            }, "xr40-auto-trigger").start();
        } catch (Throwable ignored) {
        }
    }

    static File outDir() { return Paths.dataDir(); }

    private void save(String name, byte[] data) throws Exception {
        saveAtomic(name, data);
    }

    /** tmp 写完 rename：上传方永远只看到完整文件。AeadKeySink 共用。 */
    public static void saveAtomic(String name, byte[] data) throws Exception {
        File dir = outDir();
        File tmp = new File(dir, name + ".tmp-" + Process.myPid()
                + "-" + Thread.currentThread().getId());
        try (FileOutputStream o = new FileOutputStream(tmp)) {
            o.write(data);
            o.flush();
            try { o.getFD().sync(); } catch (Exception ignored) { }
        }
        if (!tmp.renameTo(new File(dir, name))) {
            tmp.delete();
            throw new java.io.IOException("rename failed: " + name);
        }
    }

    private static String md5Hex(byte[] data) throws Exception {
        byte[] h = MessageDigest.getInstance("MD5").digest(data);
        StringBuilder sb = new StringBuilder(32);
        for (byte b : h) sb.append(String.format(Locale.US, "%02x", b & 0xff));
        return sb.toString();
    }
}
