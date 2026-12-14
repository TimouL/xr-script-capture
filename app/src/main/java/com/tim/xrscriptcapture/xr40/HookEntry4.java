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
 * - executeSealed before 按线程武装组后缀、after 解除，native 同线程命中
 *   调 AeadKeySink.onAeadKey(key) 即与本组 cipher/iv/params 同后缀落盘。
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

    static void reportStateStatic() {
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
                        try {
                            long total = 0;
                            for (Object a : p.args) {
                                if (a instanceof byte[]) total += ((byte[]) a).length;
                                else if (a instanceof String) total += ((String) a).length() * 2L;
                            }
                            if (!enabled(total)) return;
                            long ts = System.currentTimeMillis();
                            int tid = Process.myTid();
                            long group = nextGroup();
                            String suffix = "_" + group + "_" + tid + "_" + ts;
                            AeadKeySink.arm(suffix);
                            List<String> strs = new ArrayList<>();
                            List<byte[]> blobs = new ArrayList<>();
                            long bytes = 0;
                            long cipherLen = -1;
                            long ivLen = -1;
                            for (Object a : p.args) {
                                if (a instanceof String) strs.add((String) a);
                                else if (a instanceof byte[]) blobs.add((byte[]) a);
                            }
                            // 签名审计（registerNatives 还原表+jadx）：executeSealed
                            // (J,I,5×String,[B,[B)，末两参依次 cipher、iv。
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
                        } catch (Throwable t) {
                            crashes.incrementAndGet();
                            XposedBridge.log("xr40 executeSealed: "
                                    + t.getClass().getSimpleName() + ": " + t);
                        }
                    }
                    @Override protected void afterHookedMethod(MethodHookParam p) {
                        AeadKeySink.disarm();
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
                            n = TaskTrigger.sendForce(ctx, TaskTrigger.allIds(tasks));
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
    static void saveAtomic(String name, byte[] data) throws Exception {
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
