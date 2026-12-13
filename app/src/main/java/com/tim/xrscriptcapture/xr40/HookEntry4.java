package com.tim.xrscriptcapture.xr40;

import android.content.Context;
import android.os.Process;
import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;
import java.io.File;
import java.io.FileOutputStream;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * XR 4.0 插件（数据源）：只抓四件套落盘+上传，零业务判断。
 * 主/分身各装一份，来源由 user id 决定并随上传标记；只留总开关。
 * hook 点（审计表）：executeSealed 全重载（cipher/iv + 参数组）、
 * performSealedHandshake + kemHandshakeNative 全挂（encKey）。
 * AAD native 内拼、Java 层无原文：上传参数组供后端重建候选（未证实逐字节一致）。
 */
public class HookEntry4 implements IXposedHookLoadPackage {
    static final AtomicInteger hits = new AtomicInteger();
    static final AtomicInteger crashes = new AtomicInteger();
    private static volatile Context appCtx;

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
        } catch (Throwable t) {
            crashes.incrementAndGet();
            XposedBridge.log("xr40 install failed: " + t.getClass().getSimpleName() + ": " + t);
        }
    }

    private boolean enabled() { return Config.load().master && com.tim.xrscriptcapture.CaptureStore.isHookPointEnabled("xr40sealed"); }

    private void install(ClassLoader cl) {
        // 类名候选全挂再排除：QuickJSContext 可能在不同 dex
        for (String cls : new String[]{"com.whl.quickjs.wrapper.QuickJSContext"}) {
            try {
                Class<?> c = XposedHelpers.findClass(cls, cl);
                hookExecuteSealed(c);
                hookHandshake(c);
            } catch (Throwable t) {
                XposedBridge.log("xr40 class " + cls + ": " + t.getClass().getSimpleName());
            }
        }
    }

    private void hookExecuteSealed(Class<?> clazz) {
        for (Method m : clazz.getDeclaredMethods()) {
            if (!"executeSealed".equals(m.getName())) continue;
            XposedBridge.hookMethod(m, new XC_MethodHook() {
                @Override protected void beforeHookedMethod(MethodHookParam p) {
                    if (!enabled()) return;
                    try {
                        long ts = System.currentTimeMillis();
                        int tid = Process.myTid();
                        List<String> strs = new ArrayList<>();
                        for (Object a : p.args) {
                            if (a instanceof String) strs.add((String) a);
                            else if (a instanceof byte[]) {
                                byte[] b = (byte[]) a;
                                // iv=24B，其余为 cipher（审计表口径）
                                String tag = b.length == 24 ? "aead_iv" : "jfull_cipher";
                                save(tag + "_" + tid + "_" + ts + ".bin", b);
                            }
                        }
                        save(("params_" + tid + "_" + ts + ".txt"),
                                String.join("\n", strs).getBytes("UTF-8"));
                        hits.incrementAndGet();
                        Uploader.maybeUpload(appCtx);
                    } catch (Throwable t) {
                        crashes.incrementAndGet();
                        XposedBridge.log("xr40 executeSealed: "
                                + t.getClass().getSimpleName() + ": " + t);
                    }
                }
            });
        }
    }

    private void hookHandshake(Class<?> clazz) {
        XC_MethodHook hook = new XC_MethodHook() {
            @Override protected void afterHookedMethod(MethodHookParam p) {
                if (!enabled()) return;
                try {
                    Object r = p.getResult();
                    if (r == null) return;
                    Object k = XposedHelpers.callMethod(r, "getEncKey");
                    if (k instanceof byte[] && ((byte[]) k).length > 0) {
                        long ts = System.currentTimeMillis();
                        save("aead_key_" + Process.myTid() + "_" + ts + ".bin", (byte[]) k);
                        hits.incrementAndGet();
                        Uploader.maybeUpload(appCtx);
                    }
                } catch (Throwable t) {
                    crashes.incrementAndGet();
                    XposedBridge.log("xr40 handshake: " + t.getClass().getSimpleName() + ": " + t);
                }
            }
        };
        for (String name : new String[]{"performSealedHandshake", "kemHandshakeNative"}) {
            for (Method m : clazz.getDeclaredMethods()) {
                if (name.equals(m.getName())) XposedBridge.hookMethod(m, hook);
            }
        }
    }

    static File outDir() { return Paths.dataDir(); }

    private void save(String name, byte[] data) throws Exception {
        try (FileOutputStream o = new FileOutputStream(new File(outDir(), name))) {
            o.write(data);
        }
    }
}
