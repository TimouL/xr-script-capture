package com.tim.xrscriptcapture.xr40;

import de.robv.android.xposed.XposedBridge;

/**
 * native aead_key hook 的 Java 门面。
 *
 * 加载 libaeadhook.so，在支付宝进程内 hook
 * libquickjs-android-wrapper.so+0xf33d4（AEAD 核心入口），序言前读 [sp]
 * 指针、解引用 32B aead_key，native 回调 AeadKeySink.onAeadKey(key)。
 *
 * 由 HookEntry4 在 QuickJSContext 类加载卡点调用 install()；so 未加载时
 * 返回 false，由周期重试补装。幂等（native 侧有 installed 标志）。
 */
public final class NativeAeadHook {
    static {
        try {
            System.loadLibrary("aeadhook");
        } catch (Throwable t) {
            XposedBridge.log("xr40 NativeAeadHook loadLibrary failed: " + t);
        }
    }

    private NativeAeadHook() { }

    /** 安装 native hook；sinkCls 传 AeadKeySink.class 供 JNI 缓存方法ID。
     *  返回 true=已安装（或此前已安装），false=失败（so 未加载/漂移/权限）。 */
    public static boolean install(Class<?> sinkCls) {
        if (isInstalled()) return true;
        try {
            int rc = nativeInstall(sinkCls);
            if (rc == 0) {
                XposedBridge.log("xr40 native aead_key hook installed");
                return true;
            }
            XposedBridge.log("xr40 native aead_key hook install failed rc=" + rc);
            return false;
        } catch (Throwable t) {
            XposedBridge.log("xr40 NativeAeadHook.install: " + t);
            return false;
        }
    }

    public static boolean isInstalled() {
        try { return nativeIsInstalled(); } catch (Throwable t) { return false; }
    }

    /** 对照 dump 开关（验收反向印证 +0x18 == 栈参，验收后删）。 */
    public static void enableCompare(boolean on) {
        try { nativeEnableCompare(on); } catch (Throwable ignored) { }
    }

    private static native int  nativeInstall(Class<?> sinkCls);
    private static native boolean nativeIsInstalled();
    private static native void nativeEnableCompare(boolean on);
}
