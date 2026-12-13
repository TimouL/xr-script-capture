package com.tim.xrscriptcapture.xr40;

import com.tim.xrscriptcapture.CaptureStore;
import de.robv.android.xposed.XposedBridge;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * scriptKey 接入预留（线路2 native 抓取的唯一落点，2026-12-13 约定）。
 *
 * 背景：scriptKey 只存 native 会话结构体，Java getEncKey 是同 HKDF 主密钥
 * 的兄弟分支 encKey，推不出 scriptKey（见 docs/KDF派生链-线路1结论）。
 * native 侧（同事实现）拿到 32B scriptKey 后调本类，不要自创落盘格式：
 *
 * - 同线程命中（executeSealed 执行中）：onScriptKey(key)
 *   HookEntry4 before-hook 已按线程武装当前组后缀，落盘
 *   aead_key_<group>_<tid>_<ts>.bin，与同组 cipher/iv/params 同后缀。
 * - 跨线程/异步命中：onScriptKey(key, suffix)，suffix 形如
 *   "_<group>_<tid>_<ts>"，必须与对应 cipher 组后缀逐字一致。
 * - 可选原始 AAD：onNativeAad(aad[, suffix]) 落 aad<suffix>.bin，
 *   与 params 重建 AAD 同进后端候选（非必需，params 重建已实证逐字节一致）。
 *
 * JNI 调用约定（native 侧照此找方法）：
 *   类 com/tim/xrscriptcapture/xr40/ScriptKeySink
 *   onScriptKey ([B)Z / ([BLjava/lang/String;)Z
 *   onNativeAad ([B)Z / ([BLjava/lang/String;)Z
 * 返回 true=已落盘；false=被拒（长度不对/无武装组/守门关/写盘失败），
 * 原因写 Xposed log，绝不静默。钥匙内容永不写日志。
 */
public final class ScriptKeySink {
    /** 已落盘 scriptKey 组数（状态灯/计数口径，与 hits 分开）。 */
    public static final AtomicInteger scriptKeyHits = new AtomicInteger();
    public static final AtomicInteger nativeAadHits = new AtomicInteger();
    /** 当前线程武装的组后缀（HookEntry4 before 设、after 清）。 */
    private static final ThreadLocal<String> armedSuffix = new ThreadLocal<>();

    private ScriptKeySink() { }

    static void arm(String suffix) { armedSuffix.set(suffix); }
    static void disarm() { armedSuffix.remove(); }
    static String armed() { return armedSuffix.get(); }

    public static boolean onScriptKey(byte[] key) {
        return onScriptKey(key, armedSuffix.get());
    }

    public static boolean onScriptKey(byte[] key, String suffix) {
        if (key == null || key.length != 32) {
            XposedBridge.log("xr40 scriptKey rejected: len="
                    + (key == null ? -1 : key.length) + " (need 32)");
            return false;
        }
        return saveTagged("aead_key", key, suffix, scriptKeyHits);
    }

    public static boolean onNativeAad(byte[] aad) {
        return onNativeAad(aad, armedSuffix.get());
    }

    public static boolean onNativeAad(byte[] aad, String suffix) {
        if (aad == null || aad.length == 0) {
            XposedBridge.log("xr40 nativeAad rejected: empty");
            return false;
        }
        return saveTagged("aad", aad, suffix, nativeAadHits);
    }

    private static boolean saveTagged(String tag, byte[] data, String suffix,
                                      AtomicInteger counter) {
        try {
            if (suffix == null || !suffix.matches("_\\d+_\\d+_\\d+")) {
                XposedBridge.log("xr40 " + tag + " rejected: no armed group suffix");
                return false;
            }
            if (!HookEntry4.enabledForScriptKey(data.length)) {
                XposedBridge.log("xr40 " + tag + " rejected: gate off/window/capacity");
                return false;
            }
            HookEntry4.saveAtomic(tag + suffix + ".bin", data);
            counter.incrementAndGet();
            CaptureStore.noteXr40Capture(tag + suffix, data.length);
            HookEntry4.reportStateStatic();
            Uploader.maybeUpload(HookEntry4.appContext());
            return true;
        } catch (Throwable t) {
            HookEntry4.crashes.incrementAndGet();
            XposedBridge.log("xr40 " + tag + " save failed: "
                    + t.getClass().getSimpleName() + ": " + t);
            return false;
        }
    }
}
