package com.tim.xrscriptcapture.xr40;

import com.tim.xrscriptcapture.CaptureStore;
import de.robv.android.xposed.XposedBridge;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * aead_key 接入预留（线路2 native 抓取的唯一落点，2026-12-13 约定）。
 *
 * 背景：aead_key = AEAD 核心 0xf33d4 入口栈 [sp] 指针解引用的 32B
 * （reverse 仓库研究记录 §12 实证，TAG 76/130）；Java getEncKey 不是
 * 解密钥匙（插件抓 encKey 验签 0/14）。口径以研究记录为准，旧称弃用。
 * native 侧（同事实现）拿到 32B aead_key 后调本类，不要自创落盘格式：
 * 注意 [sp] 里是指针不是值：读 8B 指针再解引用 32B；trampoline 必须落在
 * 0xf33d4 序言 stp 之前，落在之后须改读 [x29,#0x60]。IV 的 x7 同为指针。
 *
 * - 同线程命中（executeSealed 执行中）：onAeadKey(key)
 *   HookEntry4 before-hook 已按线程武装当前组后缀，落盘
 *   aead_key_<group>_<tid>_<ts>.bin，与同组 cipher/iv/params 同后缀。
 * - 跨线程/异步命中：onAeadKey(key, suffix)，suffix 形如
 *   "_<group>_<tid>_<ts>"，必须与对应 cipher 组后缀逐字一致。
 * - 可选原始 AAD：onNativeAad(aad[, suffix]) 落 aad<suffix>.bin，
 *   与 params 重建 AAD 同进后端候选（非必需，params 重建已实证逐字节一致）。
 *
 * JNI 调用约定（native 侧照此找方法）：
 *   类 com/tim/xrscriptcapture/xr40/AeadKeySink
 *   onAeadKey ([B)Z / ([BLjava/lang/String;)Z
 *   onNativeAad ([B)Z / ([BLjava/lang/String;)Z
 * 返回 true=已落盘；false=被拒（长度不对/无武装组/守门关/写盘失败），
 * 原因写 Xposed log，绝不静默。钥匙内容永不写日志。
 */
public final class AeadKeySink {
    /** 已落盘 aead_key 组数（状态灯/计数口径，与 hits 分开）。 */
    public static final AtomicInteger aeadKeyHits = new AtomicInteger();
    public static final AtomicInteger nativeAadHits = new AtomicInteger();
    /** 当前线程武装的组后缀（HookEntry4 before 设、after 清）。 */
    private static final ThreadLocal<String> armedSuffix = new ThreadLocal<>();

    private AeadKeySink() { }

    static void arm(String suffix) { armedSuffix.set(suffix); }
    static void disarm() { armedSuffix.remove(); }
    static String armed() { return armedSuffix.get(); }

    public static boolean onAeadKey(byte[] key) {
        return onAeadKey(key, armedSuffix.get());
    }

    public static boolean onAeadKey(byte[] key, String suffix) {
        if (key == null || key.length != 32) {
            XposedBridge.log("xr40 aead_key rejected: len="
                    + (key == null ? -1 : key.length) + " (need 32)");
            return false;
        }
        return saveTagged("aead_key", key, suffix, aeadKeyHits);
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
            if (!HookEntry4.enabledForAeadKey(data.length)) {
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
