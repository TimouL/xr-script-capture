package com.tim.xrscriptcapture.xr40;

import com.tim.xrscriptcapture.CaptureStore;
import de.robv.android.xposed.XposedBridge;
import java.util.ArrayDeque;
import java.util.List;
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
    /**
     * 当前线程武装帧栈（HookEntry4 before 压、after 弹）。
     *
     * executeSealed 有 2 个重载（5/6 String），外层 Java 重载委托内层
     * native 重载时 before/after 嵌套触发。旧单槽 ThreadLocal 下：
     * 外层 arm 后缀A 建组A → 内层 arm 后缀B 覆盖建组B（同 cipher）→
     * native 只命中一次、钥匙落组B → 内层 after disarm 清空 →
     * 外层 after disarm 空转。结果每跑一次出两组、一组齐一组缺钥匙
     * 交替——这就是「executeSealed 两次只有一次 native 交付」的根因，
     * 不是 native 漏命中（native 回调无状态、每次进 0xf33d4 必交付）。
     *
     * 帧栈修法：每层压一帧；内层与外层 cipher/iv 同一 byte[] 引用
     * （委托传参）时外层帧标 superseded 不落盘，只保留内层 native 组
     * （5 String，params 可重建 AAD；外层 6 String 组 params 串数不对）。
     * 外层独立执行（无内层）时其组延迟到 after 落盘。真重入（不同
     * cipher）各建各组，内层 after 弹栈恢复外层后缀，不再误清。
     * 守门关/异常的 before 也压 inert 帧，保证 after 弹栈配平，
     * 不会把外层武装误弹掉（旧代码无条件 disarm 有此洞）。
     */
    static final class Frame {
        String suffix;              // 本组后缀，inert 帧为 null
        byte[] cipherRef;           // 委托判重：与外层同一引用
        byte[] ivRef;
        boolean superseded;         // 被内层委托组取代，外层不落盘
        boolean saved;              // cipher/iv/params 已落盘
        // 外层延迟落盘暂存（before 时拷贝，防 native 原地改 cipher）
        List<String> strs;
        List<byte[]> blobs;
    }

    private static final ThreadLocal<ArrayDeque<Frame>> armedStack =
            new ThreadLocal<>();

    private AeadKeySink() { }

    static Frame peekFrame() {
        ArrayDeque<Frame> s = armedStack.get();
        return s == null ? null : s.peek();
    }

    static int depth() {
        ArrayDeque<Frame> s = armedStack.get();
        return s == null ? 0 : s.size();
    }

    static void pushFrame(Frame f) {
        ArrayDeque<Frame> s = armedStack.get();
        if (s == null) {
            s = new ArrayDeque<>();
            armedStack.set(s);
        }
        s.push(f);
    }

    static Frame popFrame() {
        ArrayDeque<Frame> s = armedStack.get();
        if (s == null || s.isEmpty()) return null;
        Frame f = s.pop();
        if (s.isEmpty()) armedStack.remove();
        return f;
    }

    static String armed() {
        Frame f = peekFrame();
        return f == null ? null : f.suffix;
    }

    public static boolean onAeadKey(byte[] key) {
        return onAeadKey(key, armed());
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
        return onNativeAad(aad, armed());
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
