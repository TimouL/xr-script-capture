package com.tim.xrscriptcapture.xr40;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 公共模块（sealed 共享模块）入库状态：.pending、.emitted 与 .retry
 * 三种文件，都放在 sealed/ 里，跟 <base>.cipher/.json 同名。
 *
 * 2026-12-20 修四个公共模块进不了 Web 库。旧版只有 .emitted 一种标记，
 * 而且两条路都在面板确认之前就写它：上传兜底收到 HTTP 2xx 就写写死的
 * "sealed-upload"，live 合成写完三件套就写组后缀。面板逐组其实回了
 * tag_no_hit（旧会话密文配不上新会话钥匙），标记一写，兜底不再重传、
 * saveSealedCipher 也直接返回不再 live 重合成，两条路一起断死。
 *
 * 现在状态分开，时序写死：
 * - <base>.pending：合成组已落盘、还没确认入库。内容记组后缀和会话
 *   标识的 md5（不存会话标识原文），上传靠它把响应里逐组的
 *   cipher_name（jfull_cipher<后缀>.bin）对回是哪个模块。合成时
 *   先写 .pending 再写三件套，中途被上传撞上也能对上号、能保留重试。
 * - <base>.emitted：只在面板逐组回 status=ok 之后才写，内容以
 *   "ok1" 开头，带确认的那组 cipher_name、脚本名、脚本 md5 和时间。
 *   只有 ok1 开头的标记算「真入库」；其余任何内容都不算、不挡重试。
 *
 * 旧标记迁移（migrateOne/migrateAll，代码里做，不用手动删手机文件）：
 * - 内容正好是旧写死串 "sealed-upload"：没确认过任何事，直接删。
 * - 内容是旧合成写的组后缀（_数字_数字_数字）：同样没确认过入库，
 *   但后缀还能把磁盘上可能还躺着的那组合成文件对回模块，所以先
 *   转成 .pending（会话 md5 从 params 文件第一行算，文件不在了就
 *   留空）再删旧标记，不白丢映射。
 * - ok1 开头：真成功标记，永不动。认不出的内容也不删（不知道谁写的，
 *   宁可留着），只是不算确认、不挡重试，成功时会被 ok1 覆盖。
 * 迁移幂等：删掉/转完的标记下次扫描不存在，.pending 已存在就不
 * 覆盖；重复跑结果一样。上传前全量扫一次，live 触发时扫自己那一个。
 *
 * 重合成防刷的规则在 CaptureStore.saveSealedCipher 里判，这里只管
 * 状态读写：同会话已有完整的 .pending 组就不重合成，失败的那组文件
 * 留在上传队列里等钥匙到了自然重试；换了会话才合成新组顶掉旧
 * .pending（旧组文件不删，失去映射后按普通组传一次就清掉）。
 *
 * 重试冷却（<base>.retry）：没被面板确认的那组上次什么时候试过。合成组失败留
 *   旧批、兜底组下轮重拷，没冷却的话每次触发上传（普通任务组、握手
 *   enckey 都触发）都会把同一组原样重传，面板失败目录上限 200 很快
 *   被刷满。文件里按组记 cipher_name + 尝试时间，同一个 cipher_name
 *   六小时内不再自动试；手动上传、本批带了新 aead_key、换了新会话的
 *   组（cipher_name 变了）、冷却到期，这四种情况才再试，判断在
 *   Uploader 里，这里只管读写。确认入库后清掉。
 *
 * 本类不碰 Android API，目录全靠 sealed/ 相对位置推（XR40Capture 与
 * XRScriptCapture 同级），方便拿临时目录跑逻辑测试。
 */
public class SealedMarks {

    /** 真成功标记的开头。换格式时升版本号，旧 ok1 仍须认。 */
    static final String OK_PREFIX = "ok1\n";
    /** 旧上传兜底写死的未确认标记内容。 */
    static final String LEGACY_UPLOAD = "sealed-upload";
    /** 同一组没确认后，自动上传隔多久才准再试（绕过条件见 Uploader）。 */
    static final long RETRY_COOLDOWN_MS = 6L * 60 * 60 * 1000;
    /** .retry 最多留几组：到期条目写的时候顺手清，这个上限只是兜底，
     *  免得会话换得勤时文件涨过 readSmall 的 4KB 上限、整份读不出来。 */
    private static final int RETRY_MAX_ENTRIES = 16;

    private static final Object LOCK = new Object();

    /** 一组合成待确认的映射：哪个模块、组后缀、哪个会话合成的。 */
    public static final class Pending {
        public final String base;
        public final String suffix;
        /** 会话标识的 md5；旧标记转过来又找不到 params 时为空串。 */
        public final String sessionHash;

        Pending(String base, String suffix, String sessionHash) {
            this.base = base;
            this.suffix = suffix;
            this.sessionHash = sessionHash == null ? "" : sessionHash;
        }

        /** 这组在上传响应里的 cipher_name（面板逐组回的就是这个名）。 */
        public String cipherName() {
            return "jfull_cipher" + suffix + ".bin";
        }

        /** 合成的三件套文件名。 */
        public String[] fileNames() {
            return new String[]{cipherName(),
                    "aead_iv" + suffix + ".bin",
                    "params" + suffix + ".txt"};
        }
    }

    // ---- 确认标记 -----------------------------------------------------

    /** 只有 ok1 开头的 .emitted 算面板确认入库过。 */
    public static boolean isConfirmed(File sealedDir, String base) {
        String content = readSmall(new File(sealedDir, base + ".emitted"));
        return content != null && content.startsWith(OK_PREFIX);
    }

    /**
     * 面板逐组 ok 之后写真成功标记。cipherName 是被确认的那一组在
     * 响应里的 cipher_name（合成组是 jfull_cipher*.bin，兜底组是
     * <base>.cipher），name/md5 是面板入库后的脚本名和脚本 md5。
     * 返回写成没有：调用方只有拿到 true 才能清 .pending、删组文件。
     * 写失败还照删的话，模块会落到「没标记、没映射、没组文件」，只剩
     * 兜底原件下轮重拷，合成组那条路白白断掉。
     */
    public static boolean writeConfirmed(File sealedDir, String base,
                                         String cipherName, String name,
                                         String md5) {
        synchronized (LOCK) {
            String content = OK_PREFIX
                    + "cipher=" + oneLine(cipherName) + "\n"
                    + "name=" + oneLine(name) + "\n"
                    + "md5=" + oneLine(md5) + "\n"
                    + "at=" + System.currentTimeMillis() + "\n";
            return writeAtomic(new File(sealedDir, base + ".emitted"), content);
        }
    }

    // ---- 待确认映射 ---------------------------------------------------

    /** 写/顶掉 .pending。合成三件套之前先调这个，失败就别合成。 */
    public static boolean writePending(File sealedDir, String base,
                                       String suffix, String sessionHash) {
        synchronized (LOCK) {
            String content = "pending1\n"
                    + "suffix=" + oneLine(suffix) + "\n"
                    + "session=" + oneLine(sessionHash) + "\n"
                    + "at=" + System.currentTimeMillis() + "\n";
            return writeAtomic(new File(sealedDir, base + ".pending"), content);
        }
    }

    public static Pending readPending(File sealedDir, String base) {
        String content = readSmall(new File(sealedDir, base + ".pending"));
        if (content == null) return null;
        String suffix = field(content, "suffix");
        if (suffix == null || !suffix.matches("_\\d+_\\d+_\\d+")) return null;
        String session = field(content, "session");
        return new Pending(base, suffix, session == null ? "" : session);
    }

    /** sealed/ 里全部待确认映射（上传前快照一份对响应）。 */
    public static List<Pending> pendingAll(File sealedDir) {
        List<Pending> out = new ArrayList<>();
        File[] fs = sealedDir.listFiles((d, n) -> n.endsWith(".pending"));
        if (fs == null) return out;
        for (File f : fs) {
            String base = f.getName().substring(
                    0, f.getName().length() - ".pending".length());
            Pending p = readPending(sealedDir, base);
            if (p != null) out.add(p);
        }
        return out;
    }

    /**
     * 确认入库后清 .pending，但只清后缀对得上的那一个：上传途中
     * 又触发了新会话重合成时，.pending 已经指向新组，不能误删。
     */
    public static void clearPendingIf(File sealedDir, String base, String suffix) {
        synchronized (LOCK) {
            Pending p = readPending(sealedDir, base);
            if (p != null && p.suffix.equals(suffix)) {
                new File(sealedDir, base + ".pending").delete();
            }
        }
    }

    /**
     * 这组合成的三件套还齐不齐（data/ 或某个 queue/batch-* 里都算）。
     * 合成中途崩了、或旧版本把失败组文件删了，这里就报不齐，
     * 同会话也允许重合成，不会守着一份残组永远等。
     */
    public static boolean groupFilesPresent(File sealedDir, Pending p) {
        for (String name : p.fileNames()) {
            if (findCaptureFile(sealedDir, name) == null) return false;
        }
        return true;
    }

    /** 在 XR40Capture/data 和 queue/batch-* 里找一个文件名。 */
    static File findCaptureFile(File sealedDir, String name) {
        File capture = captureBase(sealedDir);
        if (capture == null) return null;
        File inData = new File(new File(capture, "data"), name);
        if (inData.isFile()) return inData;
        File[] batches = new File(capture, "queue").listFiles(
                f -> f.isDirectory() && f.getName().startsWith("batch-"));
        if (batches != null) {
            for (File batch : batches) {
                File f = new File(batch, name);
                if (f.isFile()) return f;
            }
        }
        return null;
    }

    /** sealed/ 的同级 XR40Capture（两边都在 com.eg... 目录下）。 */
    private static File captureBase(File sealedDir) {
        File script = sealedDir.getParentFile();
        File pkg = script == null ? null : script.getParentFile();
        return pkg == null ? null : new File(pkg, "XR40Capture");
    }

    // ---- 未确认组重试冷却 ---------------------------------------------

    /**
     * 记一组刚被面板拒了（或响应里压根没有它）：cipher_name + 现在。
     *
     * 一个模块可以同时有两组在冷却——合成组残缺时兜底原件会被拷出来
     * 试，两边轮流失败——所以 .retry 按 cipher_name 存多条，不是一条
     * 顶一条。只存一条的话，这轮兜底失败把合成组的记录顶掉，下轮
     * 合成组看着像新组又传一遍，两边乒乓，冷却等于没有。
     *
     * 返回写成没有。写失败不挡别的结算，只是这组下轮还会重传，
     * 调用方记一行日志就行。
     */
    public static boolean recordUnconfirmed(File sealedDir, String base,
                                            String cipherName) {
        return recordUnconfirmed(sealedDir, base, cipherName,
                System.currentTimeMillis());
    }

    static boolean recordUnconfirmed(File sealedDir, String base,
                                     String cipherName, long now) {
        String cipher = oneLine(cipherName);
        if (cipher.isEmpty()) return false;
        synchronized (LOCK) {
            Map<String, Long> attempts = readRetry(sealedDir, base);
            // 到期条目顺手清；同组重记时先删再放，让它排到最新，
            // 下面砍条数时不会把刚记的这条当最旧的砍掉。
            attempts.entrySet().removeIf(
                    e -> now - e.getValue() >= RETRY_COOLDOWN_MS);
            attempts.remove(cipher);
            attempts.put(cipher, now);
            while (attempts.size() > RETRY_MAX_ENTRIES) {
                attempts.remove(attempts.keySet().iterator().next());
            }
            StringBuilder sb = new StringBuilder("retry1\n");
            for (Map.Entry<String, Long> e : attempts.entrySet()) {
                sb.append("cipher=").append(e.getKey()).append('\n');
                sb.append("at=").append(e.getValue()).append('\n');
            }
            return writeAtomic(new File(sealedDir, base + ".retry"),
                    sb.toString());
        }
    }

    /**
     * 这组（按 cipher_name 认）是不是还在冷却里。没记过、记的不是
     * 这一组、或已经过了六小时，都不算冷却——新会话重合成的组
     * cipher_name 变了，天然走「没记过」这条，不用谁去清旧记录。
     * 手动上传和本批带新钥匙这两种绕过不在这里判，Uploader 知道
     * 这轮是什么情况，这里只回答时间够不够。
     */
    public static boolean isCoolingDown(File sealedDir, String base,
                                        String cipherName) {
        return isCoolingDown(sealedDir, base, cipherName,
                System.currentTimeMillis());
    }

    static boolean isCoolingDown(File sealedDir, String base,
                                 String cipherName, long now) {
        Long at = readRetry(sealedDir, base).get(oneLine(cipherName));
        return at != null && at > 0 && now - at < RETRY_COOLDOWN_MS;
    }

    /** 确认入库后清冷却记录；文件本来就不在也无所谓。 */
    public static void clearRetry(File sealedDir, String base) {
        synchronized (LOCK) {
            new File(sealedDir, base + ".retry").delete();
        }
    }

    /**
     * 读 .retry：cipher=/at= 成对出现，拼不上的行直接丢。文件不在、
     * 读不了、格式认不出都返回空表——冷却记录坏了最多多传一轮，
     * 绝不能反过来把模块挡死。
     */
    private static Map<String, Long> readRetry(File sealedDir, String base) {
        Map<String, Long> out = new LinkedHashMap<>();
        String content = readSmall(new File(sealedDir, base + ".retry"));
        if (content == null) return out;
        String cipher = null;
        for (String line : content.split("\n")) {
            line = line.trim();
            if (line.startsWith("cipher=")) {
                cipher = line.substring("cipher=".length()).trim();
            } else if (line.startsWith("at=") && cipher != null
                    && !cipher.isEmpty()) {
                try {
                    out.put(cipher, Long.parseLong(
                            line.substring("at=".length()).trim()));
                } catch (NumberFormatException ignored) {
                    // 时间坏了这条就不算数，下轮重传一次重新记
                }
                cipher = null;
            }
        }
        return out;
    }

    // ---- 旧标记迁移 ---------------------------------------------------

    /** 全量迁移 sealed/ 里的旧 .emitted，返回处理掉的个数。 */
    public static int migrateAll(File sealedDir) {
        File[] fs = sealedDir.listFiles((d, n) -> n.endsWith(".emitted"));
        if (fs == null) return 0;
        int done = 0;
        for (File f : fs) {
            String base = f.getName().substring(
                    0, f.getName().length() - ".emitted".length());
            if (migrateOne(sealedDir, base)) done++;
        }
        return done;
    }

    /**
     * 迁移一个模块的旧标记，规则见类注释。返回 true 表示这次真的
     * 处理了一个旧标记（删了或转了 .pending）；没标记、ok1、认不出
     * 的内容都返回 false 且不动文件，所以重复调是安全的。
     */
    public static boolean migrateOne(File sealedDir, String base) {
        synchronized (LOCK) {
            File mark = new File(sealedDir, base + ".emitted");
            String content = readSmall(mark);
            if (content == null || content.startsWith(OK_PREFIX)) return false;
            String trimmed = content.trim();
            if (LEGACY_UPLOAD.equals(trimmed)) {
                return mark.delete();
            }
            if (trimmed.matches("_\\d+_\\d+_\\d+")) {
                // 旧合成标记：后缀还能对回可能还躺着的合成组，先转
                // .pending（已有的不覆盖，那是更新的一组），再删标记。
                if (readPending(sealedDir, base) == null) {
                    String session = "";
                    File params = findCaptureFile(sealedDir,
                            "params" + trimmed + ".txt");
                    String text = params == null ? null : readSmall(params);
                    if (text != null) {
                        String first = text.split("\n", 2)[0].trim();
                        if (!first.isEmpty()) session = sessionHash(first);
                    }
                    // .pending 没写成就留着旧标记下次再迁移：后缀只在
                    // 旧标记里有这一份，删早了磁盘上那组合成文件就
                    // 永远对不回模块。
                    if (!writePendingLocked(sealedDir, base, trimmed, session)) {
                        return false;
                    }
                }
                return mark.delete();
            }
            return false; // 认不出的内容：不删，但 isConfirmed 也不认它
        }
    }

    private static boolean writePendingLocked(File sealedDir, String base,
                                              String suffix, String sessionHash) {
        // 调用方已持 LOCK；writePending 自己也加锁，synchronized 可重入，
        // 这里直接走同一条路保证格式只有一处定义。
        return writePending(sealedDir, base, suffix, sessionHash);
    }

    // ---- 小工具 -------------------------------------------------------

    /** 会话标识只存 md5，原文已经在 params/sidecar 里，不再多存一份。 */
    public static String sessionHash(String sessionId) {
        if (sessionId == null || sessionId.isEmpty()) return "";
        try {
            byte[] h = MessageDigest.getInstance("MD5")
                    .digest(sessionId.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(32);
            for (byte b : h) sb.append(String.format("%02x", b & 0xff));
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    private static String field(String content, String key) {
        for (String line : content.split("\n")) {
            if (line.startsWith(key + "=")) {
                return line.substring(key.length() + 1).trim();
            }
        }
        return null;
    }

    private static String oneLine(String s) {
        return s == null ? "" : s.replace('\n', ' ').replace('\r', ' ').trim();
    }

    /** 读小状态文件（上限 4KB）；不存在或读不了返回 null。 */
    private static String readSmall(File f) {
        try {
            if (!f.isFile() || f.length() > 4096) return null;
            return new String(Files.readAllBytes(f.toPath()),
                    StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        }
    }

    /** tmp 写完 rename，读的一方永远只看到完整内容。 */
    private static boolean writeAtomic(File dest, String content) {
        try {
            File dir = dest.getParentFile();
            if (dir != null && !dir.exists()) dir.mkdirs();
            File tmp = new File(dir, dest.getName() + ".tmp-"
                    + Thread.currentThread().getId());
            try (FileOutputStream o = new FileOutputStream(tmp)) {
                o.write(content.getBytes(StandardCharsets.UTF_8));
                o.flush();
                try { o.getFD().sync(); } catch (Exception ignored) { }
            }
            if (tmp.renameTo(dest)) return true;
            tmp.delete();
            return false;
        } catch (Exception e) {
            return false;
        }
    }
}
