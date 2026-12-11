// DecryptSealed — XR 4.0.0 密封脚本离线解密器（v2.0.40 配套工具）。
//
// 用法（本机 JDK 17+，无需第三方库）：
//   javac -encoding UTF-8 tools/DecryptSealed.java -d /tmp/decrypt
//
// ① 解密封包（getSealedModule 备份的 .cipher + .json + 密钥文件）：
//   java -cp /tmp/decrypt DecryptSealed <cipherFile> <keyFile> <sidecarJson> [outFile] [contexts.jsonl] [vt0.jsonl] [hostId]
// ② 解拉取响应（d52.g 存的 vt0.jsonl，每行自带密文与 IV；2.0.40 起）：
//   java -cp /tmp/decrypt DecryptSealed vt0 <keyFile> <contexts.jsonl> <vt0.jsonl> [outDir]
//
// ① 的输入：
//   cipherFile   — 抓取工具 sealed/ 目录下的 <模块>-<rev>.cipher（密文本身）
//   keyFile      — sealed/keys/ 下的密钥原文：KEM 密钥 kem-*.key（native 模式，
//                  优先试）或 wn4.e 密钥 <session>.key（Java 模式）
//   sidecarJson  — 同名 .json，含 ivB64、sessionId、taskId、taskRevision、bytecodeFormatId
//   contexts.jsonl（可选）— sealed/contexts.jsonl（mw4.b 握手，Java AAD 输入）
//   vt0.jsonl（可选）— sealed/vt0.jsonl（d52.g 信封，Java AAD 输入）
//   hostId（可选，默认 ALIPAY）— native AAD 的 hostId，解不出时再试空串
//
// 两套解密（dex + .so 实证，不要混用）：
//   A. native（密封包，出 QuickJS 字节码）：Cipher AES/GCM/NoPadding，tag 128（再试 96），
//      密钥 = KEM encKey（performSealedHandshake 的 getEncKey()），
//      AAD = "XRADIANT-SCRIPT-AAD-V1" + sessionId + hostId + taskId + taskRevision
//            + bytecodeFormatId（依次拼接，无分隔符；另试 SHA-256(拼接串) 当 AAD 的变体，
//            因 .so 里 SHA-256 常量存在但未证实是否经它）。
//      成功标准：明文首字节 0x43（QuickJS 字节码头），写 .qbc 文件（再用 QbcDisassembler 反汇编）。
//   B. Java（拉取响应，出 JS 源码）：Cipher AES/GCM/NoPadding，tag 128（再试 96），
//      密钥 = wn4.e（mw4.b），AAD = "XRADIANT-RESPONSE-V2\n" + wn4.a + "\n" + ow4.c + "\n"
//            + responseNonce + "\n" + responseTimestamp + "\n" + ow4.a + "\n" + ow4.b
//      （ep0.M 拼表 + mh0.B0 用 "\n" 连接；vo.d 原样，四个混淆常量由 pw0.y 解出）。
//      成功标准：解出 UTF-8 JS 文本，写 .js 文件。
// ② 的输入与 B 相同，只是密文与 IV 直接取自 vt0.jsonl 的 ciphertext/iv 字段，
// 每条记录各解各的，成功写 vt0-<observedAt>.js 到 outDir（默认当前目录）。
// 解不出来就报“解密失败”并给可能原因，不要硬猜当结论。
// 密钥文件只在本地读，绝不上传、不打印。

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

public class DecryptSealed {
    private static final String JAVA_AAD_TEMPLATE = "XRADIANT-RESPONSE-V2";
    private static final String NATIVE_AAD_HEAD = "XRADIANT-SCRIPT-AAD-V1";

    public static void main(String[] args) throws Exception {
        if (args.length >= 1 && "vt0".equals(args[0])) {
            vt0Mode(args);
            return;
        }
        payloadMode(args);
    }

    // ---------- ② 拉取响应模式 ----------

    private static void vt0Mode(String[] args) throws Exception {
        if (args.length < 4) {
            System.err.println("用法: java DecryptSealed vt0 <keyFile> <contexts.jsonl> <vt0.jsonl> [outDir]");
            System.exit(2);
        }
        byte[] key = Files.readAllBytes(new File(args[1]).toPath());
        List<Ctx> ctxs = readContexts(new File(args[2]));
        List<Vt0> vt0s = readVt0s(new File(args[3]));
        String outDir = args.length >= 5 ? args[4] : ".";
        new File(outDir).mkdirs();
        int ok = 0, tried = 0;
        for (Vt0 v : vt0s) {
            if (v.ciphertext == null || v.ciphertext.isEmpty()
                    || v.iv == null || v.iv.isEmpty()) {
                continue;
            }
            byte[] cipherBytes;
            byte[] iv;
            try {
                cipherBytes = Base64.getDecoder().decode(stripB64(v.ciphertext));
                iv = Base64.getDecoder().decode(stripB64(v.iv));
            } catch (IllegalArgumentException e) {
                continue;
            }
            tried++;
            // 与该信封时间最近的握手先试（同一次拉取前后脚发生）。
            List<Ctx> ordered = new ArrayList<>(ctxs);
            ordered.sort((a, b) -> Long.compare(
                    Math.abs(a.observedAt - v.observedAt),
                    Math.abs(b.observedAt - v.observedAt)));
            boolean done = false;
            for (Ctx c : ordered) {
                String aad = buildJavaAad(c, v);
                for (int tagLen : new int[]{128, 96}) {
                    try {
                        byte[] plain = decrypt(key, iv, cipherBytes,
                                aad.getBytes(StandardCharsets.UTF_8), tagLen);
                        String text = new String(plain, StandardCharsets.UTF_8);
                        if (!looksLikeJs(text)) {
                            continue;
                        }
                        String out = outDir + File.separator + "vt0-" + v.observedAt + ".js";
                        Files.write(new File(out).toPath(), plain);
                        System.out.println("vt0 " + v.observedAt + " 解密成功：tag=" + tagLen
                                + "，" + plain.length + " 字节 -> " + out);
                        ok++;
                        done = true;
                        break;
                    } catch (Exception ignored) {
                    }
                }
                if (done) {
                    break;
                }
            }
            if (!done) {
                System.out.println("vt0 " + v.observedAt + " 解密失败："
                        + ordered.size() + " 个握手组合都试过，没解出 JS 文本。");
            }
        }
        System.out.println("vt0 模式完成：带密文记录 " + tried + " 条，解出 " + ok + " 条。");
        if (tried > 0 && ok == 0) {
            System.err.println("可能原因：密钥不是这次拉取的 wn4.e（看 key 文件名与 contexts 的"
                    + " sessionId 是否对应），或握手/信封没配上（contexts.jsonl 里有没有"
                    + "这次拉取的 mw4.b 记录）。");
        }
    }

    // ---------- ① 密封包模式 ----------

    private static void payloadMode(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("用法: java DecryptSealed <cipher> <key> <sidecarJson> [out] [contexts.jsonl] [vt0.jsonl] [hostId]");
            System.err.println("   或: java DecryptSealed vt0 <keyFile> <contexts.jsonl> <vt0.jsonl> [outDir]");
            System.exit(2);
        }
        byte[] cipherBytes = Files.readAllBytes(new File(args[0]).toPath());
        byte[] key = Files.readAllBytes(new File(args[1]).toPath());
        String sidecar = new String(Files.readAllBytes(new File(args[2]).toPath()),
                StandardCharsets.UTF_8);
        String ivB64 = extractString(sidecar, "ivB64");
        if (ivB64 == null || ivB64.isEmpty()) {
            System.err.println("解密失败：sidecar 里没有 ivB64");
            System.exit(1);
        }
        byte[] iv = Base64.getDecoder().decode(stripB64(ivB64));
        String sessionId = extractString(sidecar, "sessionId");
        String taskId = extractString(sidecar, "taskId");
        String taskRevision = extractString(sidecar, "taskRevision");
        String bytecodeFormatId = extractString(sidecar, "bytecodeFormatId");
        String hostId = args.length >= 7 ? args[6] : "ALIPAY";
        String outArg = args.length >= 4 ? args[3] : null;

        // A. native AAD（密封包，KEM 密钥）：sidecar 四个字段齐了才试。
        if (nonEmpty(sessionId) && nonEmpty(taskId)
                && nonEmpty(taskRevision) && nonEmpty(bytecodeFormatId)) {
            List<String> hosts = new ArrayList<>();
            hosts.add(hostId);
            if (!"".equals(hostId)) {
                hosts.add("");
            }
            int tried = 0;
            for (String host : hosts) {
                String concat = NATIVE_AAD_HEAD + sessionId + host + taskId
                        + taskRevision + bytecodeFormatId;
                List<byte[]> aadVariants = new ArrayList<>();
                aadVariants.add(concat.getBytes(StandardCharsets.UTF_8));
                aadVariants.add(MessageDigest.getInstance("SHA-256")
                        .digest(concat.getBytes(StandardCharsets.UTF_8)));
                for (int vi = 0; vi < aadVariants.size(); vi++) {
                    for (int tagLen : new int[]{128, 96}) {
                        tried++;
                        try {
                            byte[] plain = decrypt(key, iv, cipherBytes,
                                    aadVariants.get(vi), tagLen);
                            if (!looksLikeQbc(plain)) {
                                continue;
                            }
                            String out = outArg != null ? outArg : args[0] + ".qbc";
                            Files.write(new File(out).toPath(), plain);
                            System.out.println("解密成功（native AAD）：hostId="
                                    + (host.isEmpty() ? "<空>" : host)
                                    + "，AAD=" + (vi == 0 ? "原串拼接" : "SHA-256(拼接串)")
                                    + "，tag=" + tagLen + " bits，"
                                    + plain.length + " 字节 QuickJS 字节码 -> " + out);
                            System.out.println("下一步：用 QbcDisassembler 反汇编 " + out + " 看逻辑。");
                            return;
                        } catch (Exception ignored) {
                        }
                    }
                }
            }
            System.out.println("native AAD 试了 " + tried + " 次，没解出字节码（首字节不是 0x43）。"
                    + "可能原因：密钥不是这次密封包的 KEM encKey（KEM 密钥按会话换，"
                    + "旧密文要用旧会话的 kem-*.key），或 hostId 不对。");
        } else {
            System.out.println("sidecar 缺 taskId/taskRevision/bytecodeFormatId，跳过 native AAD。");
        }

        // B. Java AAD（拉取响应形态，wn4.e 密钥）+ 无 AAD 兜底。
        List<String> aadList = new ArrayList<>();
        if (args.length >= 6) {
            List<Ctx> ctxs = readContexts(new File(args[4]));
            List<Vt0> vt0s = readVt0s(new File(args[5]));
            List<Ctx> same = new ArrayList<>();
            for (Ctx c : ctxs) {
                if (sessionId != null && sessionId.equals(c.sessionId)) {
                    same.add(c);
                }
            }
            List<Ctx> use = same.isEmpty() ? ctxs : same;
            List<long[]> order = new ArrayList<>();
            for (int i = 0; i < use.size(); i++) {
                for (int j = 0; j < vt0s.size(); j++) {
                    order.add(new long[]{Math.abs(use.get(i).observedAt - vt0s.get(j).observedAt), i, j});
                }
            }
            order.sort((a, b) -> Long.compare(a[0], b[0]));
            for (long[] o : order) {
                aadList.add(buildJavaAad(use.get((int) o[1]), vt0s.get((int) o[2])));
            }
            System.out.println("Java AAD 候选组合 " + aadList.size() + " 个"
                    + (same.isEmpty() ? "（无同 session 握手，全试）" : "（同 session 优先）"));
        }
        if (aadList.isEmpty()) {
            aadList.add(null); // 无 AAD 输入时按老路试一次
        }
        Exception lastErr = null;
        int tried = 0;
        for (String aad : aadList) {
            for (int tagLen : new int[]{128, 96}) {
                tried++;
                try {
                    byte[] plain = decrypt(key, iv, cipherBytes,
                            aad == null ? null : aad.getBytes(StandardCharsets.UTF_8), tagLen);
                    String text = new String(plain, StandardCharsets.UTF_8);
                    if (!looksLikeJs(text)) {
                        throw new IllegalStateException("解密出了非 JS 文本（tag=" + tagLen + "）");
                    }
                    String out = outArg != null ? outArg : args[0] + ".js";
                    Files.write(new File(out).toPath(), plain);
                    System.out.println("解密成功（Java AAD）：tag=" + tagLen + " bits，"
                            + plain.length + " 字节 -> " + out
                            + (aad == null ? "（无 AAD）" : ""));
                    return;
                } catch (Exception e) {
                    lastErr = e;
                }
            }
        }
        System.err.println("解密失败：Java AAD 试了 " + tried + " 次都没解出 JS 文本。最后一次错误："
                + lastErr);
        System.err.println("可能原因：密钥与密文不是同一 session（看 sidecar 的 sessionId"
                + " 与 key 文件名是否对应），或 AAD 输入没配上（contexts/vt0 里有没有"
                + "这次拉取的握手与信封），或 IV/算法假设有误。");
        System.exit(1);
    }

    // ---------- 共用 ----------

    private static byte[] decrypt(byte[] key, byte[] iv, byte[] cipherBytes,
            byte[] aad, int tagLen) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                new GCMParameterSpec(tagLen, iv));
        if (aad != null) {
            c.updateAAD(aad);
        }
        return c.doFinal(cipherBytes);
    }

    /** vo.d 原样：7 项用 "\n" 连接。 */
    private static String buildJavaAad(Ctx c, Vt0 v) {
        return JAVA_AAD_TEMPLATE + "\n" + c.wn4a + "\n" + c.ow4c + "\n"
                + v.nonce + "\n" + v.timestamp + "\n" + c.ow4a + "\n" + c.ow4b;
    }

    private static boolean nonEmpty(String s) {
        return s != null && !s.isEmpty();
    }

    /** vo.c 的做法：去空白后再 Base64 解（密文串里可能带换行/空格）。 */
    private static String stripB64(String s) {
        return s.replaceAll("\\s", "");
    }

    private static class Ctx {
        long observedAt;
        String sessionId, wn4a, ow4a, ow4b, ow4c;
    }

    private static class Vt0 {
        long observedAt;
        String nonce;
        long timestamp;
        String ciphertext, iv;
    }

    private static List<Ctx> readContexts(File f) throws Exception {
        List<Ctx> out = new ArrayList<>();
        if (!f.exists()) {
            return out;
        }
        for (String line : new String(Files.readAllBytes(f.toPath()),
                StandardCharsets.UTF_8).split("\n")) {
            if (line.trim().isEmpty()) {
                continue;
            }
            Ctx c = new Ctx();
            c.observedAt = extractLong(line, "observedAt");
            c.sessionId = extractString(line, "sessionId");
            c.wn4a = extractString(line, "wn4a");
            c.ow4a = extractString(line, "ow4a");
            c.ow4b = extractString(line, "ow4b");
            c.ow4c = extractString(line, "ow4c");
            out.add(c);
        }
        return out;
    }

    private static List<Vt0> readVt0s(File f) throws Exception {
        List<Vt0> out = new ArrayList<>();
        if (!f.exists()) {
            return out;
        }
        for (String line : new String(Files.readAllBytes(f.toPath()),
                StandardCharsets.UTF_8).split("\n")) {
            if (line.trim().isEmpty()) {
                continue;
            }
            Vt0 v = new Vt0();
            v.observedAt = extractLong(line, "observedAt");
            v.nonce = extractString(line, "nonce");
            v.timestamp = extractLong(line, "timestamp");
            v.ciphertext = extractString(line, "ciphertext");
            v.iv = extractString(line, "iv");
            out.add(v);
        }
        return out;
    }

    /** 极简 JSON 字符串字段提取（sidecar/contexts/vt0 都是本工具自己拼的平铺 JSON）。 */
    private static String extractString(String json, String key) {
        String needle = "\"" + key + "\":\"";
        int i = json.indexOf(needle);
        if (i < 0) {
            return null;
        }
        int start = i + needle.length();
        int end = json.indexOf('"', start);
        if (end < 0) {
            return null;
        }
        return json.substring(start, end);
    }

    /** 极简 JSON 数字字段提取。 */
    private static long extractLong(String json, String key) {
        String needle = "\"" + key + "\":";
        int i = json.indexOf(needle);
        if (i < 0) {
            return 0;
        }
        int start = i + needle.length();
        int end = start;
        while (end < json.length()
                && (Character.isDigit(json.charAt(end)) || json.charAt(end) == '-')) {
            end++;
        }
        try {
            return Long.parseLong(json.substring(start, end));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    /** 明文 JS 的粗判：含 function/const/let/var/import/export 或 {} 结构。 */
    private static boolean looksLikeJs(String text) {
        if (text == null || text.length() < 10) {
            return false;
        }
        String t = text.length() > 4096 ? text.substring(0, 4096) : text;
        return t.contains("function") || t.contains("const ") || t.contains("let ")
                || t.contains("var ") || t.contains("import ") || t.contains("export ")
                || t.contains("=>") || (t.contains("{") && t.contains("}"));
    }

    /** QuickJS 字节码的粗判：首字节 0x43（'C'，BC_VERSION，JS_ReadObject 入口校验）。 */
    private static boolean looksLikeQbc(byte[] plain) {
        return plain != null && plain.length >= 16 && plain[0] == (byte) 0x43;
    }
}
