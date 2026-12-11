// DecryptSealed — XR 4.0.0 密封脚本离线解密器（v2.0.39 配套工具）。
//
// 用法（本机 JDK 17+，无需第三方库）：
//   javac -encoding UTF-8 tools/DecryptSealed.java -d /tmp/decrypt
//   java -cp /tmp/decrypt DecryptSealed <cipherFile> <keyFile> <sidecarJson> [outFile] [contexts.jsonl] [vt0.jsonl]
//
// 输入：
//   cipherFile   — 抓取工具 sealed/ 目录下的 <模块>-<rev>.cipher（密文本身）
//   keyFile      — 抓取工具 sealed/keys/ 下的 <sessionId>.key（会话密钥原文）
//   sidecarJson  — 同名 .json，含 ivB64（IV 不是秘密，sidecar 里就有）、sessionId、savedAt
//   contexts.jsonl（可选，2.0.39 起）— sealed/contexts.jsonl，每行一次 mw4.b 握手
//                  （wn4a / ow4a / ow4b / ow4c / sessionId / observedAt）
//   vt0.jsonl（可选，2.0.39 起）— sealed/vt0.jsonl，每行一次 d52.g 响应信封
//                  （nonce / timestamp / observedAt）
// 输出：解密后的明文 JS（默认写 <cipherFile>.js，可指定 outFile）。
//
// 算法（dex 实证，pw0.y 常量已解出）：
//   Cipher AES/GCM/NoPadding，key = wn4.e，tag 128（先试 128 再试 96 兜底），
//   IV = 载荷 iv，AAD = "XRADIANT-RESPONSE-V2\n" + wn4.a + "\n" + ow4.c + "\n"
//         + responseNonce + "\n" + responseTimestamp + "\n" + ow4.a + "\n" + ow4.b
//   （ep0.M 拼表 + mh0.B0 用 "\n" 连接；vo.d 原样）。
//   2.0.38 时代的密文没有存 AAD 输入（contexts/vt0 是 2.0.39 才加的），
//   逆不出来是预期的；2.0.39 起新抓的密文带齐输入才能解。
// 解出来是 UTF-8 JS 文本才算成功；全部组合都失败时报“解密失败”，
// 说明密钥/密文/AAD 配对有误，不要硬猜当结论。
// 密钥文件只在本地读，绝不上传、不打印。

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

public class DecryptSealed {
    private static final String AAD_TEMPLATE = "XRADIANT-RESPONSE-V2";

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("用法: java DecryptSealed <cipher> <key> <sidecarJson> [out] [contexts.jsonl] [vt0.jsonl]");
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
        byte[] iv = Base64.getDecoder().decode(ivB64);
        String sessionId = extractString(sidecar, "sessionId");
        String outPath = args.length >= 4 ? args[3] : args[0] + ".js";

        List<String> aadList = new ArrayList<>();
        if (args.length >= 6) {
            List<Ctx> ctxs = readContexts(new File(args[4]));
            List<Vt0> vt0s = readVt0s(new File(args[5]));
            // 同 session 的握手优先；没有同 session 的就全试。
            List<Ctx> same = new ArrayList<>();
            for (Ctx c : ctxs) {
                if (sessionId != null && sessionId.equals(c.sessionId)) {
                    same.add(c);
                }
            }
            List<Ctx> use = same.isEmpty() ? ctxs : same;
            // 握手与信封按时间就近配对（同一次拉取前后脚发生），先试时间最近的组合。
            List<long[]> order = new ArrayList<>();
            for (int i = 0; i < use.size(); i++) {
                for (int j = 0; j < vt0s.size(); j++) {
                    order.add(new long[]{Math.abs(use.get(i).observedAt - vt0s.get(j).observedAt), i, j});
                }
            }
            order.sort((a, b) -> Long.compare(a[0], b[0]));
            for (long[] o : order) {
                Ctx c = use.get((int) o[1]);
                Vt0 v = vt0s.get((int) o[2]);
                aadList.add(buildAad(c, v));
            }
            System.out.println("AAD 候选组合 " + aadList.size() + " 个"
                    + (same.isEmpty() ? "（无同 session 握手，全试）" : "（同 session 优先）"));
        }
        if (aadList.isEmpty()) {
            aadList.add(null); // 无 AAD 输入时按老路试一次（2.0.38 行为）
        }

        int[] tagLens = {128, 96};
        Exception lastErr = null;
        int tried = 0;
        for (String aad : aadList) {
            for (int tagLen : tagLens) {
                tried++;
                try {
                    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                    c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                            new GCMParameterSpec(tagLen, iv));
                    if (aad != null) {
                        c.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
                    }
                    byte[] plain = c.doFinal(cipherBytes);
                    String text = new String(plain, StandardCharsets.UTF_8);
                    if (!looksLikeJs(text)) {
                        throw new IllegalStateException("解密出了非 JS 文本（tag=" + tagLen + "）");
                    }
                    Files.write(new File(outPath).toPath(), plain);
                    System.out.println("解密成功：tag=" + tagLen + " bits，"
                            + plain.length + " 字节 -> " + outPath
                            + (aad == null ? "（无 AAD）" : "（AAD 组合第 " + tried + " 次尝试）"));
                    return;
                } catch (Exception e) {
                    lastErr = e;
                }
            }
        }
        System.err.println("解密失败：试了 " + tried + " 次都没解出 JS 文本。最后一次错误："
                + lastErr);
        System.err.println("可能原因：密钥与密文不是同一 session（看 sidecar 的 sessionId"
                + " 与 key 文件名是否对应），或 AAD 输入没配上（contexts/vt0 里有没有"
                + "这次拉取的握手与信封），或 IV/算法假设有误。");
        System.exit(1);
    }

    /** vo.d 原样：7 项用 "\n" 连接。 */
    private static String buildAad(Ctx c, Vt0 v) {
        return AAD_TEMPLATE + "\n" + c.wn4a + "\n" + c.ow4c + "\n"
                + v.nonce + "\n" + v.timestamp + "\n" + c.ow4a + "\n" + c.ow4b;
    }

    private static class Ctx {
        long observedAt;
        String sessionId, wn4a, ow4a, ow4b, ow4c;
    }

    private static class Vt0 {
        long observedAt;
        String nonce;
        long timestamp;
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
}
