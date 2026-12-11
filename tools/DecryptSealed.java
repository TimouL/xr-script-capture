// DecryptSealed — XR 4.0.0 密封脚本离线解密器（v2.0.38 配套工具）。
//
// 用法（本机 JDK 17+，无需第三方库）：
//   javac -encoding UTF-8 tools/DecryptSealed.java -d /tmp/decrypt
//   java -cp /tmp/decrypt DecryptSealed <cipherFile> <keyFile> <sidecarJson> [outFile]
//
// 输入：
//   cipherFile  — 抓取工具 sealed/ 目录下的 <模块>-<rev>.cipher（密文本身）
//   keyFile     — 抓取工具 sealed/keys/ 下的 <sessionId>.key（会话密钥原文）
//   sidecarJson — 同名 .json，含 ivB64（IV 不是秘密，sidecar 里就有）
// 输出：解密后的明文 JS（默认写 <cipherFile>.js，可指定 outFile）。
//
// 算法假设（dex 实证 + 待实测确认）：AES/GCM/NoPadding，key = wn4.e，
// IV = 载荷 iv。GCM tag 长度 dex 里没抠到确切值，先试 128 再试 96。
// 解出来是 UTF-8 文本才算成功；两种 tag 长度都失败时报“解密失败”，
// 说明假设有误（再看 IV/密钥对应关系），不要硬猜当结论。
// 密钥文件只在本地读，绝不上传、不打印。

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Base64;

public class DecryptSealed {
    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("用法: java DecryptSealed <cipher> <key> <sidecarJson> [out]");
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
        String outPath = args.length >= 4 ? args[3] : args[0] + ".js";

        int[] tagLens = {128, 96};
        Exception lastErr = null;
        for (int tagLen : tagLens) {
            try {
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                        new GCMParameterSpec(tagLen, iv));
                byte[] plain = c.doFinal(cipherBytes);
                String text = new String(plain, StandardCharsets.UTF_8);
                if (!looksLikeJs(text)) {
                    throw new IllegalStateException("解密出了非 JS 文本（tag=" + tagLen + "）");
                }
                Files.write(new File(outPath).toPath(), plain);
                System.out.println("解密成功：tag=" + tagLen + " bits，"
                        + plain.length + " 字节 -> " + outPath);
                return;
            } catch (Exception e) {
                lastErr = e;
            }
        }
        System.err.println("解密失败：tag 128/96 都没解出 JS 文本。最后一次错误："
                + lastErr);
        System.err.println("可能原因：密钥与密文不是同一 session（看 sidecar 的 sessionId"
                + " 与 key 文件名是否对应），或 IV/算法假设有误。");
        System.exit(1);
    }

    /** 极简 JSON 字符串字段提取（sidecar 是本工具自己拼的平铺 JSON）。 */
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
