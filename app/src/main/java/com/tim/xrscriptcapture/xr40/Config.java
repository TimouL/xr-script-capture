package com.tim.xrscriptcapture.xr40;
import org.json.JSONObject;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
/** 设置存 config/config.json，hook 与设置页共读共写，不与抓取数据混目录。
 * v2.0.46：保存走 tmp+rename 原子写并返回成败；server 读/写都 trim。 */
public class Config {
    public boolean master = true, autoUpload = true, wifiOnly = false;
    /** 握手后自动强制触发一轮全部 script 任务（v2.0.57，默认关）。 */
    public boolean autoTriggerAfterHandshake = false;
    public String server = "", scope = "全部脚本";
    public static Config load() {
        Config c = new Config();
        try {
            File f = Paths.configFile();
            if (f.exists()) {
                JSONObject o = new JSONObject(new String(
                    Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8));
                c.master = o.optBoolean("master", true);
                c.autoUpload = o.optBoolean("autoUpload", true);
                c.wifiOnly = o.optBoolean("wifiOnly", false);
                c.autoTriggerAfterHandshake =
                        o.optBoolean("autoTriggerAfterHandshake", false);
                c.server = o.optString("server", "").trim();
                c.scope = o.optString("scope", "全部脚本");
            }
        } catch (Exception e) {
            android.util.Log.e("xr40", "config load: " + e.getClass().getSimpleName() + ": " + e);
        }
        return c;
    }
    /** 原子保存；成功返回 true，失败返回 false（调用方须给用户反馈）。 */
    public boolean save() {
        try {
            server = server == null ? "" : server.trim();
            JSONObject o = new JSONObject();
            o.put("master", master); o.put("autoUpload", autoUpload);
            o.put("wifiOnly", wifiOnly); o.put("server", server); o.put("scope", scope);
            o.put("autoTriggerAfterHandshake", autoTriggerAfterHandshake);
            File f = Paths.configFile();
            File tmp = new File(f.getParentFile(),
                    f.getName() + ".tmp-" + android.os.Process.myPid());
            try (FileOutputStream out = new FileOutputStream(tmp)) {
                out.write(o.toString(2).getBytes(StandardCharsets.UTF_8));
                out.flush();
                try { out.getFD().sync(); } catch (Exception ignored) { }
            }
            if (!tmp.renameTo(f)) {
                try {
                    Files.write(f.toPath(), o.toString(2).getBytes(StandardCharsets.UTF_8));
                } finally {
                    tmp.delete();
                }
            }
            return true;
        } catch (Exception e) {
            android.util.Log.e("xr40", "config save: " + e.getClass().getSimpleName() + ": " + e);
            return false;
        }
    }
}
