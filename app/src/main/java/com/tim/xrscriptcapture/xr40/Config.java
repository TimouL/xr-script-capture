package com.tim.xrscriptcapture.xr40;
import org.json.JSONObject;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
/** 设置存 config/config.json，hook 与设置页共读共写，不与抓取数据混目录。 */
public class Config {
    public boolean master = true, autoUpload = true, wifiOnly = false;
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
                c.server = o.optString("server", "");
                c.scope = o.optString("scope", "全部脚本");
            }
        } catch (Exception e) {
            android.util.Log.e("xr40", "config load: " + e.getClass().getSimpleName() + ": " + e);
        }
        return c;
    }
    public void save() {
        try {
            JSONObject o = new JSONObject();
            o.put("master", master); o.put("autoUpload", autoUpload);
            o.put("wifiOnly", wifiOnly); o.put("server", server); o.put("scope", scope);
            Files.write(Paths.configFile().toPath(),
                o.toString(2).getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            android.util.Log.e("xr40", "config save: " + e.getClass().getSimpleName() + ": " + e);
        }
    }
}
