package com.tim.xrscriptcapture.xr40;
import android.os.Environment;
import java.io.File;
/** 目录分离（Tim 2026-12-13 定）：config 只放设置，data 只放四件套，queue 只放待上传。
 *  基目录在支付宝 media 下，hook（支付宝进程）与设置页（插件进程）跨进程共用。 */
public class Paths {
    public static File base() {
        return new File(Environment.getExternalStorageDirectory(),
            "Android/media/com.eg.android.AlipayGphone/XR40Capture");
    }
    public static File configDir() { return mk(new File(base(), "config")); }
    public static File dataDir()   { return mk(new File(base(), "data")); }
    public static File queueDir()  { return mk(new File(base(), "queue")); }
    public static File configFile() { return new File(configDir(), "config.json"); }
    private static File mk(File d) { d.mkdirs(); return d; }
}
