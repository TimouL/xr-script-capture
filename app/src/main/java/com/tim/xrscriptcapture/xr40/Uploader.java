package com.tim.xrscriptcapture.xr40;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.os.Process;
import java.io.File;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.file.Files;

/** 上传四件套到 Web 服务，带来源标记（main/clone 由 user id 决定）。 */
public class Uploader {
    public static void maybeUpload(Context ctx) {
        if (ctx == null) return;
        Config cfg = Config.load();
        if (!cfg.autoUpload) return;
        if (cfg.wifiOnly && !onWifi(ctx)) return;
        String base = cfg.server;
        if (base == null || base.isEmpty()) return;
        new Thread(() -> {
            try {
                File[] fs = Paths.dataDir().listFiles((d, n) -> n.endsWith(".bin"));
                if (fs == null || fs.length == 0) return;
                String source = Process.myUserHandle().hashCode() == 0 ? "main" : "clone";
                String boundary = "xr40" + System.currentTimeMillis();
                HttpURLConnection c = (HttpURLConnection)
                        new URL(base + "/api/upload").openConnection();
                c.setDoOutput(true);
                c.setRequestProperty("Content-Type", "multipart/form-data; boundary=" + boundary);
                try (OutputStream o = c.getOutputStream()) {
                    o.write(("--" + boundary + "\r\nContent-Disposition: form-data; "
                            + "name=\"source\"\r\n\r\n" + source + "\r\n").getBytes("UTF-8"));
                    for (File f : fs) {
                        o.write(("--" + boundary + "\r\nContent-Disposition: form-data; "
                                + "name=\"files\"; filename=\"" + f.getName()
                                + "\"\r\nContent-Type: application/octet-stream\r\n\r\n")
                                .getBytes("UTF-8"));
                        o.write(Files.readAllBytes(f.toPath()));
                        o.write("\r\n".getBytes("UTF-8"));
                    }
                    o.write(("--" + boundary + "--\r\n").getBytes("UTF-8"));
                }
                if (c.getResponseCode() == 200) {
                    for (File f : fs) f.delete();
                }
            } catch (Exception e) {
                android.util.Log.e("xr40", "upload: " + e.getClass().getSimpleName() + ": " + e);
            }
        }).start();
    }

    private static boolean onWifi(Context ctx) {
        ConnectivityManager cm = (ConnectivityManager)
                ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
        NetworkCapabilities nc = cm == null ? null
                : cm.getNetworkCapabilities(cm.getActiveNetwork());
        return nc != null && nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI);
    }
}
