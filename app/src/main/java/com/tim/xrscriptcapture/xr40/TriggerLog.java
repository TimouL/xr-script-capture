package com.tim.xrscriptcapture.xr40;

import org.json.JSONArray;
import org.json.JSONObject;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * 触发统计插件自记（完善项11）：插件自己发出的强制触发（设置页手动、
 * 握手后自动）逐条记 config/trigger_log.jsonl，不再只靠解析 XR
 * runtime.log 特征行（XR 改日志格式统计就错）。XR 自动轮次与 web
 * 面板触发插件看不到，仍由 TaskTrigger.todayStats 解析日志补，
 * 显示时手动数=插件自记 + 日志手动差值（日志含插件触发，差值即
 * 面板等外部触发，避免重复计）。
 */
public class TriggerLog {
    public static final String KIND_MANUAL = "manual-plugin";
    public static final String KIND_HANDSHAKE_AUTO = "handshake-auto";
    private static final int MAX_LINES = 2000;

    private static File file() {
        return new File(Paths.configDir(), "trigger_log.jsonl");
    }

    private static String todayStr() {
        return new SimpleDateFormat("yyyy-MM-dd", Locale.US).format(new Date());
    }

    /** 记一条插件发出的触发。失败静默，不影响触发本身。 */
    public static synchronized void record(String kind, long[] ids) {
        try {
            JSONObject o = new JSONObject();
            o.put("ts", System.currentTimeMillis());
            o.put("date", todayStr());
            o.put("kind", kind);
            JSONArray arr = new JSONArray();
            for (long id : ids) arr.put(id);
            o.put("ids", arr);
            File f = file();
            try (FileOutputStream out = new FileOutputStream(f, true)) {
                out.write((o.toString() + "\n").getBytes(StandardCharsets.UTF_8));
            }
            trimIfNeeded(f);
        } catch (Exception e) {
            android.util.Log.e("xr40", "trigger log: "
                    + e.getClass().getSimpleName());
        }
    }

    private static void trimIfNeeded(File f) {
        try {
            if (f.length() < 512 * 1024) return;
            java.util.List<String> lines = new java.util.ArrayList<>();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(
                    new FileInputStream(f), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) lines.add(line);
            }
            if (lines.size() <= MAX_LINES) return;
            File tmp = new File(f.getParentFile(),
                    f.getName() + ".tmp-" + android.os.Process.myPid());
            try (FileOutputStream out = new FileOutputStream(tmp)) {
                for (String line : lines.subList(lines.size() - MAX_LINES, lines.size())) {
                    out.write((line + "\n").getBytes(StandardCharsets.UTF_8));
                }
            }
            if (!tmp.renameTo(f)) tmp.delete();
        } catch (Exception ignored) {
        }
    }

    public static class Today {
        public int manualCount;       // 插件手动触发次数
        public int handshakeAutoCount; // 握手后自动触发次数
        public final Map<Long, Integer> manualById = new HashMap<>();
    }

    public static Today today() {
        Today t = new Today();
        File f = file();
        if (!f.exists()) return t;
        String today = todayStr();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(
                new FileInputStream(f), StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                try {
                    JSONObject o = new JSONObject(line);
                    if (!today.equals(o.optString("date"))) continue;
                    String kind = o.optString("kind");
                    if (KIND_HANDSHAKE_AUTO.equals(kind)) {
                        t.handshakeAutoCount++;
                    } else {
                        t.manualCount++;
                        JSONArray ids = o.optJSONArray("ids");
                        if (ids != null) {
                            for (int i = 0; i < ids.length(); i++) {
                                long id = ids.optLong(i);
                                Integer n = t.manualById.get(id);
                                t.manualById.put(id, n == null ? 1 : n + 1);
                            }
                        }
                    }
                } catch (Exception ignored) {
                }
            }
        } catch (Exception e) {
            android.util.Log.e("xr40", "trigger log read: "
                    + e.getClass().getSimpleName());
        }
        return t;
    }
}
