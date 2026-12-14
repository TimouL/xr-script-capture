package com.tim.xrscriptcapture.xr40;

import org.json.JSONArray;
import org.json.JSONObject;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 脚本名回填（v2.0.65）：脚本名插件侧抓不到（params 5 串里没有），
 * 只有 Web 面板验签解密反汇编后才知道。上传响应 results[] 带
 * group/tid/ts + name，这里按组后缀 _<group>_<tid>_<ts> 记名，
 * 存 config/script_names.json（suffix -> 脚本名），组行标题用它。
 * 旧面板响应没有 group 字段：跳过不报错，标题退回组时间。
 * 跨进程共用同一文件（hook 在支付宝进程写、设置页在插件进程读），
 * 读时按 mtime/大小变化重载，写时先合并磁盘现有内容再原子落盘。
 */
public class ScriptNames {
    private static final Pattern SUFFIX =
            Pattern.compile("_(\\d+)_(\\d+)_(\\d{10,})");
    private static final int MAX_ENTRIES = 5000;

    private static final Map<String, String> cache = new HashMap<>();
    private static long cacheMtime = -1;
    private static long cacheLen = -1;
    private static long lastCheckMs = 0;

    private static File file() {
        return new File(Paths.configDir(), "script_names.json");
    }

    /** 从记录名/文件名里抽组后缀 _<group>_<tid>_<ts>，没有返回 null。 */
    public static String suffixOf(String name) {
        if (name == null) return null;
        Matcher m = SUFFIX.matcher(name);
        return m.find() ? m.group(0) : null;
    }

    /** 按组后缀查脚本名；没回填记录返回 null（调用方退回组时间标题）。 */
    public static synchronized String get(String suffix) {
        if (suffix == null) return null;
        reloadIfChanged(false);
        String n = cache.get(suffix);
        return (n == null || n.isEmpty()) ? null : n;
    }

    /** 按记录名查脚本名（搜索态单件行用）。 */
    public static String getForEntryName(String entryName) {
        return get(suffixOf(entryName));
    }

    private static void reloadIfChanged(boolean force) {
        long now = System.currentTimeMillis();
        if (!force && now - lastCheckMs < 2000) return;
        lastCheckMs = now;
        try {
            File f = file();
            if (!f.exists()) {
                if (cacheMtime != -1) {
                    cache.clear();
                    cacheMtime = -1;
                    cacheLen = -1;
                }
                return;
            }
            long mt = f.lastModified();
            long len = f.length();
            if (!force && mt == cacheMtime && len == cacheLen) return;
            JSONObject o = new JSONObject(new String(
                    Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8));
            cache.clear();
            Iterator<String> it = o.keys();
            while (it.hasNext()) {
                String k = it.next();
                String v = o.optString(k, "");
                if (!v.isEmpty()) cache.put(k, v);
            }
            cacheMtime = mt;
            cacheLen = len;
        } catch (Exception e) {
            android.util.Log.e("xr40", "script names load: "
                    + e.getClass().getSimpleName() + ": " + e);
        }
    }

    /**
     * 解析上传响应 JSON，把 results 里成功解密的组记名落盘。
     * 每项要 name + group/tid/ts（拼后缀）；group 缺失（旧面板）
     * 时退而从 cipher_name 里抽后缀；都拿不到就跳过，绝不抛错
     * 影响上传成败判定。返回新记/更新的条数。
     */
    /**
     * 解析面板 /api/group-names 全量映射（suffix->脚本名），合并落盘。
     * 旧组（回填机制上线前上传）在面板有映射记录时靠这个补标题；
     * 返回新记/更新条数，解析失败返回 0 不抛错。
     */
    public static synchronized int recordFromGroupNames(String json) {
        if (json == null || json.isEmpty()) return 0;
        try {
            JSONObject root = new JSONObject(json);
            Map<String, String> fresh = new HashMap<>();
            Iterator<String> it = root.keys();
            while (it.hasNext()) {
                String suffix = it.next();
                String name = root.optString(suffix, "").trim();
                if (suffixOf(suffix) == null || !suffix.equals(suffixOf(suffix))) continue;
                if (name.isEmpty() || name.length() > 200
                        || name.contains("\n") || name.contains("\r")) continue;
                fresh.put(suffix, name);
            }
            if (fresh.isEmpty()) return 0;
            reloadIfChanged(true);
            int changed = 0;
            for (Map.Entry<String, String> e : fresh.entrySet()) {
                if (!e.getValue().equals(cache.get(e.getKey()))) changed++;
                cache.put(e.getKey(), e.getValue());
            }
            if (changed == 0) return 0;
            persistLocked();
            android.util.Log.i("xr40", "script names backfilled: " + changed);
            return changed;
        } catch (Exception e) {
            android.util.Log.e("xr40", "script names backfill: "
                    + e.getClass().getSimpleName() + ": " + e);
            return 0;
        }
    }

    /** cache 落盘（调用方已持锁、已合并磁盘内容）。 */
    private static void persistLocked() throws Exception {
        while (cache.size() > MAX_ENTRIES) {
            Iterator<String> it = cache.keySet().iterator();
            if (!it.hasNext()) break;
            it.next();
            it.remove();
        }
        JSONObject o = new JSONObject();
        for (Map.Entry<String, String> e : cache.entrySet()) {
            o.put(e.getKey(), e.getValue());
        }
        File f = file();
        File tmp = new File(f.getParentFile(),
                f.getName() + ".tmp-" + android.os.Process.myPid());
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write(o.toString().getBytes(StandardCharsets.UTF_8));
            out.flush();
            try { out.getFD().sync(); } catch (Exception ignored) { }
        }
        if (!tmp.renameTo(f)) {
            try {
                Files.write(f.toPath(),
                        o.toString().getBytes(StandardCharsets.UTF_8));
            } finally {
                tmp.delete();
            }
        }
        cacheMtime = f.lastModified();
        cacheLen = f.length();
        lastCheckMs = System.currentTimeMillis();
    }

    public static synchronized int recordFromUploadResponse(String json) {
        if (json == null || json.isEmpty()) return 0;
        try {
            JSONObject root = new JSONObject(json);
            JSONArray results = root.optJSONArray("results");
            if (results == null) return 0;
            Map<String, String> fresh = new HashMap<>();
            for (int i = 0; i < results.length(); i++) {
                JSONObject r = results.optJSONObject(i);
                if (r == null) continue;
                String name = r.optString("name", "").trim();
                if (name.isEmpty() || name.length() > 200
                        || name.contains("\n") || name.contains("\r")) {
                    continue;
                }
                String suffix = null;
                if (r.has("group") && !r.isNull("group")
                        && r.has("tid") && !r.isNull("tid")
                        && r.has("ts") && !r.isNull("ts")) {
                    suffix = "_" + r.optLong("group") + "_"
                            + r.optLong("tid") + "_" + r.optLong("ts");
                } else {
                    suffix = suffixOf(r.optString("cipher_name", ""));
                }
                if (suffix != null) fresh.put(suffix, name);
            }
            if (fresh.isEmpty()) return 0;
            // 先合并磁盘现有内容（另一进程可能刚写过），再叠加本批。
            reloadIfChanged(true);
            int changed = 0;
            for (Map.Entry<String, String> e : fresh.entrySet()) {
                if (!e.getValue().equals(cache.get(e.getKey()))) changed++;
                cache.put(e.getKey(), e.getValue());
            }
            if (changed == 0) return 0;
            while (cache.size() > MAX_ENTRIES) {
                Iterator<String> it = cache.keySet().iterator();
                if (!it.hasNext()) break;
                it.next();
                it.remove();
            }
            JSONObject o = new JSONObject();
            for (Map.Entry<String, String> e : cache.entrySet()) {
                o.put(e.getKey(), e.getValue());
            }
            File f = file();
            File tmp = new File(f.getParentFile(),
                    f.getName() + ".tmp-" + android.os.Process.myPid());
            try (FileOutputStream out = new FileOutputStream(tmp)) {
                out.write(o.toString().getBytes(StandardCharsets.UTF_8));
                out.flush();
                try { out.getFD().sync(); } catch (Exception ignored) { }
            }
            if (!tmp.renameTo(f)) {
                try {
                    Files.write(f.toPath(),
                            o.toString().getBytes(StandardCharsets.UTF_8));
                } finally {
                    tmp.delete();
                }
            }
            cacheMtime = f.lastModified();
            cacheLen = f.length();
            lastCheckMs = System.currentTimeMillis();
            android.util.Log.i("xr40", "script names recorded: " + changed);
            return changed;
        } catch (Exception e) {
            android.util.Log.e("xr40", "script names record: "
                    + e.getClass().getSimpleName() + ": " + e);
            return 0;
        }
    }
}
