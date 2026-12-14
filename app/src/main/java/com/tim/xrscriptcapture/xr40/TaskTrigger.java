package com.tim.xrscriptcapture.xr40;

import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.os.Environment;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.util.ArrayList;
import java.util.List;

/**
 * 插件内手动触发 XR 任务（v2.0.57）。
 * 任务清单读 XR 本地库 XRadiant.db：广播 taskIds 是 action.id
 * （6005 这类，如芝麻信用 action 6005→tasks 255、账单贴纸 action 135→tasks 275），
 * 不是 tasks.id——2026-12-14 分身实证：发 363 入队 0，发 135 入队 1。
 * action join tasks（type='script'）按 taskId 去重列任务。
 * 触发走 XR 导出的本地广播接收器（rd 注册 flag=RECEIVER_EXPORTED，
 * wb.onReceive 执行分支，字符串解密实证）：
 * action=com.eg.android.AlipayGphone.XRadiant.execute，
 * extras taskIds=long[]、isForce=boolean。强制执行 isForce=true
 * 绕过两道周期门；任务仍须在当前会话配置中存在且状态有效，
 * 否则 XR 入队为 0（本地无强制次数/id 黑名单登记）。
 */
public class TaskTrigger {
    public static final String ACTION_EXECUTE =
            "com.eg.android.AlipayGphone.XRadiant.execute";
    public static final String ALIPAY_PACKAGE = "com.eg.android.AlipayGphone";

    public static class Task {
        public final long id;
        public final String name;
        public final long menuId;
        Task(long id, String name, long menuId) {
            this.id = id; this.name = name; this.menuId = menuId;
        }
    }

    /** 当天触发统计（v2.0.66）：解析 XR runtime.log。
     *  自动轮次=「待执行任务列表」后紧跟「任务全部添加完成，N分钟后…再次执行」，
     *  列表里是分组名；手动触发（web 面板/插件广播/强制）列表里是任务名
     *  （tasks.name，如 AI摸鱼🐠）且无该特征行。日志行只有时刻，
     *  日期靠「XRadiant已加载…yyyy-MM-dd」行跟踪；无日期行时按文件当天计。 */
    public static class TodayStats {
        public int autoRounds;
        public int manualCount;
        public final java.util.Map<String, Integer> manualByName =
                new java.util.HashMap<>();
        public final java.util.Map<String, Integer> autoByGroup =
                new java.util.HashMap<>();
        public boolean logFound;

        public int manualFor(String taskName) {
            Integer n = manualByName.get(taskName);
            return n == null ? 0 : n;
        }

        /** 自动轮次按分组计：任务所属 menuId 对应日志分组名（别名表）。 */
        public int autoFor(long menuId) {
            String[] names = MENU_LOG_NAMES.get(menuId);
            if (names == null) return 0;
            int sum = 0;
            for (String s : names) {
                Integer n = autoByGroup.get(s);
                if (n != null) sum += n;
            }
            return sum;
        }
    }

    // menuId → XR 日志自动轮次分组名（2026-12-14 分身 runtime.log 实证）
    private static final java.util.Map<Long, String[]> MENU_LOG_NAMES =
            new java.util.HashMap<>();
    static {
        MENU_LOG_NAMES.put(0L, new String[]{"蚂蚁森林", "森林"});
        MENU_LOG_NAMES.put(100L, new String[]{"其他"});
        MENU_LOG_NAMES.put(101L, new String[]{"好友", "好友👬"});
        MENU_LOG_NAMES.put(200L, new String[]{"蚂蚁庄园", "庄园"});
        MENU_LOG_NAMES.put(210L, new String[]{"余额宝"});
        MENU_LOG_NAMES.put(220L, new String[]{"花呗"});
        MENU_LOG_NAMES.put(240L, new String[]{"会员"});
        MENU_LOG_NAMES.put(400L, new String[]{"蚂蚁新村", "新村"});
        MENU_LOG_NAMES.put(500L, new String[]{"芭芭农场", "农场"});
        MENU_LOG_NAMES.put(600L, new String[]{"芝麻信用"});
        MENU_LOG_NAMES.put(700L, new String[]{"运动"});
        MENU_LOG_NAMES.put(900L, new String[]{"网商银行"});
        MENU_LOG_NAMES.put(1000L, new String[]{"神奇海洋", "海洋"});
        MENU_LOG_NAMES.put(1200L, new String[]{"合种", "合种🏝"});
        MENU_LOG_NAMES.put(1300L, new String[]{"神奇物种"});
        MENU_LOG_NAMES.put(1500L, new String[]{"基础"});
        MENU_LOG_NAMES.put(2200L, new String[]{"庄园家庭", "家庭"});
    }

    public static TodayStats todayStats() {
        TodayStats st = new TodayStats();
        File log = new File(Environment.getExternalStorageDirectory(),
                "Android/media/com.eg.android.AlipayGphone/XRadiant/log/runtime.log");
        if (!log.exists()) return st;
        st.logFound = true;
        String today = new java.text.SimpleDateFormat("yyyy-MM-dd",
                java.util.Locale.US).format(new java.util.Date());
        String curDate = null;
        java.util.List<String> pending = null;
        int pendingWindow = 0;
        try (java.io.BufferedReader br = new java.io.BufferedReader(
                new java.io.InputStreamReader(new FileInputStream(log), "UTF-8"))) {
            String line;
            while ((line = br.readLine()) != null) {
                if (line.contains("XRadiant已加载")) {
                    java.util.regex.Matcher m = java.util.regex.Pattern
                            .compile("\\d{4}-\\d{2}-\\d{2}").matcher(line);
                    if (m.find()) curDate = m.group();
                }
                boolean isToday = curDate == null || today.equals(curDate);
                if (pending != null) {
                    if (line.contains("任务全部添加完成")) {
                        if (isToday) {
                            st.autoRounds++;
                            for (String g : pending) {
                                Integer n = st.autoByGroup.get(g);
                                st.autoByGroup.put(g, n == null ? 1 : n + 1);
                            }
                        }
                        pending = null;
                        continue;
                    }
                    if (--pendingWindow <= 0
                            || line.contains("待执行任务列表")) {
                        if (isToday && !pending.isEmpty()) {
                            st.manualCount++;
                            for (String t : pending) {
                                Integer n = st.manualByName.get(t);
                                st.manualByName.put(t, n == null ? 1 : n + 1);
                            }
                        }
                        pending = null;
                    }
                }
                int idx = line.indexOf("待执行任务列表");
                if (idx >= 0) {
                    int lb = line.indexOf('[', idx);
                    int rb = line.lastIndexOf(']');
                    pending = new java.util.ArrayList<>();
                    if (lb >= 0 && rb > lb + 1) {
                        for (String s : line.substring(lb + 1, rb).split(", ")) {
                            String t = s.trim();
                            if (!t.isEmpty()) pending.add(t);
                        }
                    }
                    pendingWindow = 5;
                }
            }
            if (pending != null && !pending.isEmpty()
                    && (curDate == null || today.equals(curDate))) {
                st.manualCount++;
                for (String t : pending) {
                    Integer n = st.manualByName.get(t);
                    st.manualByName.put(t, n == null ? 1 : n + 1);
                }
            }
        } catch (Exception e) {
            android.util.Log.e("xr40", "today stats: " + e);
        }
        return st;
    }

    public static File xrDbFile() {
        return new File(Environment.getExternalStorageDirectory(),
                "Android/media/com.eg.android.AlipayGphone/XRadiant/XRadiant.db");
    }

    /** 读 tasks 表 script 型任务。库被 XR 占用（WAL），先拷 db+wal 到
     *  本进程 cache 再只读打开，避免锁与 -shm 写权限问题。失败返回空表。 */
    public static List<Task> loadTasks(Context ctx) {
        List<Task> out = new ArrayList<>();
        File src = xrDbFile();
        if (!src.exists()) return out;
        File copy = new File(ctx.getCacheDir(), "xradiant_tasks.db");
        try {
            copyFile(src, copy);
            File wal = new File(src.getParentFile(), "XRadiant.db-wal");
            File copyWal = new File(ctx.getCacheDir(), "xradiant_tasks.db-wal");
            if (wal.exists()) copyFile(wal, copyWal); else copyWal.delete();
            new File(ctx.getCacheDir(), "xradiant_tasks.db-shm").delete();
        } catch (Exception e) {
            android.util.Log.e("xr40", "task db copy: " + e);
            return out;
        }
        SQLiteDatabase db = null;
        try {
            db = SQLiteDatabase.openDatabase(copy.getAbsolutePath(), null,
                    SQLiteDatabase.OPEN_READONLY);
            Cursor c = db.rawQuery(
                    "SELECT a.id, t.name, a.taskId, a.menuId FROM action a"
                            + " JOIN tasks t ON t.id = a.taskId"
                            + " WHERE t.type='script'"
                            + " ORDER BY a.menuId, a.sort, a.id",
                    null);
            try {
                java.util.Set<String> seenTaskIds = new java.util.HashSet<>();
                while (c.moveToNext()) {
                    long actionId = c.getLong(0);
                    String name = c.getString(1);
                    String taskId = c.getString(2);
                    if (taskId != null && !seenTaskIds.add(taskId)) continue;
                    out.add(new Task(actionId,
                            name == null ? ("任务 " + actionId) : name,
                            c.getLong(3)));
                }
            } finally {
                c.close();
            }
        } catch (Exception e) {
            android.util.Log.e("xr40", "task db read: " + e);
        } finally {
            if (db != null) db.close();
        }
        return out;
    }

    /** 发强制执行广播。返回发送的任务数（0=没发）。 */
    public static int sendForce(Context ctx, long[] ids) {
        return sendForce(ctx, ids, TriggerLog.KIND_MANUAL);
    }

    /** 带来源的强制触发，发出后插件自记一条（完善项11）。 */
    public static int sendForce(Context ctx, long[] ids, String kind) {
        if (ctx == null || ids == null || ids.length == 0) return 0;
        Intent intent = new Intent(ACTION_EXECUTE);
        intent.setPackage(ALIPAY_PACKAGE);
        intent.putExtra("taskIds", ids);
        intent.putExtra("isForce", true);
        ctx.sendBroadcast(intent);
        TriggerLog.record(kind, ids);
        android.util.Log.i("xr40", "force trigger sent, tasks=" + ids.length);
        return ids.length;
    }

    public static long[] allIds(List<Task> tasks) {
        long[] ids = new long[tasks.size()];
        for (int i = 0; i < tasks.size(); i++) ids[i] = tasks.get(i).id;
        return ids;
    }

    private static void copyFile(File src, File dst) throws Exception {
        try (FileInputStream in = new FileInputStream(src);
             FileOutputStream out = new FileOutputStream(dst)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        }
    }
}
