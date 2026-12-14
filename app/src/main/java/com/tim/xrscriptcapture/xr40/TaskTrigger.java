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
        Task(long id, String name) { this.id = id; this.name = name; }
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
                    "SELECT a.id, t.name, a.taskId FROM action a"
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
                            name == null ? ("任务 " + actionId) : name));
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
        if (ctx == null || ids == null || ids.length == 0) return 0;
        Intent intent = new Intent(ACTION_EXECUTE);
        intent.setPackage(ALIPAY_PACKAGE);
        intent.putExtra("taskIds", ids);
        intent.putExtra("isForce", true);
        ctx.sendBroadcast(intent);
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
