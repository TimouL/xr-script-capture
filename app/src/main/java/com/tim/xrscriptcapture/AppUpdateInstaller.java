package com.tim.xrscriptcapture;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Build;
import android.provider.Settings;
import android.widget.Toast;

import androidx.core.content.FileProvider;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileWriter;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/**
 * v2.0.24：应用内更新安装器（主页面横幅/弹窗与设置页共用，同一份逻辑）。
 * v2.0.26：安装主路改成 PackageInstaller 会话 API（见 installDownloadedApk）。
 * v2.0.28：修 2.0.26/2.0.27 实测的“提交后没回音”——会话已提交（committedMillis
 * 有值、APK 完整写进暂存），但安装结果一直没回来、确认框也没弹，横幅停在
 * “下载完成，正在打开安装”。根因最可能是提交时应用已切后台，接收器去拉
 * 确认界面被后台启动限制挡住。修法：① 安装全程改后台线程跑，不再占主线程，
 * 也不依赖 Activity 一直活着；② 每步写日志（updates/update-install.log）
 * 可查；③ 提交后起 30 秒看门狗：InstallResultReceiver 收到结果会记一笔，
 * 30 秒还没记就明说“安装没有回音”，让用户点横幅重试/手动安装，不再静默卡住。
 *
 * 流程：有 APK 直链 → 检查“安装未知应用”授权（没给先引导去系统设置里开一次）
 * → 后台下载（走 RepoUploader 同一套代理/超时，302 跳转手动跟，每跳都带代理）
 * → 【v2.0.33】下载完不再自动提交会话，弹对话框让用户点“安装”；点击时页面在
 * 前台，走 FileProvider ACTION_VIEW 交给系统安装器（与手动安装同一条链路）。
 * 会话 API 降为 FileProvider 打不开时的兜底。安装结果由 InstallResultReceiver
 * 收并 Toast。没 APK 直链时回落到打开 Release 页。
 * 绝不静默安装：系统安装确认必须用户自己点；安装器打不开、下不下来都只报
 * 状态，不崩、不重试。
 */
public final class AppUpdateInstaller {

    private AppUpdateInstaller() {
    }

    /** 进度与结果回调（onStatus/onFinished 一律发到主线程）。 */
    public interface Listener {
        void onStatus(String text);

        void onFinished(boolean ok);
    }

    /**
     * v2.0.33：下载完成回调。下载完不再自动提交安装会话，而是把 APK 文件交给页面，
     * 由页面弹对话框、用户点“安装”再装。
     *
     * 原因（2.0.31/2.0.32 实测）：自动提交后系统回 PENDING_USER_ACTION，这个结果
     * 是广播接收器收的，接收器属于后台身份，它去拉确认界面会被后台启动限制
     * abort（logcat: Abort background activity starts），或确认界面起来后秒退。
     * 改成用户点对话框里的“安装”按钮时才装——点击发生在 Activity 前台，
     * 走的是和手动安装同一条已验证能走通的系统链路。
     */
    public interface DownloadListener extends Listener {
        void onDownloaded(File apkFile);
    }

    /** 安装结果记分（接收器收到结果时写，供看门狗判断“有没有回音”）。 */
    private static final String PREFS_INSTALL = "xr_update_install";
    private static final String KEY_RESULT_PREFIX = "result_";
    /** 提交后等结果的上限：30 秒没回音就明说，不再静默卡住。 */
    private static final long WATCHDOG_MS = 30_000L;
    private static final String INSTALL_LOG_NAME = "update-install.log";

    // v2.0.31：安装终态回写前台页面（修缺陷 4——“只有气泡消息，控件不更新”）。
    /** 终态广播 action（页面动态注册；setPackage 限本应用）。 */
    public static final String ACTION_INSTALL_UI_RESULT =
            "com.tim.xrscriptcapture.INSTALL_UI_RESULT";
    public static final String EXTRA_INSTALL_OK = "install_ok";
    public static final String EXTRA_INSTALL_MSG = "install_msg";
    /** 最后一笔终态持久化，供页面在广播到达时不在前台的兜底。 */
    private static final String KEY_LAST_UI_RESULT = "last_ui_result";
    private static final String KEY_LAST_UI_RESULT_MSG = "last_ui_result_msg";

    /** 记一笔安装日志（updates/update-install.log，带时间；失败可查）。 */
    static void logInstallStep(Context context, String step) {
        try {
            File dir = new File(context.getExternalFilesDir("updates"), "");
            if (dir != null && !dir.exists()) {
                dir.mkdirs();
            }
            if (dir == null) {
                return;
            }
            String ts = new SimpleDateFormat("MM-dd HH:mm:ss", Locale.getDefault())
                    .format(new Date());
            BufferedWriter w = new BufferedWriter(
                    new FileWriter(new File(dir, INSTALL_LOG_NAME), true));
            try {
                w.write(ts + " " + step);
                w.newLine();
            } finally {
                w.close();
            }
        } catch (Exception ignored) {
        }
    }

    /** 接收器收到安装结果时记一笔（会话 id → 结果），看门狗靠它判断有没有回音。 */
    static void markInstallResult(Context context, int sessionId, String status) {
        try {
            SharedPreferences prefs = context.getSharedPreferences(
                    PREFS_INSTALL, Context.MODE_PRIVATE);
            prefs.edit().putString(KEY_RESULT_PREFIX + sessionId, status).apply();
        } catch (Exception ignored) {
        }
        logInstallStep(context, "session " + sessionId + " result: " + status);
    }

    /** 该会话收到过安装结果没有。 */
    static boolean hasInstallResult(Context context, int sessionId) {
        try {
            SharedPreferences prefs = context.getSharedPreferences(
                    PREFS_INSTALL, Context.MODE_PRIVATE);
            return prefs.contains(KEY_RESULT_PREFIX + sessionId);
        } catch (Exception e) {
            return false;
        }
    }

    /** v2.0.31：把安装终态持久化并发应用内广播，前台页面据此把横幅/状态行刷成终态。 */
    static void postInstallUiResult(Context context, boolean ok, String msg) {
        try {
            SharedPreferences prefs = context.getSharedPreferences(
                    PREFS_INSTALL, Context.MODE_PRIVATE);
            prefs.edit().putBoolean(KEY_LAST_UI_RESULT, ok)
                    .putString(KEY_LAST_UI_RESULT_MSG, msg == null ? "" : msg).apply();
        } catch (Exception ignored) {
        }
        try {
            Intent ui = new Intent(ACTION_INSTALL_UI_RESULT);
            ui.setPackage(context.getPackageName());
            ui.putExtra(EXTRA_INSTALL_OK, ok);
            ui.putExtra(EXTRA_INSTALL_MSG, msg == null ? "" : msg);
            context.sendBroadcast(ui);
        } catch (Exception ignored) {
        }
    }

    /** v2.0.31：开新一轮下载时清掉旧终态，避免 onResume 用上次的失败/成功盖住新进度。 */
    public static void clearLastUiResult(Context context) {
        try {
            context.getSharedPreferences(PREFS_INSTALL, Context.MODE_PRIVATE).edit()
                    .remove(KEY_LAST_UI_RESULT).remove(KEY_LAST_UI_RESULT_MSG).apply();
        } catch (Exception ignored) {
        }
    }

    /** v2.0.31：页面回前台时读最后一笔终态（广播可能错过）。返回 null 表示还没有终态。 */
    public static String getLastUiResult(Context context) {
        try {
            SharedPreferences prefs = context.getSharedPreferences(
                    PREFS_INSTALL, Context.MODE_PRIVATE);
            if (!prefs.contains(KEY_LAST_UI_RESULT)) {
                return null;
            }
            boolean ok = prefs.getBoolean(KEY_LAST_UI_RESULT, false);
            String msg = prefs.getString(KEY_LAST_UI_RESULT_MSG, "");
            return (ok ? "安装成功" : "安装失败")
                    + (msg == null || msg.isEmpty() ? "" : "：" + msg);
        } catch (Exception e) {
            return null;
        }
    }

    /** 入口：activity 用来弹 Toast/开授权页/发安装 intent。 */
    public static void downloadAndInstall(final Activity activity, final String apkUrl,
                                          final String version, final Listener listener) {
        if (activity == null || activity.isFinishing()) {
            return;
        }
        if (apkUrl == null || apkUrl.isEmpty()) {
            openReleasePage(activity, null);
            if (listener != null) {
                listener.onFinished(false);
            }
            return;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                && !activity.getPackageManager().canRequestPackageInstalls()) {
            Toast.makeText(activity, "请先允许“安装未知应用”，再回来点下载并安装",
                    Toast.LENGTH_LONG).show();
            try {
                Intent intent = new Intent(
                        Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.parse("package:" + activity.getPackageName()));
                activity.startActivity(intent);
            } catch (Exception e) {
                Toast.makeText(activity, "无法打开授权页，请在系统设置里允许本应用安装未知应用",
                        Toast.LENGTH_LONG).show();
            }
            if (listener != null) {
                listener.onFinished(false);
            }
            return;
        }
        postStatus(activity, listener, "下载中 0%");
        final String url = apkUrl;
        new Thread(new Runnable() {
            @Override
            public void run() {
                File apkFile = null;
                String error = null;
                try {
                    apkFile = downloadApk(activity, url, version, listener);
                } catch (Exception e) {
                    error = e.getMessage();
                }
                final File file = apkFile;
                final String err = error;
                // v2.0.28：安装改后台线程跑。2.0.26 是在主线程调 installDownloadedApk，
                // 会话写 11MB+fsync 全占主线程，Activity 一销毁/切后台就容易卡在
                // “下载完成，正在打开安装”没下文。后台线程跑安装，不依赖界面活着。
                if (file == null) {
                    postStatus(activity, listener, "下载失败，请稍后再试"
                            + (err == null || err.isEmpty() ? "" : "（" + err + "）"));
                    postFinished(activity, listener, false);
                    return;
                }
                postStatus(activity, listener, "下载完成，正在打开安装…");
                logInstallStep(activity, "downloaded " + file.getName()
                        + " (" + file.length() + " bytes)");
                // v2.0.33：页面要求“下载完弹对话框、用户点安装再装”时，这里只把文件
                // 交回去，不提交会话。安装由用户点击时调 installDownloadedApk 触发。
                if (listener instanceof DownloadListener) {
                    final File downloaded = file;
                    activity.runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            if (activity.isFinishing()) {
                                return;
                            }
                            ((DownloadListener) listener).onDownloaded(downloaded);
                        }
                    });
                    return;
                }
                new Thread(new Runnable() {
                    @Override
                    public void run() {
                        installDownloadedApk(activity, file, listener);
                    }
                }, "xr-update-install").start();
            }
        }, "xr-update-download").start();
    }

    /**
     * v2.0.33：用户在“下载完成”对话框里点了“安装”时调用。此时 Activity 一定在
     * 前台，所以主路直接走 FileProvider ACTION_VIEW 交给系统安装器——这和用户
     * 从文件管理器手动安装是同一条链路（2.0.32 实测该链路能完整走到确认页）。
     * 会话 API 不再作主路：它的 PENDING_USER_ACTION 结果由广播接收器接收，
     * 接收器是后台身份，拉确认界面会被后台启动限制 abort。
     *
     * FileProvider 打不开时（分身等场景 content URI 读不到）回落到会话安装。
     */
    public static void installDownloadedApk(Activity activity, File apkFile,
                                            Listener listener) {
        if (activity == null || activity.isFinishing() || apkFile == null
                || !apkFile.exists()) {
            if (listener != null) {
                listener.onFinished(false);
            }
            return;
        }
        logInstallStep(activity, "user clicked install: " + apkFile.getName());
        postStatus(activity, listener, "正在打开系统安装器…");
        if (!installViaIntent(activity, apkFile, listener)) {
            postStatus(activity, listener, "系统安装器打不开，改走会话安装…");
            installViaSession(activity, apkFile, listener);
        }
    }

    /** 下 APK：走 RepoUploader 同一套代理/超时；302 跳转手动跟（显式代理要每跳
     * 都带上，HttpURLConnection 的自动跟跳不保证用同一个代理）。 */
    private static File downloadApk(Activity activity, String apkUrl, String version,
                                    final Listener listener) throws Exception {
        File dir = new File(activity.getExternalFilesDir("updates"), "");
        if (!dir.exists() && !dir.mkdirs()) {
            throw new Exception("无法创建下载目录");
        }
        String fileName = "xr-script-capture-"
                + (version == null || version.isEmpty() ? "latest" : version) + ".apk";
        File outFile = new File(dir, fileName);
        String url = apkUrl;
        HttpURLConnection conn = null;
        InputStream in = null;
        OutputStream out = null;
        try {
            for (int hop = 0; hop < 5; hop++) {
                conn = RepoUploader.openGet(url, null);
                conn.setInstanceFollowRedirects(false);
                int code = conn.getResponseCode();
                if (code == HttpURLConnection.HTTP_MOVED_PERM
                        || code == HttpURLConnection.HTTP_MOVED_TEMP
                        || code == HttpURLConnection.HTTP_SEE_OTHER
                        || code == 307 || code == 308) {
                    String loc = conn.getHeaderField("Location");
                    conn.disconnect();
                    conn = null;
                    if (loc == null || loc.isEmpty()) {
                        throw new Exception("下载跳转无地址");
                    }
                    url = loc;
                    continue;
                }
                if (code != HttpURLConnection.HTTP_OK) {
                    throw new Exception("HTTP " + code);
                }
                break;
            }
            if (conn == null) {
                throw new Exception("跳转次数过多");
            }
            long total = conn.getContentLengthLong();
            in = conn.getInputStream();
            out = new FileOutputStream(outFile);
            byte[] buf = new byte[8192];
            long done = 0;
            int lastPct = -1;
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
                done += n;
                if (total > 0) {
                    int pct = (int) Math.min(100, done * 100 / total);
                    if (pct != lastPct && pct % 5 == 0) {
                        lastPct = pct;
                        final int p = pct;
                        activity.runOnUiThread(new Runnable() {
                            @Override
                            public void run() {
                                if (!activity.isFinishing()) {
                                    postStatus(activity, listener, "下载中 " + p + "%");
                                }
                            }
                        });
                    }
                }
            }
            out.flush();
            if (total > 0 && done < total) {
                throw new Exception("下载不完整");
            }
            return outFile;
        } finally {
            if (out != null) {
                try {
                    out.close();
                } catch (Exception ignored) {
                }
            }
            if (in != null) {
                try {
                    in.close();
                } catch (Exception ignored) {
                }
            }
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    /**
     * v2.0.26：调系统安装器装下好的 APK。
     *
     * 主路是 PackageInstaller 会话 API：应用自己把 APK 流写进安装会话再提交，
     * 不依赖别的进程读文件。2.0.24 的 FileProvider content:// 方式在分身（999
     * 用户）上起不来——系统安装器读不到分身应用的 content URI，下载完静默失败，
     * 所以改走会话。会话建不起来时（如极老系统）才回落到 FileProvider intent。
     * 安装结果（成功/失败/需用户确认）由 InstallResultReceiver 收并 Toast。
     */
    private static void installDownloadedApk(Activity activity, File apkFile,
                                             Listener listener) {
        if (installViaSession(activity, apkFile, listener)) {
            return;
        }
        installViaIntent(activity, apkFile, listener);
    }

    /** 会话 API 安装：建会话 → 把 APK 流写进去 → 提交（系统弹确认/报结果）。 */
    private static boolean installViaSession(Activity activity, File apkFile,
                                             Listener listener) {
        android.content.pm.PackageInstaller installer =
                activity.getPackageManager().getPackageInstaller();
        android.content.pm.PackageInstaller.Session session = null;
        int sessionId = -1;
        try {
            android.content.pm.PackageInstaller.SessionParams params =
                    new android.content.pm.PackageInstaller.SessionParams(
                            android.content.pm.PackageInstaller.SessionParams.MODE_FULL_INSTALL);
            sessionId = installer.createSession(params);
            logInstallStep(activity, "session " + sessionId + " created");
            session = installer.openSession(sessionId);
            java.io.InputStream in = null;
            java.io.OutputStream out = null;
            try {
                in = new java.io.FileInputStream(apkFile);
                out = session.openWrite("package", 0, apkFile.length());
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) != -1) {
                    out.write(buf, 0, n);
                }
                session.fsync(out);
            } finally {
                if (out != null) {
                    try {
                        out.close();
                    } catch (Exception ignored) {
                    }
                }
                if (in != null) {
                    try {
                        in.close();
                    } catch (Exception ignored) {
                    }
                }
            }
            logInstallStep(activity, "session " + sessionId + " wrote "
                    + apkFile.length() + " bytes");
            Intent resultIntent = new Intent(InstallResultReceiver.ACTION_INSTALL_RESULT);
            resultIntent.setPackage(activity.getPackageName());
            int flags = android.app.PendingIntent.FLAG_UPDATE_CURRENT;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                flags |= android.app.PendingIntent.FLAG_MUTABLE;
            }
            android.app.PendingIntent pending = android.app.PendingIntent.getBroadcast(
                    activity, sessionId, resultIntent, flags);
            session.commit(pending.getIntentSender());
            logInstallStep(activity, "session " + sessionId + " committed");
            postFinished(activity, listener, true);
            // v2.0.28 看门狗：提交后 30 秒还没收到安装结果（接收器会记一笔），
            // 就明说“安装没有回音”，让用户点横幅重试/手动安装，不再静默卡住。
            startInstallWatchdog(activity, sessionId, apkFile, listener);
            return true;
        } catch (Exception e) {
            if (session != null) {
                try {
                    session.abandon();
                } catch (Exception ignored) {
                }
            }
            logInstallStep(activity, "session " + sessionId + " failed: " + e);
            postStatus(activity, listener, "会话安装失败，改走系统安装器（"
                    + (e.getMessage() == null ? "" : e.getMessage()) + "）");
            return false;
        } finally {
            if (session != null) {
                try {
                    session.close();
                } catch (Exception ignored) {
                }
            }
        }
    }

    /** 看门狗：提交后 WATCHDOG_MS 还没收到安装结果，就明说没回音（不再静默卡住）。 */
    private static void startInstallWatchdog(final Activity activity, final int sessionId,
                                             final File apkFile, final Listener listener) {
        final Context appContext = activity.getApplicationContext();
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    Thread.sleep(WATCHDOG_MS);
                } catch (InterruptedException ignored) {
                    return;
                }
                if (hasInstallResult(appContext, sessionId)) {
                    return;
                }
                logInstallStep(appContext, "session " + sessionId
                        + " no result in " + (WATCHDOG_MS / 1000) + "s");
                postStatus(activity, listener, "安装没有回音（系统没回结果），"
                        + "请点横幅重试，或到设置里手动安装");
                postFinished(activity, listener, false);
            }
        }, "xr-update-watchdog").start();
    }

    /** FileProvider content:// URI 交给系统安装器（主用户上能用）。返回是否成功拉起。 */
    private static boolean installViaIntent(Activity activity, File apkFile,
                                            Listener listener) {
        try {
            logInstallStep(activity, "open installer via FileProvider: "
                    + apkFile.getName());
            Uri uri = FileProvider.getUriForFile(
                    activity, activity.getPackageName() + ".fileprovider", apkFile);
            Intent intent = new Intent(Intent.ACTION_VIEW);
            intent.setDataAndType(uri, "application/vnd.android.package-archive");
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            activity.startActivity(intent);
            postFinished(activity, listener, true);
            return true;
        } catch (Exception e) {
            logInstallStep(activity, "FileProvider intent failed: " + e);
            return false;
        }
    }

    /** 打开 Release 页（没 APK 直链时的回落；releaseUrl 为空则打开 Releases 首页）。 */
    public static void openReleasePage(Activity activity, String releaseUrl) {
        String url = releaseUrl == null || releaseUrl.isEmpty()
                ? "https://github.com/" + AppUpdateChecker.UPDATE_REPO + "/releases"
                : releaseUrl;
        try {
            activity.startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (Exception e) {
            Toast.makeText(activity, "无法打开浏览器：" + url, Toast.LENGTH_LONG).show();
        }
    }

    /** 状态回调：v2.0.28 起安装在后台线程跑，这里一律转回主线程再调 listener。 */
    private static void postStatus(final Activity activity, final Listener listener,
                                   final String text) {
        if (activity == null || listener == null) {
            return;
        }
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (activity.isFinishing()) {
                    return;
                }
                listener.onStatus(text);
            }
        });
    }

    /** 完成回调：同 postStatus，一律转回主线程。 */
    private static void postFinished(final Activity activity, final Listener listener,
                                     final boolean ok) {
        if (activity == null || listener == null) {
            return;
        }
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (activity.isFinishing()) {
                    return;
                }
                listener.onFinished(ok);
            }
        });
    }
}
