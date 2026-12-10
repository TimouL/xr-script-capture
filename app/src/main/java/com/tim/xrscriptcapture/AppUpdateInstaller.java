package com.tim.xrscriptcapture;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.provider.Settings;
import android.widget.Toast;

import androidx.core.content.FileProvider;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;

/**
 * v2.0.24：应用内更新安装器（主页面横幅/弹窗与设置页共用，同一份逻辑）。
 * v2.0.26：安装主路改成 PackageInstaller 会话 API（见 installDownloadedApk）。
 *
 * 流程：有 APK 直链 → 检查“安装未知应用”授权（没给先引导去系统设置里开一次）
 * → 后台下载（走 RepoUploader 同一套代理/超时，302 跳转手动跟，每跳都带代理）
 * → 会话安装（应用自己把 APK 流写进安装会话再提交，系统弹确认；结果由
 * InstallResultReceiver 收并 Toast）。会话建不起来时回落到 FileProvider
 * intent。没 APK 直链时回落到打开 Release 页。
 * 绝不静默安装：系统安装确认必须用户自己点；安装器打不开、下不下来都只报
 * 状态，不崩、不重试。
 */
public final class AppUpdateInstaller {

    private AppUpdateInstaller() {
    }

    /** 进度与结果回调（都在主线程）。 */
    public interface Listener {
        void onStatus(String text);

        void onFinished(boolean ok);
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
                activity.runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (activity.isFinishing()) {
                            return;
                        }
                        if (file == null) {
                            postStatus(activity, listener, "下载失败，请稍后再试"
                                    + (err == null || err.isEmpty() ? "" : "（" + err + "）"));
                            if (listener != null) {
                                listener.onFinished(false);
                            }
                            return;
                        }
                        postStatus(activity, listener, "下载完成，正在打开安装…");
                        installDownloadedApk(activity, file, listener);
                    }
                });
            }
        }, "xr-update-download").start();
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
            Intent resultIntent = new Intent(InstallResultReceiver.ACTION_INSTALL_RESULT);
            resultIntent.setPackage(activity.getPackageName());
            int flags = android.app.PendingIntent.FLAG_UPDATE_CURRENT;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                flags |= android.app.PendingIntent.FLAG_MUTABLE;
            }
            android.app.PendingIntent pending = android.app.PendingIntent.getBroadcast(
                    activity, sessionId, resultIntent, flags);
            session.commit(pending.getIntentSender());
            if (listener != null) {
                listener.onFinished(true);
            }
            return true;
        } catch (Exception e) {
            if (session != null) {
                try {
                    session.abandon();
                } catch (Exception ignored) {
                }
            }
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

    /** 兜底：FileProvider content:// URI 交给系统安装器（2.0.24 的老路；主用户上能用）。 */
    private static void installViaIntent(Activity activity, File apkFile,
                                         Listener listener) {
        try {
            Uri uri = FileProvider.getUriForFile(
                    activity, activity.getPackageName() + ".fileprovider", apkFile);
            Intent intent = new Intent(Intent.ACTION_VIEW);
            intent.setDataAndType(uri, "application/vnd.android.package-archive");
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            activity.startActivity(intent);
            if (listener != null) {
                listener.onFinished(true);
            }
        } catch (Exception e) {
            postStatus(activity, listener, "无法打开安装器：" + e.getMessage());
            if (listener != null) {
                listener.onFinished(false);
            }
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

    private static void postStatus(Activity activity, Listener listener, String text) {
        if (listener != null) {
            listener.onStatus(text);
        }
    }
}
