package com.tim.xrscriptcapture;

import android.content.Context;
import android.content.SharedPreferences;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.nio.charset.StandardCharsets;

/**
 * v2.0.18：应用自更新检查。
 *
 * 查 TimouL/xr-script-capture 的 GitHub Releases（公开库，不需要 token），
 * 取最高的非草稿 / 非预发布版本号，与 BuildConfig.VERSION_NAME 比。
 * 走 RepoUploader 同一套 HTTP 路径（代理开关 + 地址复用上传设置里的
 * 127.0.0.1:7890；请求头 Accept + User-Agent + 15s/30s 超时）。
 * v2.0.24：有新版时返回 Release 里 APK 资产的下载链接，设置页应用内下载后
 * 调系统安装；Release 里没有 APK 资产时回落到打开 Release 页。
 *
 * 结果三档（与 Sesame 的 GitHubUpdateChecker 同款语义）：
 * FOUND 有新版 / UP_TO_DATE 已是最新 / FAILED 检测失败（网络异常、
 * 解析失败、无正式版）。checkUpdateWithResult 无论结果如何都回调一次
 * （后台线程，调用方切主线程）；checkUpdate 只在 FOUND 时回调。
 */
public final class AppUpdateChecker {

    private AppUpdateChecker() {
    }

    /** 工具的 GitHub 仓库（公开）。 */
    public static final String UPDATE_REPO = "TimouL/xr-script-capture";
    private static final String RELEASES_API =
            "https://api.github.com/repos/" + UPDATE_REPO + "/releases";
    private static final String FALLBACK_RELEASES_URL =
            "https://github.com/" + UPDATE_REPO + "/releases";

    private static final String PREFS = "xr_capture_prefs";
    private static final String KEY_CHECK_ON_LAUNCH = "check_update_on_launch";
    private static final String KEY_LAST_KNOWN_LATEST = "last_known_latest_version";
    // v2.0.31：更新详情持久化——设置页冷启动时据此重建直链，修“下载并安装按钮恒隐藏”。
    private static final String KEY_LAST_RELEASE_URL = "last_release_url";
    private static final String KEY_LAST_APK_URL = "last_apk_url";
    private static final String KEY_LAST_RELEASE_NOTES = "last_release_notes";

    public enum UpdateCheckResult {
        FOUND,
        UP_TO_DATE,
        FAILED
    }

    /** 检查结果（含最新版信息；FAILED 时 latestVersion 为空；apkDownloadUrl
     * 为空表示该 Release 没挂 APK 资产，设置页回落到打开 Release 页）。 */
    public static final class Result {
        public final UpdateCheckResult status;
        public final String latestVersion;
        public final String releaseUrl;
        public final String releaseNotes;
        public final String apkDownloadUrl;

        Result(UpdateCheckResult status, String latestVersion,
               String releaseUrl, String releaseNotes, String apkDownloadUrl) {
            this.status = status;
            this.latestVersion = latestVersion;
            this.releaseUrl = releaseUrl;
            this.releaseNotes = releaseNotes;
            this.apkDownloadUrl = apkDownloadUrl == null ? "" : apkDownloadUrl;
        }
    }

    public interface UpdateCheckCallback {
        void onResult(Result result);
    }

    /** 启动时是否自动检查更新（默认开；设置页可关）。 */
    public static boolean isCheckOnLaunchEnabled(Context context) {
        SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        return prefs.getBoolean(KEY_CHECK_ON_LAUNCH, true);
    }

    public static void setCheckOnLaunchEnabled(Context context, boolean enabled) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putBoolean(KEY_CHECK_ON_LAUNCH, enabled).apply();
    }

    /** 上次查到的最新版本号（供设置页显示；没有返回空串）。 */
    public static String getLastKnownLatest(Context context) {
        SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        return prefs.getString(KEY_LAST_KNOWN_LATEST, "");
    }

    private static void saveLastKnownLatest(Context context, String version) {
        if (version == null || version.isEmpty()) {
            return;
        }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putString(KEY_LAST_KNOWN_LATEST, version).apply();
    }

    /** v2.0.31：有新版时把 releaseUrl/apkUrl/说明一并持久化，供设置页冷启动重建。 */
    private static void saveFoundDetails(Context context, Result result) {
        if (result == null || result.status != UpdateCheckResult.FOUND) {
            return;
        }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putString(KEY_LAST_RELEASE_URL, result.releaseUrl == null ? "" : result.releaseUrl)
                .putString(KEY_LAST_APK_URL, result.apkDownloadUrl == null ? "" : result.apkDownloadUrl)
                .putString(KEY_LAST_RELEASE_NOTES, result.releaseNotes == null ? "" : result.releaseNotes)
                .apply();
    }

    /** v2.0.31：上次查到新版时的 Release 页地址（冷启动重建用；无则空串）。 */
    public static String getLastReleaseUrl(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(KEY_LAST_RELEASE_URL, "");
    }

    /** v2.0.31：上次查到新版时的 APK 直链（冷启动重建用；无则空串）。 */
    public static String getLastApkUrl(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(KEY_LAST_APK_URL, "");
    }

    /** v2.0.31：上次查到新版时的更新说明（冷启动重建用；无则空串）。 */
    public static String getLastReleaseNotes(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(KEY_LAST_RELEASE_NOTES, "");
    }

    /** 后台线程检测更新；无论结果如何都回调一次。 */
    public static void checkUpdateWithResult(final Context context,
                                             final UpdateCheckCallback callback) {
        final Context appContext = context.getApplicationContext();
        new Thread(new Runnable() {
            @Override
            public void run() {
                Result result = doCheck(appContext);
                if (callback != null) {
                    callback.onResult(result);
                }
            }
        }, "app-update-check").start();
    }

    /** 后台线程检测更新；只在发现新版时回调（启动自动检查用）。 */
    public static void checkUpdate(final Context context,
                                   final UpdateCheckCallback callback) {
        checkUpdateWithResult(context, new UpdateCheckCallback() {
            @Override
            public void onResult(Result result) {
                if (result.status == UpdateCheckResult.FOUND && callback != null) {
                    callback.onResult(result);
                }
            }
        });
    }

    private static Result doCheck(Context context) {
        String currentVersion = BuildConfig.VERSION_NAME;
        if (currentVersion == null || currentVersion.isEmpty()) {
            return new Result(UpdateCheckResult.FAILED, "", "", "", "");
        }
        HttpURLConnection conn = null;
        try {
            conn = RepoUploader.openGet(RELEASES_API, null);
            int code = conn.getResponseCode();
            if (code != HttpURLConnection.HTTP_OK) {
                return new Result(UpdateCheckResult.FAILED, "", "", "", "");
            }
            String json = readAll(conn.getInputStream());
            String newestVersion = null;
            String newestUrl = null;
            String newestNotes = null;
            String newestApkUrl = "";
            // 用 org.json 正经解析：GitHub 的 release 对象里 html_url 在
            // tag_name 之前，按 tag_name 切片会漏掉 html_url（之前的手写
            // 做法就是这么丢的，URL 只能回落到 releases 首页）。
            org.json.JSONArray releases = new org.json.JSONArray(json);
            for (int i = 0; i < releases.length(); i++) {
                org.json.JSONObject rel = releases.optJSONObject(i);
                if (rel == null) {
                    continue;
                }
                if (rel.optBoolean("draft", false)
                        || rel.optBoolean("prerelease", false)) {
                    continue;
                }
                String version = stripV(rel.optString("tag_name", ""));
                if (version == null || version.isEmpty()
                        || parseVersion(version) == null) {
                    continue;
                }
                if (newestVersion == null
                        || compareVersions(version, newestVersion) > 0) {
                    newestVersion = version;
                    newestUrl = rel.optString("html_url", "");
                    newestNotes = rel.optString("body", "");
                    newestApkUrl = findApkAssetUrl(rel, version);
                }
            }
            if (newestVersion == null) {
                return new Result(UpdateCheckResult.FAILED, "", "", "", "");
            }
            saveLastKnownLatest(context, newestVersion);
            if (isUpdateAvailable(currentVersion, newestVersion)) {
                String url = (newestUrl == null || newestUrl.isEmpty())
                        ? FALLBACK_RELEASES_URL : newestUrl;
                Result found = new Result(UpdateCheckResult.FOUND, newestVersion, url,
                        newestNotes == null ? "" : newestNotes, newestApkUrl);
                saveFoundDetails(context, found);
                return found;
            }
            return new Result(UpdateCheckResult.UP_TO_DATE, newestVersion, "", "", "");
        } catch (Exception ignored) {
            return new Result(UpdateCheckResult.FAILED, "", "", "", "");
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    /** 在 Release 的 assets 里找 APK：优先名字里带本版号的 .apk，否则取第一个
     * .apk；都没有返回空串（设置页回落到打开 Release 页）。 */
    private static String findApkAssetUrl(org.json.JSONObject rel, String version) {
        org.json.JSONArray assets = rel.optJSONArray("assets");
        if (assets == null) {
            return "";
        }
        String firstApk = "";
        for (int i = 0; i < assets.length(); i++) {
            org.json.JSONObject a = assets.optJSONObject(i);
            if (a == null) {
                continue;
            }
            String name = a.optString("name", "");
            if (!name.toLowerCase(java.util.Locale.ROOT).endsWith(".apk")) {
                continue;
            }
            String url = a.optString("browser_download_url", "");
            if (url.isEmpty()) {
                continue;
            }
            if (firstApk.isEmpty()) {
                firstApk = url;
            }
            if (version != null && !version.isEmpty() && name.contains(version)) {
                return url;
            }
        }
        return firstApk;
    }

    private static String readAll(InputStream in) throws Exception {
        BufferedReader r = new BufferedReader(
                new InputStreamReader(in, StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        char[] buf = new char[4096];
        int n;
        while ((n = r.read(buf)) != -1) {
            sb.append(buf, 0, n);
        }
        return sb.toString();
    }

    private static String stripV(String tag) {
        if (tag == null) {
            return null;
        }
        return tag.startsWith("v") || tag.startsWith("V") ? tag.substring(1) : tag;
    }

    /** "2.0.18" -> {2,0,18}；非法返回 null。 */
    private static int[] parseVersion(String v) {
        if (v == null || v.isEmpty()) {
            return null;
        }
        String core = v.split("[-+]", 2)[0];
        String[] parts = core.split("\\.");
        int[] out = new int[parts.length];
        for (int i = 0; i < parts.length; i++) {
            try {
                out[i] = Integer.parseInt(parts[i]);
            } catch (NumberFormatException ignored) {
                return null;
            }
        }
        return out;
    }

    /** 版本比较：a > b 返回正数，相等 0，a < b 负数。 */
    /** 两个点分版本号比较（a > b 返回正数；设置页判断“有没有新版”用）。 */
    public static int compareVersions(String a, String b) {
        int[] av = parseVersion(a);
        int[] bv = parseVersion(b);
        if (av == null && bv == null) return 0;
        if (av == null) return -1;
        if (bv == null) return 1;
        int len = Math.max(av.length, bv.length);
        for (int i = 0; i < len; i++) {
            int x = i < av.length ? av[i] : 0;
            int y = i < bv.length ? bv[i] : 0;
            if (x != y) {
                return x - y;
            }
        }
        return 0;
    }

    private static boolean isUpdateAvailable(String current, String newest) {
        return compareVersions(newest, current) > 0;
    }
}
