package com.tim.xrscriptcapture;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Writes captured scripts to the shared dir and keeps an index.
 *
 * Dir: /sdcard/Android/media/com.eg.android.AlipayGphone/XRScriptCapture/
 * (Alipay's own external media dir — the module runs inside Alipay's
 * process, so it can write here natively.)
 *
 * Files: <sanitized-name>_<md5-8>.<js|bin>
 * Index: index.jsonl, one JSON object per line:
 *   {time, timeStr, hook, name, size, md5, kind, file}
 * kind: "js" (readable text), "bin" (suspected bytecode), "trigger" (rj3.E
 * event, no file).
 */
public final class CaptureStore {

    private CaptureStore() {
    }

    public static final File DIR = new File(
            "/sdcard/Android/media/com.eg.android.AlipayGphone/XRScriptCapture");
    private static final File INDEX = new File(DIR, "index.jsonl");
    /** Human-readable module diary, shown in the app's diagnostics view. */
    private static final File STATUS = new File(DIR, "status.log");
    private static final int MAX_STATUS_LINES = 200;

    /** Re-entry guard: file I/O inside a class-load hook must not re-log. */
    private static final ThreadLocal<Boolean> writingStatus = new ThreadLocal<>();

    /** Append one diagnostics line ("HH:mm:ss msg") to status.log. Never throws. */
    public static void status(String msg) {
        if (msg == null || Boolean.TRUE.equals(writingStatus.get())) {
            return;
        }
        writingStatus.set(Boolean.TRUE);
        synchronized (CaptureStore.class) {
            try {
                if (!DIR.exists() && !DIR.mkdirs() && !DIR.exists()) {
                    return; // not writable from this process (e.g. not Alipay)
                }
                String line = TS.format(new Date()) + " " + msg + "\n";
                // Cap the file: rewrite with only the tail when it grows past the limit.
                if (STATUS.exists() && STATUS.length() > 64 * 1024) {
                    String tail = readTail(STATUS, MAX_STATUS_LINES / 2);
                    try (OutputStreamWriter w = new OutputStreamWriter(
                            new FileOutputStream(STATUS, false), StandardCharsets.UTF_8)) {
                        w.write(tail);
                    }
                }
                try (OutputStreamWriter w = new OutputStreamWriter(
                        new FileOutputStream(STATUS, true), StandardCharsets.UTF_8)) {
                    w.write(line);
                }
            } catch (Throwable ignored) {
            } finally {
                writingStatus.set(Boolean.FALSE);
            }
        }
    }

    /** Last N lines of status.log for the diagnostics view ("" when none). */
    public static String readStatus(int maxLines) {
        if (!STATUS.exists()) {
            return "";
        }
        return readTail(STATUS, maxLines);
    }

    private static String readTail(File f, int maxLines) {
        try (BufferedReader r = new BufferedReader(
                new InputStreamReader(new FileInputStream(f), StandardCharsets.UTF_8))) {
            java.util.ArrayDeque<String> q = new java.util.ArrayDeque<>();
            String line;
            while ((line = r.readLine()) != null) {
                q.addLast(line);
                while (q.size() > maxLines) {
                    q.removeFirst();
                }
            }
            StringBuilder sb = new StringBuilder();
            for (String l : q) {
                sb.append(l).append('\n');
            }
            return sb.toString();
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static final Set<String> seenMd5 = new HashSet<>();
    private static final Map<String, Long> lastTrigger = new HashMap<>();
    private static boolean indexLoaded = false;

    private static final SimpleDateFormat TS =
            new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault());

    /** Capture raw bytes (from p01.b / getModuleBytecode / execute). */
    public static void capture(String hook, String name, byte[] data) {
        if (data == null || data.length == 0) {
            return;
        }
        synchronized (CaptureStore.class) {
            try {
                ensureDir();
                String md5 = md5Hex(data);
                if (!seenMd5.add(md5)) {
                    return; // already captured
                }
                boolean text = looksLikeText(data);
                String ext = text ? "js" : "bin";
                String fileName = fileNameFor(name, md5, ext);
                writeFile(new File(DIR, fileName), data);
                appendIndex(hook, name, data.length, md5, text ? "js" : "bin", fileName);
            } catch (Throwable t) {
                HookEntry.log("capture failed (" + hook + "): " + t);
            }
        }
    }

    /** Capture a String (from QuickJS compile/evaluate or decode helpers). */
    public static void captureText(String hook, String name, String text) {
        if (text == null || text.isEmpty()) {
            return;
        }
        try {
            capture(hook, name, text.getBytes(StandardCharsets.UTF_8));
        } catch (Throwable ignored) {
        }
    }

    /** Record an rj3.E trigger event (no bytes, no file). At most one entry
     * per script name per 60 s to keep the index readable. */
    public static void logTrigger(String hook, String name) {
        if (name == null) {
            name = "";
        }
        synchronized (CaptureStore.class) {
            try {
                ensureDir();
                long now = System.currentTimeMillis();
                Long last = lastTrigger.get(name);
                if (last != null && now - last < 60_000L) {
                    return;
                }
                lastTrigger.put(name, now);
                appendIndex(hook, name, 0, "", "trigger", "");
            } catch (Throwable ignored) {
            }
        }
    }

    // ---- internals ----

    private static void ensureDir() {
        if (!indexLoaded) {
            indexLoaded = true;
            loadSeenFromIndex();
        }
        if (!DIR.exists()) {
            DIR.mkdirs();
        }
    }

    /** Rebuild the dedup set from previous runs' index so a restart does not
     * re-dump scripts captured earlier. */
    private static void loadSeenFromIndex() {
        if (!INDEX.exists()) {
            return;
        }
        try (BufferedReader r = new BufferedReader(
                new InputStreamReader(new FileInputStream(INDEX), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) {
                String md5 = extractField(line, "md5");
                if (md5 != null && !md5.isEmpty()) {
                    seenMd5.add(md5);
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static String extractField(String json, String key) {
        String needle = "\"" + key + "\":\"";
        int i = json.indexOf(needle);
        if (i < 0) {
            return null;
        }
        int start = i + needle.length();
        int end = json.indexOf('"', start);
        return end > start ? json.substring(start, end) : null;
    }

    private static void writeFile(File f, byte[] data) throws Exception {
        try (FileOutputStream out = new FileOutputStream(f)) {
            out.write(data);
        }
    }

    private static void appendIndex(String hook, String name, int size,
                                    String md5, String kind, String file) throws Exception {
        long now = System.currentTimeMillis();
        String line = "{\"time\":" + now
                + ",\"timeStr\":\"" + TS.format(new Date(now)) + "\""
                + ",\"hook\":\"" + esc(hook) + "\""
                + ",\"name\":\"" + esc(name == null ? "" : name) + "\""
                + ",\"size\":" + size
                + ",\"md5\":\"" + md5 + "\""
                + ",\"kind\":\"" + kind + "\""
                + ",\"file\":\"" + esc(file) + "\"}\n";
        try (OutputStreamWriter w = new OutputStreamWriter(
                new FileOutputStream(INDEX, true), StandardCharsets.UTF_8)) {
            w.write(line);
        }
    }

    private static String fileNameFor(String name, String md5, String ext) {
        String base = name == null ? "" : name.replaceAll("[^A-Za-z0-9._-]+", "_");
        if (base.isEmpty()) {
            base = "script";
        }
        if (base.length() > 60) {
            base = base.substring(0, 60);
        }
        return base + "_" + md5.substring(0, 8) + "." + ext;
    }

    /** Heuristic: decode as UTF-8 and check the share of control chars.
     * Script source is plain text; compiled QuickJS bytecode is binary. */
    private static boolean looksLikeText(byte[] data) {
        int n = Math.min(data.length, 4096);
        String s = new String(data, 0, n, StandardCharsets.UTF_8);
        int control = 0;
        int total = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            total++;
            if (Character.isISOControl(c) && c != '\n' && c != '\r' && c != '\t') {
                control++;
            }
        }
        return total > 0 && (control * 100 / total) < 2;
    }

    private static String md5Hex(byte[] data) throws Exception {
        MessageDigest d = MessageDigest.getInstance("MD5");
        byte[] h = d.digest(data);
        StringBuilder sb = new StringBuilder(32);
        for (byte b : h) {
            sb.append(String.format(Locale.US, "%02x", b & 0xff));
        }
        return sb.toString();
    }

    private static String esc(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\n", "\\n").replace("\r", "\\r");
    }
}
