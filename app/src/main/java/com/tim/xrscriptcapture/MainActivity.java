package com.tim.xrscriptcapture;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Environment;
import android.provider.Settings;
import android.view.View;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Lists captured scripts; tap one to view it in plaintext. */
public class MainActivity extends Activity {

    private TextView statusView;
    private TextView hintView;
    private TextView diagView;
    private ListView listView;
    private final List<Entry> entries = new ArrayList<>();
    private ArrayAdapter<String> adapter;

    static final class Entry {
        String hook;
        String name;
        String file;
        String timeStr;
        long size;
        String kind;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        statusView = findViewById(R.id.status);
        hintView = findViewById(R.id.hint);
        diagView = findViewById(R.id.diag);
        diagView.setMovementMethod(new android.text.method.ScrollingMovementMethod());
        listView = findViewById(R.id.list);
        Button refreshBtn = findViewById(R.id.btn_refresh);
        Button clearBtn = findViewById(R.id.btn_clear);
        Button permBtn = findViewById(R.id.btn_perm);

        adapter = new ArrayAdapter<>(this, android.R.layout.simple_list_item_2,
                android.R.id.text1, new ArrayList<String>());
        listView.setAdapter(adapter);
        listView.setOnItemClickListener(new AdapterView.OnItemClickListener() {
            @Override
            public void onItemClick(AdapterView<?> parent, View view, int position, long id) {
                Entry e = entries.get(position);
                if (e.file == null || e.file.isEmpty()) {
                    Toast.makeText(MainActivity.this, "这条只是触发记录，没有文件", Toast.LENGTH_SHORT).show();
                    return;
                }
                Intent it = new Intent(MainActivity.this, ScriptViewActivity.class);
                it.putExtra("path", new File(CaptureStore.DIR, e.file).getAbsolutePath());
                it.putExtra("title", e.file);
                startActivity(it);
            }
        });

        refreshBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                reload();
            }
        });
        clearBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                new AlertDialog.Builder(MainActivity.this)
                        .setTitle("清空全部抓取")
                        .setMessage("将删除 XRScriptCapture 目录下的所有脚本和索引，确定吗？")
                        .setPositiveButton("删除", new android.content.DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(android.content.DialogInterface d, int which) {
                                deleteAll();
                                reload();
                            }
                        })
                        .setNegativeButton("取消", null)
                        .show();
            }
        });
        permBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                try {
                    Intent it = new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION,
                            Uri.parse("package:" + getPackageName()));
                    startActivity(it);
                } catch (Exception e) {
                    startActivity(new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION));
                }
            }
        });
    }

    @Override
    protected void onResume() {
        super.onResume();
        reload();
    }

    private void reload() {
        boolean hasPerm = Environment.isExternalStorageManager();
        hintView.setVisibility(hasPerm ? View.GONE : View.VISIBLE);
        findViewById(R.id.btn_perm).setVisibility(hasPerm ? View.GONE : View.VISIBLE);

        entries.clear();
        adapter.clear();
        File dir = CaptureStore.DIR;
        if (dir.exists()) {
            loadFromIndex();
            if (entries.isEmpty()) {
                scanDir(dir);
            }
        }
        // newest first
        Collections.sort(entries, new java.util.Comparator<Entry>() {
            @Override
            public int compare(Entry a, Entry b) {
                return b.timeStr.compareTo(a.timeStr);
            }
        });
        List<String> lines = new ArrayList<>();
        for (Entry e : entries) {
            String title = (e.file == null || e.file.isEmpty()) ? e.name : e.file;
            String sub = e.hook + " · " + e.kind + " · " + formatSize(e.size) + " · " + e.timeStr;
            lines.add(title + "\n" + sub);
        }
        adapter.addAll(lines);
        adapter.notifyDataSetChanged();

        int scriptCount = 0;
        String last = "—";
        for (Entry e : entries) {
            if (!"trigger".equals(e.kind)) {
                scriptCount++;
                if (last.equals("—")) {
                    last = e.timeStr;
                }
            }
        }
        statusView.setText("共 " + scriptCount + " 个脚本（" + entries.size() + " 条记录） · 最近：" + last);

        // Diagnostics: what the module itself reported from inside Alipay.
        String diag = CaptureStore.readStatus(25);
        if (diag.isEmpty()) {
            if (!dir.exists()) {
                diag = "抓取目录还不存在：模块在支付宝里还没有写过任何东西。\n"
                        + "请确认：已在 LSPosed 里启用本模块（作用域只勾支付宝），\n"
                        + "然后重启支付宝、跑一轮 XR 任务，再点刷新。";
            } else {
                diag = "目录已存在，但模块还没有写过诊断信息。\n"
                        + "重启支付宝、跑一轮 XR 任务后再点刷新。";
            }
        }
        diagView.setText(diag);
    }

    private void loadFromIndex() {
        File index = new File(CaptureStore.DIR, "index.jsonl");
        if (!index.exists()) {
            return;
        }
        try (BufferedReader r = new BufferedReader(
                new InputStreamReader(new FileInputStream(index), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty()) {
                    continue;
                }
                try {
                    JSONObject o = new JSONObject(line);
                    Entry e = new Entry();
                    e.hook = o.optString("hook");
                    e.name = o.optString("name");
                    e.file = o.optString("file");
                    e.timeStr = o.optString("timeStr");
                    e.size = o.optLong("size");
                    e.kind = o.optString("kind");
                    entries.add(e);
                } catch (Exception ignored) {
                }
            }
        } catch (Exception ignored) {
        }
    }

    private void scanDir(File dir) {
        File[] files = dir.listFiles();
        if (files == null) {
            return;
        }
        for (File f : files) {
            String n = f.getName();
            if (n.equals("index.jsonl") || n.equals("status.log") || !f.isFile()) {
                continue;
            }
            Entry e = new Entry();
            e.file = n;
            e.name = n;
            e.hook = "—";
            e.kind = n.endsWith(".js") ? "js" : "bin";
            e.size = f.length();
            e.timeStr = new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss",
                    java.util.Locale.getDefault()).format(new java.util.Date(f.lastModified()));
            entries.add(e);
        }
    }

    private void deleteAll() {
        File dir = CaptureStore.DIR;
        File[] files = dir.listFiles();
        if (files == null) {
            return;
        }
        for (File f : files) {
            if (f.getName().equals("status.log")) {
                continue; // keep the diagnostics diary when clearing captures
            }
            f.delete();
        }
        Toast.makeText(this, "已清空", Toast.LENGTH_SHORT).show();
    }

    private static String formatSize(long bytes) {
        if (bytes < 1024) {
            return bytes + " B";
        }
        if (bytes < 1024 * 1024) {
            return String.format(java.util.Locale.US, "%.1f KB", bytes / 1024.0);
        }
        return String.format(java.util.Locale.US, "%.2f MB", bytes / 1048576.0);
    }
}
