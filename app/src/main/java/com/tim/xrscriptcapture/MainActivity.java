package com.tim.xrscriptcapture;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.TimePickerDialog;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Environment;
import android.provider.Settings;
import android.view.View;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CompoundButton;
import android.widget.ListView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.TimePicker;
import android.widget.Toast;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Lists captured scripts; tap one to view it in plaintext.
 * v1.4: the list merges index.jsonl with a directory scan, so files that
 * were not recorded by the module itself (e.g. .dis.txt pushed back from
 * the VM, or decoded on-device) also show up. A suffix filter narrows the
 * list, and tapping a .bin offers on-device disassembly. */
public class MainActivity extends Activity {

    private TextView statusView;
    private TextView hintView;
    private TextView diagView;
    private ListView listView;
    private final List<Entry> entries = new ArrayList<>();
    /** Entries actually shown (after the suffix filter); click positions index this list. */
    private final List<Entry> shown = new ArrayList<>();
    private ArrayAdapter<String> adapter;
    private String currentFilter = "all";
    private Button filterAllBtn;
    private Button filterJsBtn;
    private Button filterBinBtn;
    private Button filterDisBtn;
    private Button filterTriggerBtn;

    /** 定时抓取设置（v1.7）：开关 + 开始/结束时间，写 capture_settings.json，hook 侧读。 */
    private Switch schedSwitch;
    private Button schedStartBtn;
    private Button schedEndBtn;
    private boolean schedEnabled;
    private int schedStartMin;
    private int schedEndMin;
    /** 农场50条不限量（v1.9）：只在定时窗口内生效；定时抓取关时置灰。 */
    private Switch farmUncappedSwitch;
    private TextView farmHint;
    private boolean farmUncapped;
    /** refreshSchedUi 里 setChecked 会触发监听，用它防递归保存。 */
    private boolean schedUiUpdating;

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

        filterAllBtn = findViewById(R.id.filter_all);
        filterJsBtn = findViewById(R.id.filter_js);
        filterBinBtn = findViewById(R.id.filter_bin);
        filterDisBtn = findViewById(R.id.filter_dis);
        filterTriggerBtn = findViewById(R.id.filter_trigger);
        View.OnClickListener filterListener = new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                // if/else, not switch: R.id values are not compile-time
                // constants in this build, so case labels fail to compile.
                int id = v.getId();
                if (id == R.id.filter_all) {
                    currentFilter = "all";
                } else if (id == R.id.filter_js) {
                    currentFilter = "js";
                } else if (id == R.id.filter_bin) {
                    currentFilter = "bin";
                } else if (id == R.id.filter_dis) {
                    currentFilter = "dis";
                } else if (id == R.id.filter_trigger) {
                    currentFilter = "trigger";
                }
                reload();
            }
        };
        filterAllBtn.setOnClickListener(filterListener);
        filterJsBtn.setOnClickListener(filterListener);
        filterBinBtn.setOnClickListener(filterListener);
        filterDisBtn.setOnClickListener(filterListener);
        filterTriggerBtn.setOnClickListener(filterListener);

        // 定时抓取（v1.7）：开关默认关（全天抓取）；开时只在窗口内记录。
        schedSwitch = findViewById(R.id.sched_switch);
        schedStartBtn = findViewById(R.id.sched_start);
        schedEndBtn = findViewById(R.id.sched_end);
        loadSchedSettings();
        schedSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                if (schedUiUpdating) {
                    return;
                }
                schedEnabled = isChecked;
                saveSchedSettings();
                refreshSchedUi();
            }
        });
        schedStartBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showSchedTimePicker(true);
            }
        });
        schedEndBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showSchedTimePicker(false);
            }
        });
        // 农场50条不限量（v1.9）：只在定时窗口内生效；定时抓取关时置灰。
        farmUncappedSwitch = findViewById(R.id.farm_uncapped_switch);
        farmHint = findViewById(R.id.farm_hint);
        farmUncappedSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                if (schedUiUpdating) {
                    return;
                }
                farmUncapped = isChecked;
                writeSchedSettings();
                Toast.makeText(MainActivity.this, farmUncapped
                        ? "已保存：农场50条不限量开（只在定时窗口内生效，抓完一轮记得关）"
                        : "已保存：农场50条不限量关", Toast.LENGTH_SHORT).show();
            }
        });
        refreshSchedUi();

        adapter = new ArrayAdapter<>(this, android.R.layout.simple_list_item_2,
                android.R.id.text1, new ArrayList<String>());
        listView.setAdapter(adapter);
        listView.setOnItemClickListener(new AdapterView.OnItemClickListener() {
            @Override
            public void onItemClick(AdapterView<?> parent, View view, int position, long id) {
                Entry e = shown.get(position);
                if (e.file == null || e.file.isEmpty()) {
                    Toast.makeText(MainActivity.this, "这条只是触发记录，没有文件", Toast.LENGTH_SHORT).show();
                    return;
                }
                File f = new File(CaptureStore.DIR, e.file);
                if ("bin".equals(e.kind)) {
                    showBinDialog(f, e.file);
                } else {
                    openViewer(f, e.file);
                }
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

    /** Tap a .bin capture: decode it on-device, or look at the raw bytes. */
    private void showBinDialog(final File binFile, final String fileName) {
        final String disName = fileName.substring(0, fileName.length() - 4) + ".dis.txt";
        final File disFile = new File(CaptureStore.DIR, disName);
        final boolean alreadyDecoded = disFile.exists()
                && disFile.lastModified() >= binFile.lastModified();
        new AlertDialog.Builder(this)
                .setTitle(fileName)
                .setMessage(alreadyDecoded
                        ? "已有反汇编结果（" + disName + "），直接查看或重新解码。"
                        : "这是 QuickJS 字节码，可以在本机直接解码成可读代码。")
                .setPositiveButton(alreadyDecoded ? "查看反汇编" : "解码查看",
                        new android.content.DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(android.content.DialogInterface d, int which) {
                                if (alreadyDecoded) {
                                    openViewer(disFile, disName);
                                } else {
                                    decodeAndOpen(binFile, disFile, disName);
                                }
                            }
                        })
                .setNeutralButton("查看原始 hex",
                        new android.content.DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(android.content.DialogInterface d, int which) {
                                openViewer(binFile, fileName);
                            }
                        })
                .setNegativeButton("取消", null)
                .show();
    }

    /** Disassemble a .bin on a background thread, save the .dis.txt next to
     * it, then open it. Decoding is fast (tens of ms for a ~40 KB script). */
    private void decodeAndOpen(final File binFile, final File disFile, final String disName) {
        Toast.makeText(this, "正在解码…", Toast.LENGTH_SHORT).show();
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    byte[] data = readFully(binFile);
                    String text;
                    try (InputStream op = getAssets().open("quickjs-opcode.h")) {
                        text = QbcDisassembler.disassemble(data, op,
                                "QuickJS bytecode disassembly - " + binFile.getName());
                    }
                    try (OutputStreamWriter w = new OutputStreamWriter(
                            new FileOutputStream(disFile), StandardCharsets.UTF_8)) {
                        w.write(text);
                    }
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            reload();
                            openViewer(disFile, disName);
                        }
                    });
                } catch (final Exception e) {
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            Toast.makeText(MainActivity.this,
                                    "解码失败：" + e.getMessage(), Toast.LENGTH_LONG).show();
                        }
                    });
                }
            }
        }, "XRScriptCapture-decode").start();
    }

    private void openViewer(File f, String title) {
        Intent it = new Intent(MainActivity.this, ScriptViewActivity.class);
        it.putExtra("path", f.getAbsolutePath());
        it.putExtra("title", title);
        startActivity(it);
    }

    private static byte[] readFully(File f) throws Exception {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        try (FileInputStream in = new FileInputStream(f)) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
        }
        return out.toByteArray();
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
            // Always merge the directory scan: files the module never indexed
            // (.dis.txt pushed back from the VM, decoded on-device, or left
            // over after the index was cleared) must still show up.
            scanDir(dir);
        }
        // newest first
        Collections.sort(entries, new java.util.Comparator<Entry>() {
            @Override
            public int compare(Entry a, Entry b) {
                return b.timeStr.compareTo(a.timeStr);
            }
        });
        shown.clear();
        for (Entry e : entries) {
            if (matchesFilter(e)) {
                shown.add(e);
            }
        }
        List<String> lines = new ArrayList<>();
        for (Entry e : shown) {
            String title = (e.file == null || e.file.isEmpty()) ? e.name : e.file;
            String sub = e.hook + " · " + e.kind + " · " + formatSize(e.size) + " · " + e.timeStr;
            lines.add(title + "\n" + sub);
        }
        adapter.addAll(lines);
        adapter.notifyDataSetChanged();
        updateFilterButtons();

        int scriptCount = 0;
        String last = "—";
        for (Entry e : entries) {
            // .dis.txt 文件是 .bin 的派生视图，rpc/xlight/h5 是抓取记录不是脚本，
            // 点名册与设置文件也不是脚本——都不计入脚本数。
            if ("trigger".equals(e.kind) || "dis".equals(e.kind) || "rpc".equals(e.kind)
                    || "xlight".equals(e.kind) || "h5".equals(e.kind)
                    || (e.file != null && (e.file.startsWith("rpc_census_")
                            || e.file.equals("capture_settings.json")))) {
                continue;
            }
            scriptCount++;
            if (last.equals("—")) {
                last = e.timeStr;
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

    private boolean matchesFilter(Entry e) {
        if ("all".equals(currentFilter)) {
            return true;
        }
        return currentFilter.equals(e.kind);
    }

    private void updateFilterButtons() {
        filterAllBtn.setEnabled(!"all".equals(currentFilter));
        filterJsBtn.setEnabled(!"js".equals(currentFilter));
        filterBinBtn.setEnabled(!"bin".equals(currentFilter));
        filterDisBtn.setEnabled(!"dis".equals(currentFilter));
        filterTriggerBtn.setEnabled(!"trigger".equals(currentFilter));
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
        Set<String> indexed = new HashSet<>();
        for (Entry e : entries) {
            if (e.file != null) {
                indexed.add(e.file);
            }
        }
        File[] files = dir.listFiles();
        if (files == null) {
            return;
        }
        for (File f : files) {
            String n = f.getName();
            if (n.equals("index.jsonl") || n.equals("status.log") || !f.isFile()
                    || indexed.contains(n)) {
                continue;
            }
            Entry e = new Entry();
            e.file = n;
            e.name = n;
            e.hook = "—";
            if (n.endsWith(".dis.txt")) {
                e.kind = "dis";
            } else if (n.endsWith(".js")) {
                e.kind = "js";
            } else if (n.endsWith(".bin")) {
                e.kind = "bin";
            } else {
                e.kind = "file";
            }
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
            if (f.getName().equals("status.log")
                    || f.getName().equals("capture_settings.json")) {
                continue; // 保留诊断日志与定时抓取设置；清空只删抓取记录
            }
            f.delete();
        }
        Toast.makeText(this, "已清空", Toast.LENGTH_SHORT).show();
    }

    /** 定时抓取设置（v1.7）：从 capture_settings.json 读当前值。 */
    private void loadSchedSettings() {
        String[] s = CaptureStore.readSettings();
        schedEnabled = "true".equals(s[0]);
        int sm = CaptureStore.parseTimeMin(s[1]);
        int em = CaptureStore.parseTimeMin(s[2]);
        schedStartMin = sm >= 0 ? sm : 0;
        schedEndMin = em >= 0 ? em : 0;
        farmUncapped = s.length > 3 && "true".equals(s[3]);
    }

    private void refreshSchedUi() {
        schedUiUpdating = true;
        try {
            schedSwitch.setChecked(schedEnabled);
            schedStartBtn.setText("开始 " + CaptureStore.formatTimeMin(schedStartMin));
            schedEndBtn.setText("结束 " + CaptureStore.formatTimeMin(schedEndMin));
            schedStartBtn.setEnabled(schedEnabled);
            schedEndBtn.setEnabled(schedEnabled);
            // 不限量只在定时窗口内生效：定时抓取关时置灰，值保留，
            // 再开定时抓取即恢复；hook 侧同样以定时开关为门控。
            farmUncappedSwitch.setChecked(farmUncapped);
            farmUncappedSwitch.setEnabled(schedEnabled);
            farmHint.setText(schedEnabled
                    ? "不限量只在定时窗口内生效；一轮约 30–50MB，抓完一轮记得关。"
                    : "需先开启定时抓取，不限量只在定时窗口内生效。");
        } finally {
            schedUiUpdating = false;
        }
    }

    /** 改动立即写文件；支付宝进程里的 hook 最迟 60 秒后读到新值。 */
    private void writeSchedSettings() {
        CaptureStore.saveSettings(schedEnabled,
                CaptureStore.formatTimeMin(schedStartMin),
                CaptureStore.formatTimeMin(schedEndMin), farmUncapped);
    }

    /** 改动立即写文件并提示窗口；支付宝进程里的 hook 最迟 60 秒后读到新值。 */
    private void saveSchedSettings() {
        writeSchedSettings();
        Toast.makeText(this, schedEnabled
                ? "已保存：只在 " + CaptureStore.formatTimeMin(schedStartMin)
                        + "–" + CaptureStore.formatTimeMin(schedEndMin) + " 抓取（1 分钟内生效）"
                : "已保存：全天抓取", Toast.LENGTH_SHORT).show();
    }

    private void showSchedTimePicker(final boolean isStart) {
        int cur = isStart ? schedStartMin : schedEndMin;
        new TimePickerDialog(this, new TimePickerDialog.OnTimeSetListener() {
            @Override
            public void onTimeSet(TimePicker view, int hourOfDay, int minute) {
                int v = hourOfDay * 60 + minute;
                if (isStart) {
                    schedStartMin = v;
                } else {
                    schedEndMin = v;
                }
                saveSchedSettings();
                refreshSchedUi();
            }
        }, cur / 60, cur % 60, true).show();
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
