package com.tim.xrscriptcapture;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.TimePickerDialog;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Environment;
import android.provider.Settings;
import android.view.KeyEvent;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.TimePicker;
import android.widget.Toast;

import org.json.JSONArray;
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
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Lists captured scripts; tap one to view it in plaintext.
 * v1.4: the list merges index.jsonl with a directory scan, so files that
 * were not recorded by the module itself (e.g. .dis.txt pushed back from
 * the VM, or decoded on-device) also show up.
 * v2.0: the five fixed filter buttons are gone — the filter chips are
 * generated dynamically from the tags actually present in the captured
 * data (business / type / source / op), with counts; tapping toggles a
 * tag, multiple tags combine (AND). The top stats are fixed: script count
 * no longer counts h25.F/f14.H decoded strings, stale index entries
 * (file deleted) are dropped, and "latest" is the newest record of any
 * kind. The farmUncapped switch is gone; a capacity setting (MB) plus an
 * unlimited switch take its place. Index-only records (trigger/xlight/h5)
 * open a detail view instead of a "no file" toast.
 * v2.0.6: filter chips are grouped into one row per dimension (business /
 * type / source / op), OR within a row, AND across rows; the list is
 * paged (100 per page, prev/next + page indicator); a hook-category
 * section (7 checkboxes + presets + per-category counts, hooks.json)
 * selects which hook categories install (restart Alipay to apply, with a
 * one-tap restart button); diagnostics are collapsed to a one-line
 * normal/abnormal summary, tap to expand. */
public class MainActivity extends Activity {

    private TextView statusView;
    private TextView hintView;
    private TextView diagView;
    private ListView listView;
    private final List<Entry> entries = new ArrayList<>();
    /** Entries actually shown (after the tag filter); click positions index this list. */
    private final List<Entry> shown = new ArrayList<>();
    private ArrayAdapter<String> adapter;

    /** 多行分组筛选（v2.0.6）：按维度分行的 chips 容器，行内 OR、行间 AND。 */
    private LinearLayout chipGroups;
    /** 各维度已选中的标签（空 = 该维度不过滤）；行内 OR、行间 AND。 */
    private final Set<String> selBusiness = new HashSet<>();
    private final Set<String> selType = new HashSet<>();
    private final Set<String> selSource = new HashSet<>();
    private final Set<String> selApi = new HashSet<>();
    /** 当前各标签的条数（reload 时算出，供 chips 与点击重建用）。 */
    private Map<String, Integer> currentTagCounts = new HashMap<>();
    /** 当前各 Hook 类别的已抓条数（reload 时算出，供勾选框标签用），顺序同 HOOK_KEYS。 */
    private final int[] hookCounts = new int[CaptureStore.HOOK_KEYS.length];

    /** Hook 开关（v2.0.6）：7 类勾选框 + 预设按钮；改动写 hooks.json，重启支付宝生效。 */
    private TextView hookTitle;
    private CheckBox[] hookBoxes = new CheckBox[CaptureStore.HOOK_KEYS.length];
    private boolean[] hookEnabled = new boolean[CaptureStore.HOOK_KEYS.length];
    /** refreshHookUi 里 setChecked 会触发监听，用它防递归保存。 */
    private boolean hookUiUpdating;

    /** 诊断折叠（v2.0.6）：默认只显示一行摘要，点一下展开完整诊断。 */
    private TextView diagTitle;
    private boolean diagExpanded;

    /** 分页（v2.0.6）：每页 100 条；上一页/下一页 + “第 X / Y 页”。 */
    private static final int PAGE_SIZE = 100;
    private int currentPage;
    private TextView pageInfo;
    private Button prevPageBtn;
    private Button nextPageBtn;

    /** 定时抓取设置（v1.7）：开关 + 开始/结束时间，写 capture_settings.json，hook 侧读。 */
    private Switch schedSwitch;
    private Button schedStartBtn;
    private Button schedEndBtn;
    private boolean schedEnabled;
    private int schedStartMin;
    private int schedEndMin;
    /** 容量设置（v2.0）：上限 MB（默认 500）+ 不限制复选。 */
    private EditText capacityInput;
    private Switch unlimitedSwitch;
    private TextView capacityHint;
    private int capacityMb;
    private boolean unlimited;
    /** refreshSchedUi 里 setChecked 会触发监听，用它防递归保存。 */
    private boolean schedUiUpdating;

    static final class Entry {
        String hook;
        String name;
        String file;
        String timeStr;
        /** epoch 毫秒（index 里的 time 字段；目录扫描来的取文件 mtime）。显示时间从它按系统时区格式化。 */
        long time;
        long size;
        String kind;
        /** 标签（index 里有就直接读，没有就按 CaptureStore.tagsFor 现场推断）。 */
        List<String> tags = new ArrayList<>();
    }

    /** 把 epoch 毫秒按设备当前系统时区格式化（自动跟随系统时区设置，不写死时区）。 */
    static String formatLocalTime(long epochMs) {
        java.text.SimpleDateFormat f = new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss",
                java.util.Locale.getDefault());
        f.setTimeZone(java.util.TimeZone.getDefault());
        return f.format(new java.util.Date(epochMs));
    }

    /** 显示用时间：优先用 epoch 按系统时区格式化；没有 epoch 时退回 timeStr。 */
    private static String displayTime(Entry e) {
        if (e.time > 0) {
            return formatLocalTime(e.time);
        }
        return e.timeStr;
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
        chipGroups = findViewById(R.id.chip_groups);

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
        // 容量设置（v2.0）：上限 MB 输入框 + 不限制开关；不限制开时输入框置灰（值保留）。
        capacityInput = findViewById(R.id.capacity_input);
        unlimitedSwitch = findViewById(R.id.unlimited_switch);
        capacityHint = findViewById(R.id.capacity_hint);
        unlimitedSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                if (schedUiUpdating) {
                    return;
                }
                unlimited = isChecked;
                writeSchedSettings();
                refreshSchedUi();
                Toast.makeText(MainActivity.this, unlimited
                        ? "已保存：抓取容量不限制"
                        : "已保存：抓取容量上限 " + capacityMb + "MB", Toast.LENGTH_SHORT).show();
            }
        });
        capacityInput.setOnFocusChangeListener(new View.OnFocusChangeListener() {
            @Override
            public void onFocusChange(View v, boolean hasFocus) {
                if (!hasFocus) {
                    saveCapacityInput();
                }
            }
        });
        capacityInput.setOnEditorActionListener(new TextView.OnEditorActionListener() {
            @Override
            public boolean onEditorAction(TextView v, int actionId, KeyEvent event) {
                if (actionId == EditorInfo.IME_ACTION_DONE
                        || actionId == EditorInfo.IME_ACTION_GO) {
                    saveCapacityInput();
                    return true;
                }
                return false;
            }
        });
        refreshSchedUi();

        // Hook 开关（v2.0.6）：7 类勾选框 + 预设；改动写 hooks.json，重启支付宝生效。
        hookTitle = findViewById(R.id.hook_title);
        LinearLayout hookChecks = findViewById(R.id.hook_checks);
        hookEnabled = CaptureStore.readHookSettings();
        for (int i = 0; i < CaptureStore.HOOK_KEYS.length; i++) {
            final int idx = i;
            CheckBox cb = new CheckBox(this);
            cb.setText(CaptureStore.HOOK_LABELS[i]);
            cb.setTextSize(13);
            cb.setChecked(hookEnabled[i]);
            cb.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
                @Override
                public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                    if (hookUiUpdating) {
                        return;
                    }
                    hookEnabled[idx] = isChecked;
                    saveHookSettings();
                    refreshHookUi();
                }
            });
            hookBoxes[i] = cb;
            hookChecks.addView(cb);
        }
        findViewById(R.id.preset_all).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                applyHookPreset(new boolean[]{true, true, true, true, true, true, true}, "全量");
            }
        });
        findViewById(R.id.preset_script).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                applyHookPreset(new boolean[]{false, false, true, false, false, false, false},
                        "只抓脚本");
            }
        });
        findViewById(R.id.preset_net).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                applyHookPreset(new boolean[]{true, true, false, true, false, false, false},
                        "只抓网络");
            }
        });
        findViewById(R.id.preset_ad).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                applyHookPreset(new boolean[]{false, false, false, false, true, false, false},
                        "只抓广告");
            }
        });
        refreshHookUi();

        // 重启支付宝（v2.0.6）：Hook 勾选改完后点一下立即生效，不用手动去停。
        Button restartBtn = findViewById(R.id.btn_restart_alipay);
        restartBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                restartAlipay();
            }
        });

        // 诊断折叠（v2.0.6）：默认只显示一行摘要，点标题展开/收起完整诊断。
        diagTitle = findViewById(R.id.diag_title);
        diagView.setVisibility(View.GONE);
        diagTitle.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                diagExpanded = !diagExpanded;
                diagView.setVisibility(diagExpanded ? View.VISIBLE : View.GONE);
                updateDiagTitle();
            }
        });

        // 分页（v2.0.6）：上一页/下一页 + “第 X / Y 页”。
        pageInfo = findViewById(R.id.page_info);
        prevPageBtn = findViewById(R.id.btn_prev_page);
        nextPageBtn = findViewById(R.id.btn_next_page);
        prevPageBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (currentPage > 0) {
                    currentPage--;
                    applyFilterAndRender();
                }
            }
        });
        nextPageBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                int total = totalPages();
                if (currentPage + 1 < total) {
                    currentPage++;
                    applyFilterAndRender();
                }
            }
        });

        adapter = new ArrayAdapter<>(this, android.R.layout.simple_list_item_2,
                android.R.id.text1, new ArrayList<String>());
        listView.setAdapter(adapter);
        listView.setOnItemClickListener(new AdapterView.OnItemClickListener() {
            @Override
            public void onItemClick(AdapterView<?> parent, View view, int position, long id) {
                // 分页（v2.0.6）：position 是当前页内的位置，换算到过滤后的全列表。
                Entry e = shown.get(currentPage * PAGE_SIZE + position);
                if (e.file == null || e.file.isEmpty()) {
                    // 只有 index 的记录（trigger/xlight/h5）：看详情，不再弹“没有文件”。
                    openTextViewer(e.name, detailTextFor(e));
                    return;
                }
                File f = new File(CaptureStore.DIR, e.file);
                if (!f.exists()) {
                    Toast.makeText(MainActivity.this, "文件不存在（可能已被清空）",
                            Toast.LENGTH_SHORT).show();
                    return;
                }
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

    /** 打开一段文本（没有文件的 index 记录用）：ScriptViewActivity 的 "text" extra。 */
    private void openTextViewer(String title, String text) {
        Intent it = new Intent(MainActivity.this, ScriptViewActivity.class);
        it.putExtra("title", title);
        it.putExtra("text", text);
        startActivity(it);
    }

    /** 只有 index 的记录（trigger/xlight/h5）的详情文本。 */
    private String detailTextFor(Entry e) {
        StringBuilder sb = new StringBuilder();
        sb.append("时间：").append(displayTime(e)).append("\n");
        sb.append("来源：").append(e.hook).append("\n");
        sb.append("类型：").append(e.kind).append("\n");
        sb.append("标签：").append(joinTags(e.tags)).append("\n\n");
        if ("xlight".equals(e.kind)) {
            sb.append("xlightPlugin 调用记录：\n");
        } else if ("h5".equals(e.kind)) {
            sb.append("WebView 请求：\n");
        } else if ("trigger".equals(e.kind)) {
            sb.append("触发执行的脚本：\n");
        }
        sb.append(e.name);
        return sb.toString();
    }

    private static String joinTags(List<String> tags) {
        if (tags == null || tags.isEmpty()) {
            return "—";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < tags.size(); i++) {
            if (i > 0) {
                sb.append(" / ");
            }
            sb.append(tags.get(i));
        }
        return sb.toString();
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
                if (a.time != b.time) {
                    return Long.compare(b.time, a.time);
                }
                return b.timeStr.compareTo(a.timeStr);
            }
        });
        // 各标签的条数（chips 用）
        currentTagCounts = new HashMap<>();
        for (Entry e : entries) {
            for (String tag : e.tags) {
                Integer n = currentTagCounts.get(tag);
                currentTagCounts.put(tag, (n == null ? 0 : n.intValue()) + 1);
            }
        }
        rebuildChips(currentTagCounts);
        currentPage = 0; // 刷新回第 1 页
        applyFilterAndRender();

        // Diagnostics: what the module itself reported from inside Alipay.
        String diag = CaptureStore.readStatus(25);
        boolean noStatus = diag.isEmpty();
        if (noStatus) {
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
        // 诊断摘要（v2.0.6）：只看一行就知道正常与否，详情点标题展开。
        if (!dir.exists()) {
            diagSummary = "不正常（抓取目录不存在）";
        } else if (noStatus) {
            diagSummary = "不正常（模块未写诊断）";
        } else if (diag.contains("hooked ")) {
            diagSummary = "正常";
        } else {
            diagSummary = "不正常（未见已装 hook）";
        }
        updateDiagTitle();
    }

    /** 按已选标签过滤并渲染当前页，同时刷新顶部统计与分页栏。
     * 分页（v2.0.6）：只渲染当前页的 100 条；页数按过滤后的条数算。 */
    private void applyFilterAndRender() {
        shown.clear();
        for (Entry e : entries) {
            if (matchesFilter(e)) {
                shown.add(e);
            }
        }
        int total = totalPages();
        if (currentPage >= total) {
            currentPage = Math.max(0, total - 1);
        }
        if (currentPage < 0) {
            currentPage = 0;
        }
        int start = currentPage * PAGE_SIZE;
        int end = Math.min(start + PAGE_SIZE, shown.size());
        List<String> lines = new ArrayList<>();
        for (int i = start; i < end; i++) {
            Entry e = shown.get(i);
            String title = (e.file == null || e.file.isEmpty()) ? e.name : e.file;
            String sub = e.hook + " · " + e.kind + " · " + formatSize(e.size) + " · " + displayTime(e);
            lines.add(title + "\n" + sub);
        }
        adapter.clear();
        adapter.addAll(lines);
        adapter.notifyDataSetChanged();
        updateStats();
        updatePageUi();
    }

    /** 总页数（按过滤后的条数算；0 条时为 1 页，避免除零与越界）。 */
    private int totalPages() {
        if (shown.isEmpty()) {
            return 1;
        }
        return (shown.size() + PAGE_SIZE - 1) / PAGE_SIZE;
    }

    /** 刷新分页栏：第 X / Y 页（共 N 条），首/末页时对应按钮置灰。 */
    private void updatePageUi() {
        if (pageInfo == null) {
            return;
        }
        int total = totalPages();
        pageInfo.setText("第 " + (currentPage + 1) + " / " + total + " 页（共 " + shown.size()
                + " 条，每页 " + PAGE_SIZE + " 条）");
        prevPageBtn.setEnabled(currentPage > 0);
        nextPageBtn.setEnabled(currentPage + 1 < total);
    }

    /** 分组筛选（v2.0.6）：行内 OR、行间 AND——每行有选中时，条目至少带上该行
     * 的一个选中标签；某行没选时该行不过滤；四行都没选时显示全部。 */
    private boolean matchesFilter(Entry e) {
        return matchesDim(e, selBusiness) && matchesDim(e, selType)
                && matchesDim(e, selSource) && matchesDim(e, selApi);
    }

    private boolean matchesDim(Entry e, Set<String> selected) {
        if (selected.isEmpty()) {
            return true;
        }
        for (String tag : selected) {
            if (e.tags.contains(tag)) {
                return true;
            }
        }
        return false;
    }

    /** 顶部统计（v2.0 修准）：按磁盘实际文件和有效 index 交叉校验；
     * 「脚本」只算 p01.b/qj3/QuickJS.execute 来的 js/bin，
     * h25.F/f14.H 的解码串单独算一类；「最近」是全部记录里最新的时间。 */
    private void updateStats() {
        int scriptCount = 0;
        int binCount = 0;
        int decodedCount = 0;
        int rpcCount = 0;
        int mtopCount = 0;
        int httpCount = 0;
        int triggerCount = 0;
        int h5Count = 0;
        int xlightCount = 0;
        int disCount = 0;
        String last = "—";
        for (Entry e : entries) {
            if ("js".equals(e.kind)) {
                if ("h25.F".equals(e.hook) || "f14.H".equals(e.hook)) {
                    decodedCount++;
                } else {
                    scriptCount++;
                }
            } else if ("bin".equals(e.kind)) {
                binCount++;
            } else if ("rpc".equals(e.kind)) {
                rpcCount++;
            } else if ("mtop".equals(e.kind)) {
                mtopCount++;
            } else if ("http".equals(e.kind)) {
                httpCount++;
            } else if ("trigger".equals(e.kind)) {
                triggerCount++;
            } else if ("h5".equals(e.kind)) {
                h5Count++;
            } else if ("xlight".equals(e.kind)) {
                xlightCount++;
            } else if ("dis".equals(e.kind)) {
                disCount++;
            }
            if (last.equals("—")) {
                last = displayTime(e);
            }
        }
        long used = dirTotalBytes(CaptureStore.DIR);
        StringBuilder sb = new StringBuilder();
        sb.append("脚本 ").append(scriptCount).append(" · 字节码 ").append(binCount)
                .append(" · 解码串 ").append(decodedCount).append(" · RPC ").append(rpcCount)
                .append(" · Mtop ").append(mtopCount).append(" · HTTP ").append(httpCount);
        sb.append("\n触发 ").append(triggerCount).append(" · H5 ").append(h5Count)
                .append(" · xlight ").append(xlightCount).append(" · 反汇编 ").append(disCount)
                .append(" · 总计 ").append(entries.size()).append(" 条");
        sb.append("\n占用 ").append(formatSize(used)).append(" · 最近：").append(last);
        if (hasFilterSelection()) {
            sb.append("\n当前筛选：").append(shown.size()).append(" 条");
        }
        statusView.setText(sb.toString());
        // Hook 类别条数（v2.0.6）：按 kind 归类，刷新勾选框标签。
        for (int i = 0; i < hookCounts.length; i++) {
            hookCounts[i] = 0;
        }
        for (Entry e : entries) {
            int idx = hookIndexForKind(e.kind);
            if (idx >= 0) {
                hookCounts[idx]++;
            }
        }
        refreshHookUi();
        String capText = unlimited ? "不限制" : capacityMb + "MB";
        capacityHint.setText("已用 " + formatSize(used) + " / 上限 " + capText
                + (unlimited ? "" : "（超了会停写，清空后恢复）"));
    }

    /** 目录实际占用（每次现扫，hook 进程新抓的文件也能算进来）。 */
    private static long dirTotalBytes(File dir) {
        long total = 0;
        if (dir == null) {
            return 0;
        }
        File[] files = dir.listFiles();
        if (files != null) {
            for (File f : files) {
                if (f.isFile()) {
                    total += f.length();
                }
            }
        }
        return total;
    }

    /** 业务标签的固定顺序；类型标签的固定顺序；来源与 op 按字母排。 */
    private static final String[] BUSINESS_ORDER = {
            "农场", "森林", "庄园", "海洋", "芝麻", "游戏中心", "金豆", "会员", "运动", "广告", "跳转", "其他"};
    private static final String[] TYPE_ORDER = {
            "js", "bin", "dis", "rpc", "mtop", "trigger", "xlight", "h5"};

    /** 分组筛选 chips（v2.0.6）：按维度分四行（业务 / 类型 / 来源 / 接口），
     * 每行前面标维度名；只有当前已抓内容里有的标签才出现，带数量；
     * 点 chip 切换选中（行内 OR、行间 AND，见 matchesFilter）；切筛选回第 1 页。 */
    private void rebuildChips(Map<String, Integer> tagCounts) {
        chipGroups.removeAllViews();
        Set<String> sources = new HashSet<>();
        for (Entry e : entries) {
            if (e.hook != null && !e.hook.isEmpty()) {
                sources.add(e.hook);
            }
        }
        List<String> business = new ArrayList<>();
        for (String b : BUSINESS_ORDER) {
            if (tagCounts.containsKey(b)) {
                business.add(b);
            }
        }
        List<String> types = new ArrayList<>();
        for (String t : TYPE_ORDER) {
            if (tagCounts.containsKey(t)) {
                types.add(t);
            }
        }
        List<String> sourceTags = new ArrayList<>();
        List<String> apiTags = new ArrayList<>();
        for (String tag : tagCounts.keySet()) {
            if (business.contains(tag) || types.contains(tag)) {
                continue;
            }
            if (sources.contains(tag)) {
                sourceTags.add(tag);
            } else {
                apiTags.add(tag);
            }
        }
        Collections.sort(sourceTags);
        Collections.sort(apiTags);
        addChipRow("业务", business, tagCounts, selBusiness);
        addChipRow("类型", types, tagCounts, selType);
        addChipRow("来源", sourceTags, tagCounts, selSource);
        addChipRow("接口", apiTags, tagCounts, selApi);
    }

    /** 一行筛选 chips：维度名标签 + 横向可滚动的 chips；空维度不显示。 */
    private void addChipRow(String label, List<String> tags,
                            Map<String, Integer> tagCounts, final Set<String> selected) {
        if (tags.isEmpty()) {
            return;
        }
        float density = getResources().getDisplayMetrics().density;
        int pad = (int) (8 * density + 0.5f);
        int margin = (int) (4 * density + 0.5f);
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT));
        TextView name = new TextView(this);
        name.setText(label);
        name.setTextSize(12);
        name.setPadding(0, pad, pad, pad);
        row.addView(name);
        android.widget.HorizontalScrollView scroll = new android.widget.HorizontalScrollView(this);
        scroll.setHorizontalScrollBarEnabled(false);
        scroll.setLayoutParams(new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        LinearLayout chips = new LinearLayout(this);
        chips.setOrientation(LinearLayout.HORIZONTAL);
        chips.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT));
        for (final String tag : tags) {
            final int count = tagCounts.get(tag);
            Button chip = new Button(this);
            chip.setText(tag + " (" + count + ")");
            chip.setTextSize(12);
            chip.setPadding(pad, 0, pad, 0);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            lp.setMargins(margin, 0, margin, 0);
            chip.setLayoutParams(lp);
            updateChipStyle(chip, selected.contains(tag));
            chip.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    if (selected.contains(tag)) {
                        selected.remove(tag);
                    } else {
                        selected.add(tag);
                    }
                    currentPage = 0; // 切筛选回第 1 页
                    applyFilterAndRender();
                    rebuildChips(currentTagCounts);
                }
            });
            chips.addView(chip);
        }
        scroll.addView(chips);
        row.addView(scroll);
        chipGroups.addView(row);
    }

    /** 是否有任何维度的筛选选中。 */
    private boolean hasFilterSelection() {
        return !selBusiness.isEmpty() || !selType.isEmpty()
                || !selSource.isEmpty() || !selApi.isEmpty();
    }

    /** kind → Hook 类别下标（勾选框条数用）；脚本类 kind（js/bin/dis）都算“脚本”。 */
    private int hookIndexForKind(String kind) {
        if ("rpc".equals(kind)) {
            return 0;
        }
        if ("mtop".equals(kind)) {
            return 1;
        }
        if ("js".equals(kind) || "bin".equals(kind) || "dis".equals(kind)) {
            return 2;
        }
        if ("http".equals(kind)) {
            return 3;
        }
        if ("xlight".equals(kind)) {
            return 4;
        }
        if ("h5".equals(kind)) {
            return 5;
        }
        if ("trigger".equals(kind)) {
            return 6;
        }
        return -1;
    }

    private void updateChipStyle(Button chip, boolean selected) {
        if (selected) {
            chip.setBackgroundColor(0xFF1976D2);
            chip.setTextColor(0xFFFFFFFF);
        } else {
            chip.setBackgroundColor(0xFFE0E0E0);
            chip.setTextColor(0xFF000000);
        }
    }

    /** Hook 开关 UI（v2.0.6）：勾选框状态 + “类别（条数）”标签 + 标题里的启用数。 */
    private void refreshHookUi() {
        hookUiUpdating = true;
        try {
            int on = 0;
            for (int i = 0; i < hookBoxes.length; i++) {
                if (hookBoxes[i] == null) {
                    continue;
                }
                hookBoxes[i].setChecked(hookEnabled[i]);
                hookBoxes[i].setText(CaptureStore.HOOK_LABELS[i]
                        + "（" + hookCounts[i] + "）");
                if (hookEnabled[i]) {
                    on++;
                }
            }
            if (hookTitle != null) {
                hookTitle.setText("抓取类型（" + on + "/7 已启用，改动需重启支付宝才生效）：");
            }
        } finally {
            hookUiUpdating = false;
        }
    }

    /** 勾选改动立即写 hooks.json；提示重启后生效。 */
    private void saveHookSettings() {
        CaptureStore.saveHookSettings(hookEnabled);
        Toast.makeText(this, "已保存：改动需重启支付宝后生效（点右上角“重启支付宝”）",
                Toast.LENGTH_SHORT).show();
    }

    /** 一键预设（v2.0.6）：一次设好 7 类勾选并保存。 */
    private void applyHookPreset(boolean[] preset, String name) {
        hookEnabled = preset.clone();
        CaptureStore.saveHookSettings(hookEnabled);
        refreshHookUi();
        Toast.makeText(this, "已应用预设“" + name + "”，重启支付宝后生效",
                Toast.LENGTH_SHORT).show();
    }

    /** 重启支付宝（v2.0.6）：root 下 force-stop 再拉起主号支付宝，让新勾选生效。
     * 无 root / 命令失败时明确提示手动重启，绝不静默无事发生。 */
    private void restartAlipay() {
        Toast.makeText(this, "正在重启支付宝…", Toast.LENGTH_SHORT).show();
        new Thread(new Runnable() {
            @Override
            public void run() {
                final boolean ok = runRootCommand(
                        "am force-stop com.eg.android.AlipayGphone"
                        + " && am start -n com.eg.android.AlipayGphone/.AlipayLogin");
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        Toast.makeText(MainActivity.this, ok
                                ? "支付宝已重启，新勾选已生效"
                                : "重启失败（可能没有 root）：请手动重启支付宝",
                                Toast.LENGTH_LONG).show();
                    }
                });
            }
        }, "XRScriptCapture-restart-alipay").start();
    }

    /** 以 root 跑一条 shell 命令：返回 true 仅当 su 存在且命令退出码为 0。 */
    private static boolean runRootCommand(String cmd) {
        Process p = null;
        try {
            p = Runtime.getRuntime().exec(new String[]{"su", "-c", cmd});
            int code = p.waitFor();
            return code == 0;
        } catch (Throwable ignored) {
            return false;
        } finally {
            if (p != null) {
                try {
                    p.destroy();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    /** 诊断摘要（v2.0.6）：正常 = status.log 里至少有一行已装 hook 的证明；
     * 否则按原因给不正常。标题行点一下展开/收起完整诊断。 */
    private void updateDiagTitle() {
        if (diagTitle == null) {
            return;
        }
        String state = diagSummary == null ? "—" : diagSummary;
        diagTitle.setText("诊断：" + state + (diagExpanded ? "（点一下收起）" : "（点一下展开）"));
    }

    /** 当前诊断文本对应的摘要（reload 里算出）。 */
    private String diagSummary;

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
                    e.time = o.optLong("time");
                    e.size = o.optLong("size");
                    e.kind = o.optString("kind");
                    // v2.0：index 里有 tags 就直接读；老 index 没有时按同一规则现场推断。
                    JSONArray arr = o.optJSONArray("tags");
                    if (arr != null) {
                        for (int i = 0; i < arr.length(); i++) {
                            e.tags.add(arr.optString(i));
                        }
                    }
                    if (e.tags.isEmpty()) {
                        e.tags.addAll(Arrays.asList(
                                CaptureStore.tagsFor(e.hook, e.name, e.kind)));
                    }
                    // 交叉校验：index 有记录但文件已不存在的，不计入统计也不显示。
                    if (e.file != null && !e.file.isEmpty()
                            && !new File(CaptureStore.DIR, e.file).exists()) {
                        continue;
                    }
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
            // 点名册与设置文件不是抓取内容，不进列表（v2.0）。
            if (n.equals("index.jsonl") || n.equals("status.log")
                    || n.equals("capture_settings.json") || n.equals("hooks.json")
                    || n.startsWith("rpc_census_") || !f.isFile()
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
            e.time = f.lastModified();
            e.timeStr = new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss",
                    java.util.Locale.getDefault()).format(new java.util.Date(f.lastModified()));
            e.tags.addAll(Arrays.asList(CaptureStore.tagsFor(e.hook, e.name, e.kind)));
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
                    || f.getName().equals("capture_settings.json")
                    || f.getName().equals("hooks.json")) {
                continue; // 保留诊断日志与设置；清空只删抓取记录
            }
            f.delete();
        }
        Toast.makeText(this, "已清空", Toast.LENGTH_SHORT).show();
    }

    /** 定时抓取设置（v1.7）与容量设置（v2.0）：从 capture_settings.json 读当前值。 */
    private void loadSchedSettings() {
        String[] s = CaptureStore.readSettings();
        schedEnabled = "true".equals(s[0]);
        int sm = CaptureStore.parseTimeMin(s[1]);
        int em = CaptureStore.parseTimeMin(s[2]);
        schedStartMin = sm >= 0 ? sm : 0;
        schedEndMin = em >= 0 ? em : 0;
        int cap = -1;
        try {
            cap = Integer.parseInt(s[3]);
        } catch (Exception ignored) {
        }
        capacityMb = cap > 0 ? cap : CaptureStore.DEFAULT_CAPACITY_MB;
        unlimited = s.length > 4 && "true".equals(s[4]);
    }

    private void refreshSchedUi() {
        schedUiUpdating = true;
        try {
            schedSwitch.setChecked(schedEnabled);
            schedStartBtn.setText("开始 " + CaptureStore.formatTimeMin(schedStartMin));
            schedEndBtn.setText("结束 " + CaptureStore.formatTimeMin(schedEndMin));
            schedStartBtn.setEnabled(schedEnabled);
            schedEndBtn.setEnabled(schedEnabled);
            capacityInput.setText(String.valueOf(capacityMb));
            unlimitedSwitch.setChecked(unlimited);
            capacityInput.setEnabled(!unlimited);
        } finally {
            schedUiUpdating = false;
        }
    }

    /** 改动立即写文件；支付宝进程里的 hook 最迟 60 秒后读到新值。 */
    private void writeSchedSettings() {
        CaptureStore.saveSettings(schedEnabled,
                CaptureStore.formatTimeMin(schedStartMin),
                CaptureStore.formatTimeMin(schedEndMin), capacityMb, unlimited);
    }

    /** 改动立即写文件并提示窗口；支付宝进程里的 hook 最迟 60 秒后读到新值。 */
    private void saveSchedSettings() {
        writeSchedSettings();
        Toast.makeText(this, schedEnabled
                ? "已保存：只在 " + CaptureStore.formatTimeMin(schedStartMin)
                        + "–" + CaptureStore.formatTimeMin(schedEndMin) + " 抓取（1 分钟内生效）"
                : "已保存：全天抓取", Toast.LENGTH_SHORT).show();
    }

    /** 容量输入框失焦/按完成时保存：非法输入恢复默认值。 */
    private void saveCapacityInput() {
        String s = capacityInput.getText().toString().trim();
        int v;
        try {
            v = Integer.parseInt(s);
        } catch (NumberFormatException e) {
            v = -1;
        }
        if (v <= 0) {
            v = CaptureStore.DEFAULT_CAPACITY_MB;
            Toast.makeText(this, "容量输入无效，已恢复默认 " + v + "MB",
                    Toast.LENGTH_SHORT).show();
        }
        if (v != capacityMb) {
            capacityMb = v;
            writeSchedSettings();
            Toast.makeText(this, "已保存：抓取容量上限 " + capacityMb + "MB",
                    Toast.LENGTH_SHORT).show();
        }
        refreshSchedUi();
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
