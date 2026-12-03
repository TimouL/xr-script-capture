package com.tim.xrscriptcapture;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Environment;
import android.provider.Settings;
import android.view.View;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;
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
 * normal/abnormal summary, tap to expand.
 * v2.0.7 全面重构：主界面只留顶栏（标题 + 重启支付宝 + 设置）、状态卡
 * （总计/占用/最近/状态四格，点一下展开完整诊断）、筛选栏（一行摘要，
 * 点开底部面板）、列表、底栏（刷新/清空/翻页）。筛选（四组维度）和设置
 * （Hook 勾选/预设/定时/容量）分别收到底部面板和单独的设置页里，主界面
 * 不再堆所有东西。 */
public class MainActivity extends Activity {

    private TextView hintView;
    private TextView diagView;
    private ListView listView;
    private final List<Entry> entries = new ArrayList<>();
    /** Entries actually shown (after the tag filter); click positions index this list. */
    private final List<Entry> shown = new ArrayList<>();
    private ArrayAdapter<String> adapter;

    /** 状态卡（v2.0.7）：总计/占用/最近/状态四格；点一下展开完整诊断。 */
    private TextView statTotal;
    private TextView statUsed;
    private TextView statLast;
    private TextView statState;
    private TextView diagHint;
    /** 诊断折叠：默认收起，点状态卡展开/收起完整诊断。 */
    private boolean diagExpanded;
    /** 当前诊断文本对应的摘要（reload 里算出）。 */
    private String diagSummary;

    /** 筛选栏（v2.0.7）：一行摘要，点开底部面板；面板里的选择先暂存，
     * 点“应用筛选”才生效。 */
    private TextView filterSummary;
    /** 各维度已选中的标签（空 = 该维度不过滤）；行内 OR、行间 AND。 */
    private final Set<String> selBusiness = new HashSet<>();
    private final Set<String> selType = new HashSet<>();
    private final Set<String> selSource = new HashSet<>();
    private final Set<String> selApi = new HashSet<>();
    /** 当前各标签的条数（reload 时算出，供筛选面板与点击重建用）。 */
    private Map<String, Integer> currentTagCounts = new HashMap<>();

    /** 分页（v2.0.6）：每页 100 条；上一页/下一页 + “第 X / Y 页”。 */
    private static final int PAGE_SIZE = 100;
    private int currentPage;
    private TextView pageInfo;
    private Button prevPageBtn;
    private Button nextPageBtn;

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

        hintView = findViewById(R.id.hint);
        diagView = findViewById(R.id.diag);
        diagView.setMovementMethod(new android.text.method.ScrollingMovementMethod());
        listView = findViewById(R.id.list);
        Button refreshBtn = findViewById(R.id.btn_refresh);
        Button clearBtn = findViewById(R.id.btn_clear);
        Button permBtn = findViewById(R.id.btn_perm);

        // 顶栏（v2.0.7）：重启支付宝 + 设置页入口。
        findViewById(R.id.btn_restart_alipay).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                restartAlipay();
            }
        });
        findViewById(R.id.btn_settings).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(MainActivity.this, SettingsActivity.class));
            }
        });

        // 状态卡（v2.0.7）：点一下展开/收起完整诊断。
        statTotal = findViewById(R.id.stat_total);
        statUsed = findViewById(R.id.stat_used);
        statLast = findViewById(R.id.stat_last);
        statState = findViewById(R.id.stat_state);
        diagHint = findViewById(R.id.diag_hint);
        diagView.setVisibility(View.GONE);
        findViewById(R.id.status_card).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                diagExpanded = !diagExpanded;
                diagView.setVisibility(diagExpanded ? View.VISIBLE : View.GONE);
                updateDiagHint();
            }
        });

        // 筛选栏（v2.0.7）：点开底部面板。
        filterSummary = findViewById(R.id.filter_summary);
        findViewById(R.id.filter_bar).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openFilterSheet();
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
        // 各标签的条数（筛选面板用）
        currentTagCounts = new HashMap<>();
        for (Entry e : entries) {
            for (String tag : e.tags) {
                Integer n = currentTagCounts.get(tag);
                currentTagCounts.put(tag, (n == null ? 0 : n.intValue()) + 1);
            }
        }
        currentPage = 0; // 刷新回第 1 页
        applyFilterAndRender();
        updateFilterBar();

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
        // 诊断摘要（v2.0.6）：只看一行就知道正常与否，详情点状态卡展开。
        if (!dir.exists()) {
            diagSummary = "不正常（抓取目录不存在）";
        } else if (noStatus) {
            diagSummary = "不正常（模块未写诊断）";
        } else if (diag.contains("hooked ")) {
            diagSummary = "正常";
        } else {
            diagSummary = "不正常（未见已装 hook）";
        }
        updateStatusState();
        updateDiagHint();
    }

    /** 按已选标签过滤并渲染当前页，同时刷新状态卡与分页栏。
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

    /** 状态卡（v2.0.7）：总计 / 占用 / 最近三格；状态格在 reload 末尾
     * 由 updateStatusState 单独填（诊断摘要算在 applyFilterAndRender 之后）。 */
    private void updateStats() {
        String last = "—";
        for (Entry e : entries) {
            if (last.equals("—")) {
                last = displayTime(e);
            }
        }
        long used = dirTotalBytes(CaptureStore.DIR);
        statTotal.setText(entries.size() + " 条");
        statUsed.setText(formatSize(used));
        statLast.setText(last);
    }

    /** 状态格：正常为绿字，不正常为红字；摘要由 reload 末尾算出。 */
    private void updateStatusState() {
        if (statState == null) {
            return;
        }
        String state = diagSummary == null ? "—" : diagSummary;
        statState.setText(state);
        if ("正常".equals(state)) {
            statState.setTextColor(0xFF1A9E54);
        } else {
            statState.setTextColor(0xFFB00020);
        }
    }

    /** 状态卡下的提示行：展开/收起诊断。 */
    private void updateDiagHint() {
        if (diagHint == null) {
            return;
        }
        diagHint.setText(diagExpanded ? "点一下收起诊断" : "点一下展开诊断");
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

    /** 筛选栏摘要：没选显示“未筛选”，否则按业务/类型/来源/接口顺序列出已选标签。 */
    private void updateFilterBar() {
        if (filterSummary == null) {
            return;
        }
        if (!hasFilterSelection()) {
            filterSummary.setText("未筛选");
            return;
        }
        StringBuilder sb = new StringBuilder();
        appendSelected(sb, selBusiness);
        appendSelected(sb, selType);
        appendSelected(sb, selSource);
        appendSelected(sb, selApi);
        filterSummary.setText(sb.toString());
    }

    private void appendSelected(StringBuilder sb, Set<String> selected) {
        for (String tag : selected) {
            if (sb.length() > 0) {
                sb.append(" · ");
            }
            sb.append(tag);
        }
    }

    /** 是否有任何维度的筛选选中。 */
    private boolean hasFilterSelection() {
        return !selBusiness.isEmpty() || !selType.isEmpty()
                || !selSource.isEmpty() || !selApi.isEmpty();
    }

    /** 筛选底部面板（v2.0.7）：四组维度（业务 / 类型 / 来源 / 接口），每组
     * 一行横向可滚的 chips；行内 OR、行间 AND。面板里的选择先暂存，点
     * “应用筛选”才生效并回第 1 页；直接关掉则丢弃暂存的选择。 */
    private void openFilterSheet() {
        final Set<String> tmpBusiness = new HashSet<>(selBusiness);
        final Set<String> tmpType = new HashSet<>(selType);
        final Set<String> tmpSource = new HashSet<>(selSource);
        final Set<String> tmpApi = new HashSet<>(selApi);
        final Dialog dialog = new Dialog(this);
        dialog.setTitle("筛选");
        android.widget.ScrollView scroll = new android.widget.ScrollView(this);
        final LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        float density = getResources().getDisplayMetrics().density;
        int pad = (int) (12 * density + 0.5f);
        body.setPadding(pad, pad, pad, pad);
        scroll.addView(body);
        dialog.setContentView(scroll);
        buildFilterSheetContent(body, tmpBusiness, tmpType, tmpSource, tmpApi, dialog);
        dialog.show();
    }

    /** 构建/重建筛选面板内容（chip 点一下就重建一次，只为刷新选中样式）。 */
    private void buildFilterSheetContent(final LinearLayout body,
                                         final Set<String> tmpBusiness,
                                         final Set<String> tmpType,
                                         final Set<String> tmpSource,
                                         final Set<String> tmpApi,
                                         final Dialog dialog) {
        body.removeAllViews();
        List<List<String>> groups = computeTagGroups();
        final Runnable rebuild = new Runnable() {
            @Override
            public void run() {
                buildFilterSheetContent(body, tmpBusiness, tmpType, tmpSource, tmpApi, dialog);
            }
        };
        addChipRow(body, "业务", groups.get(0), currentTagCounts, tmpBusiness, rebuild);
        addChipRow(body, "类型", groups.get(1), currentTagCounts, tmpType, rebuild);
        addChipRow(body, "来源", groups.get(2), currentTagCounts, tmpSource, rebuild);
        addChipRow(body, "接口", groups.get(3), currentTagCounts, tmpApi, rebuild);
        float density = getResources().getDisplayMetrics().density;
        int margin = (int) (4 * density + 0.5f);
        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        btnRow.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT));
        Button clearBtn = new Button(this);
        clearBtn.setText("清除");
        LinearLayout.LayoutParams clearLp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        clearLp.setMargins(0, margin, margin, 0);
        clearBtn.setLayoutParams(clearLp);
        clearBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                tmpBusiness.clear();
                tmpType.clear();
                tmpSource.clear();
                tmpApi.clear();
                buildFilterSheetContent(body, tmpBusiness, tmpType, tmpSource, tmpApi, dialog);
            }
        });
        btnRow.addView(clearBtn);
        Button applyBtn = new Button(this);
        applyBtn.setText("应用筛选");
        LinearLayout.LayoutParams applyLp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 2f);
        applyLp.setMargins(margin, margin, 0, 0);
        applyBtn.setLayoutParams(applyLp);
        applyBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                selBusiness.clear();
                selBusiness.addAll(tmpBusiness);
                selType.clear();
                selType.addAll(tmpType);
                selSource.clear();
                selSource.addAll(tmpSource);
                selApi.clear();
                selApi.addAll(tmpApi);
                currentPage = 0; // 切筛选回第 1 页
                applyFilterAndRender();
                updateFilterBar();
                dialog.dismiss();
            }
        });
        btnRow.addView(applyBtn);
        body.addView(btnRow);
    }

    /** 按维度把当前已抓内容的标签分组：业务（固定顺序）、类型（固定顺序）、
     * 来源（hook 名）、接口（其余 op/api 短名，按字母排）。 */
    private List<List<String>> computeTagGroups() {
        Set<String> sources = new HashSet<>();
        for (Entry e : entries) {
            if (e.hook != null && !e.hook.isEmpty()) {
                sources.add(e.hook);
            }
        }
        List<String> business = new ArrayList<>();
        for (String b : BUSINESS_ORDER) {
            if (currentTagCounts.containsKey(b)) {
                business.add(b);
            }
        }
        List<String> types = new ArrayList<>();
        for (String t : TYPE_ORDER) {
            if (currentTagCounts.containsKey(t)) {
                types.add(t);
            }
        }
        List<String> sourceTags = new ArrayList<>();
        List<String> apiTags = new ArrayList<>();
        for (String tag : currentTagCounts.keySet()) {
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
        List<List<String>> groups = new ArrayList<>();
        groups.add(business);
        groups.add(types);
        groups.add(sourceTags);
        groups.add(apiTags);
        return groups;
    }

    /** 一组筛选 chips：维度名标签 + 横向可滚动的 chips；空维度不显示。
     * 点 chip 只切换暂存的选中集，然后由 onToggle 重建面板内容刷新样式。 */
    private void addChipRow(LinearLayout parent, String label, List<String> tags,
                            Map<String, Integer> tagCounts, final Set<String> selected,
                            final Runnable onToggle) {
        if (tags.isEmpty()) {
            return;
        }
        float density = getResources().getDisplayMetrics().density;
        int pad = (int) (8 * density + 0.5f);
        int margin = (int) (4 * density + 0.5f);
        TextView name = new TextView(this);
        name.setText(label);
        name.setTextSize(12);
        name.setPadding(0, pad, 0, pad / 2);
        parent.addView(name);
        android.widget.HorizontalScrollView scroll = new android.widget.HorizontalScrollView(this);
        scroll.setHorizontalScrollBarEnabled(false);
        scroll.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT));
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
                    onToggle.run();
                }
            });
            chips.addView(chip);
        }
        scroll.addView(chips);
        parent.addView(scroll);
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
