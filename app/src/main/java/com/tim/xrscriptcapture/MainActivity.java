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

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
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
 * 不再堆所有东西。
 * v2.0.8 卡崩修复（spec §3）：P0-1 reload() 移出主线程（后台加载 +
 * 先显示后填充，加载代号丢弃过期结果）；P0-2 索引解析降级为字段抽取
 * （CaptureStore.extractStringField/extractField）+ 尾部截断加载（初始
 * 只读最新 2,000 条，加“加载全部”入口）；P0-3 每轮 reload 只扫一次
 * 目录（listFiles 结果共用），占用字节数缓存；P0-4 SimpleDateFormat
 * 只建一次，显示时间加载时算好缓存；P1-1 列表里单列“历史归档”入口
 * （按需加载 index-*.jsonl）；P1-5 deleteAll() 放后台线程；P2-2
 * Entry.tags 改 String[]、业务标签懒算；顶部统计加 HTTP N 与小程序 N
 * （kind=minihttp 单独计数）。 */
public class MainActivity extends Activity {

    private TextView hintView;
    private TextView diagView;
    private ListView listView;
    private final List<Entry> entries = new ArrayList<>();
    /** Entries actually shown (after the tag filter); click positions index this list. */
    private final List<Entry> shown = new ArrayList<>();
    private ArrayAdapter<String> adapter;
    /** “清空”按钮：删除放后台跑，删除中禁用防重入（P1-5）。 */
    private Button clearBtn;
    /** 删除进行中标志，防重入。 */
    private volatile boolean deleting;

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
    /** Hook 点图形化诊断（v2.0.10）：标题 + 灯列表，随诊断一起展开/收起。 */
    private TextView hookStatusTitle;
    private android.widget.LinearLayout hookStatusList;
    private android.widget.ScrollView hookStatusScroll;
    /** 绿灯闪烁动画（v2.0.10）：每次重绘先停掉旧的，避免泄漏与叠加。 */
    private final java.util.List<android.animation.ObjectAnimator> blinkAnimators =
            new ArrayList<>();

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

    /** P0-1：加载代号，每次 reload() 加一；后台线程回主线程前核对代号，
     * 连续触发时丢弃过期结果；onDestroy() 时再加一，销毁后不回调。 */
    private volatile int loadGeneration;
    /** Activity 已销毁（后台回调的另一重 guard）。 */
    private volatile boolean destroyed;

    /** P0-2：初始加载只从索引尾部（最新）读前 2,000 条。 */
    private static final int INDEX_TAIL_LIMIT = 2000;
    /** 已点“加载全部”时全量读索引（否则只读尾部）。 */
    private boolean loadAllEntries;
    /** 当前在看的索引文件（默认 index.jsonl；归档入口切到 index-*.jsonl）。 */
    private String currentIndexName = "index.jsonl";
    /** 当前索引文件的总行数（尾部截断时“加载全部”入口用）。 */
    private int totalIndexLines;
    /** 当前列表是否被尾部截断（只加载了最新 2,000 条）。 */
    private boolean indexTruncated;
    /** 全索引里 kind=http / kind=minihttp 的条数（顶部统计用，截断时也全量计）。 */
    private int httpCount;
    private int miniHttpCount;
    /** P0-3：占用字节数缓存，每轮 reload 算一次，不再每次渲染重扫。 */
    private long cachedDirBytes;
    /** P1-1：DIR 下的归档索引文件（index-*.jsonl），最新在前。 */
    private List<String> archiveFiles = new ArrayList<>();

    /** 列表末尾的附加入口（只在最后一页出现）：加载全部 / 历史归档 / 返回当前索引。 */
    private static final int EXTRA_LOAD_ALL = 1;
    private static final int EXTRA_ARCHIVE = 2;
    private static final int EXTRA_BACK_TO_CURRENT = 3;
    /** 与 applyFilterAndRender() 追加的附加行一一对应。 */
    private final List<Integer> extraActions = new ArrayList<>();

    static final class Entry {
        String hook;
        String name;
        String file;
        String timeStr;
        /** epoch 毫秒（index 里的 time 字段；目录扫描来的取文件 mtime）。显示时间从它按系统时区格式化。 */
        long time;
        long size;
        String kind;
        /** 标签（index 里有就直接读，没有就按 CaptureStore.tagsFor 现场推断）。
         * P2-2：数组代替 ArrayList，每条省一次 list 分配。 */
        String[] tags = new String[0];
        /** P0-4：显示用时间字符串缓存，第一次渲染时算好，之后直接取。 */
        String displayTimeCache;
        /** P2-2：业务标签缓存（null = 未算）；先查 tags 数组里已有的业务标签，
         * 没有才调 CaptureStore.businessTag() 现算。 */
        String businessTagCache;
    }

    /** P0-4：一个 static final SimpleDateFormat 复用，只在主线程用
     * （displayTime() 只在渲染/详情等主线程路径调，无线程安全问题）。 */
    private static final java.text.SimpleDateFormat TIME_FORMAT;
    static {
        TIME_FORMAT = new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss",
                java.util.Locale.getDefault());
        TIME_FORMAT.setTimeZone(java.util.TimeZone.getDefault());
    }

    /** 把 epoch 毫秒按设备当前系统时区格式化（自动跟随系统时区设置，不写死时区）。 */
    static String formatLocalTime(long epochMs) {
        return TIME_FORMAT.format(new java.util.Date(epochMs));
    }

    /** 显示用时间：优先用 epoch 按系统时区格式化；没有 epoch 时退回 timeStr。
     * P0-4：算一次存进 Entry，渲染时直接取。 */
    private static String displayTime(Entry e) {
        if (e.displayTimeCache != null) {
            return e.displayTimeCache;
        }
        String s;
        if (e.time > 0) {
            s = formatLocalTime(e.time);
        } else {
            s = e.timeStr == null ? "" : e.timeStr;
        }
        e.displayTimeCache = s;
        return s;
    }

    /** P2-2：业务标签懒算——先用 tags 数组里已有的业务标签（index 里有就
     * 直接用，不调 businessTag）；没有才按名字现算一次并缓存。 */
    private static String businessTagOf(Entry e) {
        if (e.businessTagCache != null) {
            return e.businessTagCache;
        }
        for (String tag : e.tags) {
            if (isBusinessTag(tag)) {
                e.businessTagCache = tag;
                return tag;
            }
        }
        String b = CaptureStore.businessTag(e.name);
        e.businessTagCache = b;
        return b;
    }

    private static boolean isBusinessTag(String tag) {
        if (tag == null) {
            return false;
        }
        for (String b : BUSINESS_ORDER) {
            if (b.equals(tag)) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsTag(String[] tags, String tag) {
        if (tags == null || tag == null) {
            return false;
        }
        for (String t : tags) {
            if (tag.equals(t)) {
                return true;
            }
        }
        return false;
    }

    /** 新est-first 排序：time 降序；time 相同按下 file/name 排（timeStr 可能为空，
     * 不再拿它当 tiebreak）。 */
    private static final java.util.Comparator<Entry> ENTRY_COMPARATOR =
            new java.util.Comparator<Entry>() {
                @Override
                public int compare(Entry a, Entry b) {
                    if (a.time != b.time) {
                        return Long.compare(b.time, a.time);
                    }
                    int c = compareStr(b.file, a.file);
                    if (c != 0) {
                        return c;
                    }
                    return compareStr(b.name, a.name);
                }
            };

    private static int compareStr(String a, String b) {
        if (a == null) {
            return b == null ? 0 : -1;
        }
        if (b == null) {
            return 1;
        }
        return a.compareTo(b);
    }

    /** 后台加载一次 reload 的全部结果，主线程回调时一次性换上。 */
    private static final class LoadResult {
        final List<Entry> entries = new ArrayList<>();
        Map<String, Integer> tagCounts = new HashMap<>();
        int totalIndexLines;
        boolean indexTruncated;
        int httpCount;
        int miniHttpCount;
        int scannedAdded;
        long dirBytes;
        List<String> archiveFiles = new ArrayList<>();
        String diag = "";
        boolean dirExists;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // v2.0.12: 只留布局里的标题行，隐藏系统 ActionBar——否则 ActionBar 的
        // “XR脚本抓取”和布局里的 TextView 标题叠在一起，两个应用名标题占地方。
        // 隐藏后顶栏只剩一行：标题 + 重启支付宝 + 设置。
        try {
            android.app.ActionBar ab = getActionBar();
            if (ab != null) {
                ab.hide();
            }
        } catch (Throwable ignored) {
        }
        setContentView(R.layout.activity_main);

        // v2.0.14：左上角标题带版本号（XR脚本抓取 v2.0.15），一眼看出装的是哪个版本。
        // v2.0.15：BuildConfig 需在 build.gradle 开 buildFeatures 才会生成。
        try {
            android.widget.TextView titleView = findViewById(R.id.title_text);
            if (titleView != null) {
                titleView.setText("XR脚本抓取 v" + BuildConfig.VERSION_NAME);
            }
        } catch (Throwable ignored) {
        }

        hintView = findViewById(R.id.hint);
        diagView = findViewById(R.id.diag);
        diagView.setMovementMethod(new android.text.method.ScrollingMovementMethod());
        listView = findViewById(R.id.list);
        Button refreshBtn = findViewById(R.id.btn_refresh);
        clearBtn = findViewById(R.id.btn_clear);
        Button permBtn = findViewById(R.id.btn_perm);

        // 顶栏（v2.0.7）：重启支付宝 + 设置页入口。
        // v2.0.9：重启先弹确认框，确认后才执行（电源图标 + 确认框，不再像刷新）。
        findViewById(R.id.btn_restart_alipay).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                confirmRestartAlipay();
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
        hookStatusTitle = findViewById(R.id.hook_status_title);
        hookStatusList = findViewById(R.id.hook_status_list);
        hookStatusScroll = findViewById(R.id.hook_status_scroll);
        diagView.setVisibility(View.GONE);
        findViewById(R.id.status_card).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                diagExpanded = !diagExpanded;
                diagView.setVisibility(diagExpanded ? View.VISIBLE : View.GONE);
                if (hookStatusTitle != null) {
                    hookStatusTitle.setVisibility(diagExpanded ? View.VISIBLE : View.GONE);
                }
                if (hookStatusScroll != null) {
                    hookStatusScroll.setVisibility(diagExpanded ? View.VISIBLE : View.GONE);
                }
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
                int pageStart = currentPage * PAGE_SIZE;
                int pageCount = Math.min(PAGE_SIZE, Math.max(0, shown.size() - pageStart));
                if (position >= pageCount) {
                    // 最后一页末尾的附加入口（加载全部 / 历史归档 / 返回当前索引）。
                    int extraIdx = position - pageCount;
                    if (extraIdx >= 0 && extraIdx < extraActions.size()) {
                        handleExtraAction(extraActions.get(extraIdx));
                    }
                    return;
                }
                Entry e = shown.get(pageStart + position);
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
                                // P1-5：deleteAll() 自己放后台跑，删完回主线程 reload()，
                                // 这里不再紧接着调 reload()。
                                deleteAll();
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

    @Override
    protected void onDestroy() {
        destroyed = true;
        loadGeneration++; // 让已在跑的后台加载回主线程时丢弃结果
        // 停掉绿灯闪烁动画，避免泄漏。
        for (android.animation.ObjectAnimator a : blinkAnimators) {
            try {
                a.cancel();
            } catch (Throwable ignored) {
            }
        }
        blinkAnimators.clear();
        super.onDestroy();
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

    private static String joinTags(String[] tags) {
        if (tags == null || tags.length == 0) {
            return "—";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < tags.length; i++) {
            if (i > 0) {
                sb.append(" / ");
            }
            sb.append(tags[i]);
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

    /** P0-1：reload() 移出主线程。主线程只做权限提示 + 首次加载显示
     * “加载中…”（已有列表时保留旧列表）；loadFromIndex() + scanDir() +
     * 排序 + 标签计数 + 诊断读取全在后台线程做完，完成后 runOnUiThread
     * 一次性换上；加载代号过期或 Activity 已销毁时丢弃结果。 */
    private void reload() {
        boolean hasPerm = Environment.isExternalStorageManager();
        hintView.setVisibility(hasPerm ? View.GONE : View.VISIBLE);
        findViewById(R.id.btn_perm).setVisibility(hasPerm ? View.GONE : View.VISIBLE);

        final int gen = ++loadGeneration;
        // 加载期间：已有列表保留；首次加载（列表为空）显示“加载中…”。
        if (entries.isEmpty() && adapter != null) {
            adapter.clear();
            adapter.add("加载中…");
            adapter.notifyDataSetChanged();
            if (statTotal != null) {
                statTotal.setText("加载中…");
            }
        }
        final String indexName = currentIndexName;
        final boolean loadAll = loadAllEntries;
        new Thread(new Runnable() {
            @Override
            public void run() {
                final LoadResult res = new LoadResult();
                File dir = CaptureStore.DIR;
                res.dirExists = dir.exists();
                // P0-3：一次 reload 只 listFiles() 一次，结果在 scanDir()、
                // 占用统计、归档列表之间共用。
                File[] files = res.dirExists ? dir.listFiles() : null;
                if (res.dirExists) {
                    loadFromIndex(new File(dir, indexName), res.entries, loadAll, res);
                    // Always merge the directory scan: files the module never indexed
                    // (.dis.txt pushed back from the VM, decoded on-device, or left
                    // over after the index was cleared) must still show up.
                    res.scannedAdded = scanDir(dir, files, res.entries);
                    // P0-2：尾部读入天然倒序；只有目录扫描并入了未进索引的文件时
                    // 才需要再排一次（index 部分本身已是 newest-first）。
                    if (res.scannedAdded > 0) {
                        Collections.sort(res.entries, ENTRY_COMPARATOR);
                    }
                }
                res.dirBytes = dirTotalBytes(files);
                res.archiveFiles = listArchiveIndexes(files);
                // 各标签的条数（筛选面板用）；业务标签只在 tags 数组里没有时现算。
                res.tagCounts = new HashMap<>();
                for (Entry e : res.entries) {
                    for (String tag : e.tags) {
                        Integer n = res.tagCounts.get(tag);
                        res.tagCounts.put(tag, (n == null ? 0 : n.intValue()) + 1);
                    }
                    String b = businessTagOf(e);
                    if (b != null && !containsTag(e.tags, b)) {
                        Integer n = res.tagCounts.get(b);
                        res.tagCounts.put(b, (n == null ? 0 : n.intValue()) + 1);
                    }
                }
                // Diagnostics: what the module itself reported from inside Alipay.
                res.diag = CaptureStore.readStatus(25);
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        // 过期结果（连续触发时旧的那次）与销毁后的回调直接丢弃。
                        if (destroyed || gen != loadGeneration) {
                            return;
                        }
                        entries.clear();
                        entries.addAll(res.entries);
                        currentTagCounts = res.tagCounts;
                        totalIndexLines = res.totalIndexLines;
                        indexTruncated = res.indexTruncated;
                        httpCount = res.httpCount;
                        miniHttpCount = res.miniHttpCount;
                        cachedDirBytes = res.dirBytes;
                        archiveFiles = res.archiveFiles;
                        currentPage = 0; // 刷新回第 1 页
                        applyFilterAndRender();
                        updateFilterBar();

                        String diag = res.diag;
                        boolean noStatus = diag.isEmpty();
                        if (noStatus) {
                            if (!res.dirExists) {
                                diag = "抓取目录还不存在：模块在支付宝里还没有写过任何东西。\n"
                                        + "请确认：已在 LSPosed 里启用本模块（作用域只勾支付宝），\n"
                                        + "然后重启支付宝、跑一轮 XR 任务，再点刷新。";
                            } else {
                                diag = "目录已存在，但模块还没有写过诊断信息。\n"
                                        + "重启支付宝、跑一轮 XR 任务后再点刷新。";
                            }
                        }
                        diagView.setText(diag);
                        // Hook 点图形化诊断（v2.0.10）：随每次刷新重绘。
                        renderHookStatus();
                        // 诊断摘要（v2.0.6）：只看一行就知道正常与否，详情点状态卡展开。
                        if (!res.dirExists) {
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
                });
            }
        }, "XRScriptCapture-reload").start();
    }

    /** 按已选标签过滤并渲染当前页，同时刷新状态卡与分页栏。
     * 分页（v2.0.6）：只渲染当前页的 100 条；页数按过滤后的条数算。
     * 最后一页末尾追加附加入口（加载全部 / 历史归档 / 返回当前索引）。 */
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
        // 附加入口只放最后一页。
        extraActions.clear();
        if (currentPage == total - 1) {
            if (indexTruncated) {
                lines.add("▼ 加载全部（共 " + totalIndexLines + " 条）");
                extraActions.add(EXTRA_LOAD_ALL);
            }
            if (isViewingArchive()) {
                lines.add("▲ 返回当前索引（index.jsonl）");
                extraActions.add(EXTRA_BACK_TO_CURRENT);
            } else if (!archiveFiles.isEmpty()) {
                lines.add("▦ 历史归档（" + archiveFiles.size() + " 个索引文件，点击查看）");
                extraActions.add(EXTRA_ARCHIVE);
            }
        }
        adapter.clear();
        adapter.addAll(lines);
        adapter.notifyDataSetChanged();
        updateStats();
        updatePageUi();
    }

    /** 附加入口的点击处理。 */
    private void handleExtraAction(int action) {
        if (action == EXTRA_LOAD_ALL) {
            loadAllEntries = true;
            reload();
        } else if (action == EXTRA_ARCHIVE) {
            showArchiveDialog();
        } else if (action == EXTRA_BACK_TO_CURRENT) {
            currentIndexName = "index.jsonl";
            loadAllEntries = false;
            reload();
        }
    }

    private boolean isViewingArchive() {
        return !"index.jsonl".equals(currentIndexName);
    }

    /** P1-1：历史归档入口——列出 DIR 下的 index-*.jsonl，点一个就按需加载
     * 该归档索引（尾部 2,000 条）；在看归档时首项为返回当前索引。 */
    private void showArchiveDialog() {
        final List<String> names = new ArrayList<>(archiveFiles);
        final boolean viewingArchive = isViewingArchive();
        final String[] items = new String[names.size() + (viewingArchive ? 1 : 0)];
        int i = 0;
        if (viewingArchive) {
            items[i++] = "返回当前索引（index.jsonl）";
        }
        for (String n : names) {
            items[i++] = n;
        }
        new AlertDialog.Builder(this)
                .setTitle("历史归档")
                .setItems(items, new android.content.DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(android.content.DialogInterface d, int which) {
                        if (viewingArchive && which == 0) {
                            currentIndexName = "index.jsonl";
                        } else {
                            int idx = viewingArchive ? which - 1 : which;
                            currentIndexName = names.get(idx);
                        }
                        loadAllEntries = false;
                        reload();
                    }
                })
                .show();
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
     * 的一个选中标签；某行没选时该行不过滤；四行都没选时显示全部。
     * 业务行走懒算的 businessTagOf()，其余行直接查 tags 数组。 */
    private boolean matchesFilter(Entry e) {
        return matchesDim(e, selBusiness, true) && matchesDim(e, selType, false)
                && matchesDim(e, selSource, false) && matchesDim(e, selApi, false);
    }

    private boolean matchesDim(Entry e, Set<String> selected, boolean business) {
        if (selected.isEmpty()) {
            return true;
        }
        if (business) {
            return selected.contains(businessTagOf(e));
        }
        for (String tag : e.tags) {
            if (selected.contains(tag)) {
                return true;
            }
        }
        return false;
    }

    /** 状态卡（v2.0.7）：总计 / 占用 / 最近三格；状态格在 reload 末尾
     * 由 updateStatusState 单独填（诊断摘要算在 applyFilterAndRender 之后）。
     * P0-3：占用直接取缓存值，不再每次渲染重扫目录。
     * 顶部统计第二行：HTTP N 与小程序 N（kind=minihttp 单独计数，全索引口径）。 */
    private void updateStats() {
        String last = entries.isEmpty() ? "—" : displayTime(entries.get(0));
        String total = indexTruncated
                ? entries.size() + " / " + totalIndexLines + " 条"
                : entries.size() + " 条";
        statTotal.setText(total + "\nHTTP " + httpCount + " · 小程序 " + miniHttpCount);
        statUsed.setText(formatSize(cachedDirBytes));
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

    /** Hook 点图形化诊断（v2.0.10，v2.0.13 改配色）：读 hook_status.json，
     * 按红→黄→绿→灰→黑排序渲染。红/黄/绿/灰闪烁（alpha 动画），黑灯常亮。
     * 黑 = 配置里未启用，灰 = 已启用但类还没加载（未加载）。
     * 文件不存在时只显示一行提示（hook 进程还没写过状态，重启支付宝跑一轮
     * XR 任务后就有）。 */
    private void renderHookStatus() {
        if (hookStatusList == null) {
            return;
        }
        // 停掉上一轮的闪烁动画，避免叠加与泄漏。
        for (android.animation.ObjectAnimator a : blinkAnimators) {
            try {
                a.cancel();
            } catch (Throwable ignored) {
            }
        }
        blinkAnimators.clear();
        hookStatusList.removeAllViews();

        String json = CaptureStore.readHookStatusJson();
        if (json == null || json.isEmpty()) {
            android.widget.TextView hint = new android.widget.TextView(this);
            hint.setText("暂无 Hook 点状态：重启支付宝、跑一轮 XR 任务后再点刷新。");
            hint.setTextSize(12);
            hint.setTextColor(0xFF888888);
            hookStatusList.addView(hint);
            return;
        }

        // 解析出每点的状态，拼成待渲染项。
        java.util.List<HookStatusItem> items = new ArrayList<>();
        try {
            org.json.JSONObject root = new org.json.JSONObject(json);
            org.json.JSONObject points = root.optJSONObject("points");
            String[] keys = CaptureStore.HOOK_POINT_KEYS;
            String[] names = CaptureStore.HOOK_POINT_NAMES;
            String[] descs = CaptureStore.HOOK_POINT_DESCS;
            for (int i = 0; i < keys.length; i++) {
                int state = CaptureStore.HOOK_STATE_GRAY;
                String detail = "";
                if (points != null && points.has(keys[i])) {
                    org.json.JSONObject p = points.optJSONObject(keys[i]);
                    if (p != null) {
                        state = p.optInt("state", CaptureStore.HOOK_STATE_GRAY);
                        detail = p.optString("detail", "");
                    }
                }
                // 没上报过的点按灰灯处理（已启用但类还没加载）。
                items.add(new HookStatusItem(keys[i],
                        i < names.length ? names[i] : keys[i],
                        i < descs.length ? descs[i] : "",
                        state, detail));
            }
        } catch (Throwable t) {
            android.widget.TextView hint = new android.widget.TextView(this);
            hint.setText("Hook 点状态解析失败：" + t.getMessage());
            hint.setTextSize(12);
            hint.setTextColor(0xFFB00020);
            hookStatusList.addView(hint);
            return;
        }

        // 排序：红→黄→绿→灰→黑（黑排最后）；同状态按点 key 顺序。
        // 优先级：红 4、黄 3、绿 2、灰 1、黑 0。
        java.util.Collections.sort(items, new java.util.Comparator<HookStatusItem>() {
            @Override
            public int compare(HookStatusItem a, HookStatusItem b) {
                return Integer.compare(hookStatePriority(b.state),
                        hookStatePriority(a.state));
            }
        });

        for (HookStatusItem item : items) {
            hookStatusList.addView(buildHookStatusRow(item));
        }
    }

    /** Hook 点排序优先级（v2.0.13）：红 4 → 黄 3 → 绿 2 → 灰 1 → 黑 0（黑排最后）。 */
    private static int hookStatePriority(int state) {
        switch (state) {
            case CaptureStore.HOOK_STATE_RED:
                return 4;
            case CaptureStore.HOOK_STATE_YELLOW:
                return 3;
            case CaptureStore.HOOK_STATE_GREEN:
                return 2;
            case CaptureStore.HOOK_STATE_BLACK:
                return 0;
            default:
                return 1;
        }
    }

    /** 一行 Hook 点状态：彩灯 + 名称/说明 + 状态标签。 */
    private android.view.View buildHookStatusRow(HookStatusItem item) {
        android.widget.LinearLayout row = new android.widget.LinearLayout(this);
        row.setOrientation(android.widget.LinearLayout.HORIZONTAL);
        row.setGravity(android.view.Gravity.CENTER_VERTICAL);
        int pad = (int) (8 * getResources().getDisplayMetrics().density);
        row.setPadding(0, pad / 2, 0, pad / 2);

        // 彩灯：16dp 圆点。
        android.view.View dot = new android.view.View(this);
        int dotSize = (int) (12 * getResources().getDisplayMetrics().density);
        android.widget.LinearLayout.LayoutParams dotParams =
                new android.widget.LinearLayout.LayoutParams(dotSize, dotSize);
        dotParams.rightMargin = (int) (10 * getResources().getDisplayMetrics().density);
        dot.setLayoutParams(dotParams);
        android.graphics.drawable.GradientDrawable bg =
                new android.graphics.drawable.GradientDrawable();
        bg.setShape(android.graphics.drawable.GradientDrawable.OVAL);
        int color;
        String tag;
        switch (item.state) {
            case CaptureStore.HOOK_STATE_RED:
                color = 0xFFE5484D;
                tag = "断开";
                break;
            case CaptureStore.HOOK_STATE_YELLOW:
                color = 0xFFF5A623;
                tag = "重试中";
                break;
            case CaptureStore.HOOK_STATE_GREEN:
                color = 0xFF2EA043;
                tag = "正常";
                break;
            case CaptureStore.HOOK_STATE_BLACK:
                color = 0xFF000000;
                tag = "未启用";
                break;
            default:
                color = 0xFF9AA0A6;
                tag = "未加载";
                break;
        }
        bg.setColor(color);
        dot.setBackground(bg);
        row.addView(dot);

        // v2.0.13：除黑灯外都闪烁（alpha 1 ↔ 0.35 循环）；黑灯常亮。
        if (item.state != CaptureStore.HOOK_STATE_BLACK) {
            android.animation.ObjectAnimator anim =
                    android.animation.ObjectAnimator.ofFloat(dot, "alpha", 1f, 0.35f, 1f);
            anim.setDuration(1600);
            anim.setRepeatCount(android.animation.ValueAnimator.INFINITE);
            anim.start();
            blinkAnimators.add(anim);
        }

        // 名称 + 说明。
        android.widget.LinearLayout texts = new android.widget.LinearLayout(this);
        texts.setOrientation(android.widget.LinearLayout.VERTICAL);
        android.widget.LinearLayout.LayoutParams textParams =
                new android.widget.LinearLayout.LayoutParams(
                        0, android.widget.LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        texts.setLayoutParams(textParams);
        android.widget.TextView nameView = new android.widget.TextView(this);
        nameView.setText(item.name);
        nameView.setTextSize(14);
        nameView.setTypeface(null, android.graphics.Typeface.BOLD);
        texts.addView(nameView);
        String sub = (item.detail != null && !item.detail.isEmpty())
                ? item.detail : item.desc;
        if (sub != null && !sub.isEmpty()) {
            android.widget.TextView descView = new android.widget.TextView(this);
            descView.setText(sub);
            descView.setTextSize(12);
            descView.setTextColor(0xFF888888);
            texts.addView(descView);
        }
        row.addView(texts);

        // 状态标签。
        android.widget.TextView tagView = new android.widget.TextView(this);
        tagView.setText(tag);
        tagView.setTextSize(11);
        tagView.setTextColor(color);
        row.addView(tagView);
        return row;
    }

    /** Hook 点诊断渲染项（内部用）。 */
    private static class HookStatusItem {
        final String key;
        final String name;
        final String desc;
        final int state;
        final String detail;

        HookStatusItem(String key, String name, String desc, int state, String detail) {
            this.key = key;
            this.name = name;
            this.desc = desc;
            this.state = state;
            this.detail = detail;
        }
    }

    /** P0-3：目录实际占用——用本轮 reload 共用的那次 listFiles() 结果算，
     * 不再每次调用都重新 listFiles()。 */
    private static long dirTotalBytes(File[] files) {
        long total = 0;
        if (files == null) {
            return 0;
        }
        for (File f : files) {
            if (f.isFile()) {
                total += f.length();
            }
        }
        return total;
    }

    /** P1-1：DIR 下的归档索引文件（index-*.jsonl），文件名含时间戳，
     * 倒序即最新在前；用本轮 reload 共用的 listFiles() 结果，不再扫目录。 */
    private static List<String> listArchiveIndexes(File[] files) {
        List<String> out = new ArrayList<>();
        if (files == null) {
            return out;
        }
        for (File f : files) {
            String n = f.getName();
            if (n.startsWith("index-") && n.endsWith(".jsonl") && f.isFile()) {
                out.add(n);
            }
        }
        Collections.sort(out, Collections.reverseOrder());
        return out;
    }

    /** 业务标签的固定顺序；类型标签的固定顺序；来源与 op 按字母排。 */
    private static final String[] BUSINESS_ORDER = {
            "农场", "森林", "庄园", "海洋", "芝麻", "游戏中心", "金豆", "会员", "运动", "广告", "跳转", "其他"};
    private static final String[] TYPE_ORDER = {
            "js", "bin", "dis", "rpc", "mtop", "trigger", "xlight", "h5", "http", "minihttp"};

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

    /** 点重启先弹确认框（v2.0.9）：说明会强制停止并拉起支付宝、需要 root，
     * 确认后才执行。v2.0.10：标题里写清是分身还是主应用，避免误会。 */
    private void confirmRestartAlipay() {
        final int userId = currentUserId();
        final String who = userId == 999 ? "分身" : userId == 0 ? "主应用" : ("用户 " + userId);
        new android.app.AlertDialog.Builder(this)
                .setTitle("重启" + who + "的支付宝？")
                .setMessage("将强制停止" + who + "的支付宝并重新拉起，让新勾选的 Hook 生效。\n需要 root 权限；没有 root 时请手动重启。")
                .setPositiveButton("重启", new android.content.DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(android.content.DialogInterface d, int which) {
                        restartAlipay();
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    /** 当前 Android 用户 id（主应用 0，分身 999）；取不到返回 -1。
     * 用 Process.myUid() / 100000（公开 API）：UID = userId * 100000 + 应用 id，
     * 所以除以 100000 就是 userId。UserHandle.myUserId() 是 @hide，不在
     * 公开 android.jar 里，编译不过。 */
    private static int currentUserId() {
        try {
            return android.os.Process.myUid() / 100000;
        } catch (Throwable ignored) {
            return -1;
        }
    }

    /** 重启支付宝（v2.0.6）：root 下 force-stop 再拉起支付宝，让新勾选生效。
     * v2.0.9：无 root / 命令失败时不再只弹一句 toast，改弹对话框说明原因
     * （去 KernelSU / Magisk 给抓取工具授 root）并提供“打开支付宝”兜底。
     * v2.0.10：按当前用户重启（分身 999 / 主应用 0）。之前没加 --user，
     * root 下 am 默认操作 user 0，所以分身点重启会把主应用的支付宝重启了。 */
    private void restartAlipay() {
        Toast.makeText(this, "正在重启支付宝…", Toast.LENGTH_SHORT).show();
        new Thread(new Runnable() {
            @Override
            public void run() {
                int userId = currentUserId();
                String userArg = userId >= 0 ? " --user " + userId : "";
                final boolean ok = runRootCommand(
                        "am force-stop" + userArg + " com.eg.android.AlipayGphone"
                        + " && am start" + userArg + " -n com.eg.android.AlipayGphone/.AlipayLogin");
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (ok) {
                            int uid = currentUserId();
                            String who = uid == 999 ? "分身" : uid == 0 ? "主应用" : ("用户 " + uid);
                            Toast.makeText(MainActivity.this, who + "的支付宝已重启，新勾选已生效",
                                    Toast.LENGTH_LONG).show();
                        } else {
                            new android.app.AlertDialog.Builder(MainActivity.this)
                                    .setTitle("重启失败：没有 root 权限")
                                    .setMessage("抓取工具没有拿到 root，无法强制停止支付宝。\n\n请在 KernelSU / Magisk 里给“XR脚本抓取”授予 root 权限后重试；或者点“打开支付宝”先切过去，再手动强行停止一次。")
                                    .setPositiveButton("打开支付宝",
                                            new android.content.DialogInterface.OnClickListener() {
                                                @Override
                                                public void onClick(
                                                        android.content.DialogInterface d,
                                                        int which) {
                                                    openAlipay();
                                                }
                                            })
                                    .setNegativeButton("取消", null)
                                    .show();
                        }
                    }
                });
            }
        }, "XRScriptCapture-restart-alipay").start();
    }

    /** 无 root 兜底：用 Intent 拉起支付宝主界面（不强制停止，只切过去）。 */
    private void openAlipay() {
        try {
            android.content.Intent it = getPackageManager()
                    .getLaunchIntentForPackage("com.eg.android.AlipayGphone");
            if (it != null) {
                startActivity(it);
            } else {
                Toast.makeText(this, "找不到支付宝", Toast.LENGTH_SHORT).show();
            }
        } catch (Throwable t) {
            Toast.makeText(this, "打开支付宝失败：" + t.getMessage(),
                    Toast.LENGTH_LONG).show();
        }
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

    /** P0-2：索引解析降级为字段抽取 + 尾部截断加载。
     * (a) 不每行 new JSONObject，改用 CaptureStore.extractStringField /
     * extractField 式字符串定位，只取需要的 7 个字段（time/timeStr/hook/
     * name/size/kind/file/tags），跳过 org.json 的 HashMap 分配；
     * (b) 初始加载只从索引尾部（最新）读前 2,000 条（loadAll 时全读），
     * 尾部倒序读入天然 newest-first；HTTP/小程序计数按全索引行计
     * （截断时也不少算）。 */
    private void loadFromIndex(File indexFile, List<Entry> out, boolean loadAll, LoadResult res) {
        if (!indexFile.exists()) {
            return;
        }
        ArrayDeque<String> tail = new ArrayDeque<>();
        int total = 0;
        int http = 0;
        int miniHttp = 0;
        try (BufferedReader r = new BufferedReader(
                new InputStreamReader(new FileInputStream(indexFile), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty()) {
                    continue;
                }
                total++;
                String kind = CaptureStore.extractStringField(line, "kind");
                if ("http".equals(kind)) {
                    http++;
                } else if ("minihttp".equals(kind)) {
                    miniHttp++;
                }
                tail.addLast(line);
                if (!loadAll && tail.size() > INDEX_TAIL_LIMIT) {
                    tail.removeFirst();
                }
            }
        } catch (Exception ignored) {
            return;
        }
        res.totalIndexLines = total;
        res.httpCount = http;
        res.miniHttpCount = miniHttp;
        res.indexTruncated = !loadAll && total > INDEX_TAIL_LIMIT;
        // 尾部倒序读入：最新在前，排序可省。
        Iterator<String> it = tail.descendingIterator();
        while (it.hasNext()) {
            Entry e = parseIndexLine(it.next());
            if (e == null) {
                continue;
            }
            // 交叉校验：index 有记录但文件已不存在的，不计入统计也不显示。
            if (e.file != null && !e.file.isEmpty()
                    && !new File(CaptureStore.DIR, e.file).exists()) {
                continue;
            }
            out.add(e);
        }
    }

    /** 一行索引解析为 Entry：字段抽取，不 new JSONObject。 */
    private static Entry parseIndexLine(String line) {
        try {
            Entry e = new Entry();
            e.hook = CaptureStore.extractStringField(line, "hook");
            e.name = CaptureStore.extractStringField(line, "name");
            e.file = CaptureStore.extractStringField(line, "file");
            e.timeStr = CaptureStore.extractStringField(line, "timeStr");
            e.time = extractLongField(line, "time");
            e.size = extractLongField(line, "size");
            e.kind = CaptureStore.extractStringField(line, "kind");
            // v2.0：index 里有 tags 就直接读；老 index 没有时按同一规则现场推断。
            String[] tags = extractTagsField(line);
            if (tags != null && tags.length > 0) {
                e.tags = tags;
            } else {
                e.tags = CaptureStore.tagsFor(e.hook, e.name, e.kind);
            }
            return e;
        } catch (Exception ignored) {
            return null;
        }
    }

    /** 取一行 JSON 里的长整数字段（time/size 这类数值字段没有引号，
     * CaptureStore.extractField 只认 "key":"value" 字符串形，数值走这里）。 */
    private static long extractLongField(String json, String key) {
        String needle = "\"" + key + "\":";
        int i = json.indexOf(needle);
        if (i < 0) {
            return 0;
        }
        int s = i + needle.length();
        int e = s;
        while (e < json.length()
                && (Character.isDigit(json.charAt(e)) || json.charAt(e) == '-')) {
            e++;
        }
        if (e == s) {
            return 0;
        }
        try {
            return Long.parseLong(json.substring(s, e));
        } catch (NumberFormatException ignored) {
            return 0;
        }
    }

    /** 取一行 JSON 里的 tags 数组（["a","b",...]）；没有该字段返回 null。 */
    private static String[] extractTagsField(String json) {
        int i = json.indexOf("\"tags\":[");
        if (i < 0) {
            return null;
        }
        int s = json.indexOf('[', i);
        int e = json.indexOf(']', s);
        if (e < 0) {
            return null;
        }
        String inner = json.substring(s + 1, e);
        List<String> tags = new ArrayList<>();
        int p = 0;
        while (p < inner.length()) {
            int q1 = inner.indexOf('"', p);
            if (q1 < 0) {
                break;
            }
            int q2 = inner.indexOf('"', q1 + 1);
            if (q2 < 0) {
                break;
            }
            tags.add(inner.substring(q1 + 1, q2));
            p = q2 + 1;
        }
        return tags.toArray(new String[0]);
    }

    /** 目录扫描：用本轮 reload 共用的那次 listFiles() 结果（P0-3，不再自己
     * listFiles()）。返回并入的新条数（>0 时 reload 里再排一次序）。
     * P2-2：这里只给类型 + 来源两个标签，业务标签由 businessTagOf() 懒算。
     * P0-4：不再逐文件 new SimpleDateFormat，显示时间由 displayTime() 在
     * 主线程第一次渲染时算好缓存。归档索引（index-*.jsonl）不进列表。 */
    private int scanDir(File dir, File[] files, List<Entry> out) {
        Set<String> indexed = new HashSet<>();
        for (Entry e : out) {
            if (e.file != null) {
                indexed.add(e.file);
            }
        }
        if (files == null) {
            return 0;
        }
        int added = 0;
        for (File f : files) {
            String n = f.getName();
            // 点名册与设置文件不是抓取内容，不进列表（v2.0）。
            // 归档索引（index-*.jsonl）走“历史归档”入口，也不进列表。
            if (n.equals("index.jsonl") || n.equals("status.log")
                    || n.equals("capture_settings.json") || n.equals("hooks.json")
                    || n.startsWith("rpc_census_") || (n.startsWith("index-") && n.endsWith(".jsonl"))
                    || !f.isFile() || indexed.contains(n)) {
                continue;
            }
            Entry e = new Entry();
            e.file = n;
            e.name = n;
            e.hook = "—";
            String kind;
            if (n.endsWith(".dis.txt")) {
                kind = "dis";
            } else if (n.endsWith(".js")) {
                kind = "js";
            } else if (n.endsWith(".bin")) {
                kind = "bin";
            } else {
                kind = "file";
            }
            e.kind = kind;
            e.size = f.length();
            e.time = f.lastModified();
            e.tags = new String[]{kind, "—"};
            out.add(e);
            added++;
        }
        return added;
    }

    /** P1-5：deleteAll() 放后台线程跑，删完回主线程 reload()；
     * 删除中禁用“清空”按钮防重入，删完恢复。 */
    private void deleteAll() {
        if (deleting) {
            return;
        }
        deleting = true;
        if (clearBtn != null) {
            clearBtn.setEnabled(false);
        }
        Toast.makeText(this, "正在清空…", Toast.LENGTH_SHORT).show();
        new Thread(new Runnable() {
            @Override
            public void run() {
                File dir = CaptureStore.DIR;
                File[] files = dir.listFiles();
                if (files != null) {
                    for (File f : files) {
                        if (f.getName().equals("status.log")
                                || f.getName().equals("capture_settings.json")
                                || f.getName().equals("hooks.json")) {
                            continue; // 保留诊断日志与设置；清空只删抓取记录
                        }
                        f.delete();
                    }
                }
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        deleting = false;
                        if (clearBtn != null) {
                            clearBtn.setEnabled(true);
                        }
                        if (destroyed) {
                            return;
                        }
                        Toast.makeText(MainActivity.this, "已清空", Toast.LENGTH_SHORT).show();
                        // 归档也随清空删掉了，回到当前索引。
                        currentIndexName = "index.jsonl";
                        loadAllEntries = false;
                        reload();
                    }
                });
            }
        }, "XRScriptCapture-delete-all").start();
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
