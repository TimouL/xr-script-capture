package com.tim.xrscriptcapture;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Environment;
import android.provider.Settings;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AdapterView;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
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
 * no longer counts pw0.y decoded strings, stale index entries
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
 * （kind=minihttp 单独计数）。
 * v2.0.18：主页数据层改走 App 私有 SQLite（CaptureIndexDb）——增量导入
 * index.jsonl，列表/筛选/搜索/分页走 SQL，不再每轮全量扫目录、解析索引、
 * 建 Entry、排序；未进索引的文件改由设置页“重新扫描目录”一次性对账。
 * 分页改成“加载更多”（SQL LIMIT/OFFSET 追加）；顶栏重启图标换成电源符号；
 * 加搜索框 + 类型 chips + 版本角标 + 新版横幅（AppUpdateChecker 查
 * TimouL/xr-script-capture 的 Releases）。 */
public class MainActivity extends Activity {

    private TextView hintView;
    /** 预览稿：一行状态条是白底圆角条（点一下开诊断面板）；诊断文本存在 diagText 里。 */
    private android.view.View statusStrip;
    private TextView statusStripText;
    private TextView statusStripState;
    private TextView statusDot;
    private String diagText = "";
    /** v2.0.35：顶栏插件激活状态文字徽标 + 抓包开始/暂停开关 + 重启按钮。 */
    private android.widget.TextView pluginStatusBadge;
    private android.widget.ImageButton captureToggleBtn;
    private android.widget.ImageButton restartAlipayBtn;
    private ListView listView;
    /** 已加载的条目（累积；“加载更多”时追加；已按当前筛选查过库）。 */
    private final List<Entry> entries = new ArrayList<>();
    /** v2.0.60：列表显示行（Entry / Xr40Group / XrKeySession）。
     * v2.0.63：XR脚本分类下按会话钥匙分组折叠——aead_key 是会话钥匙，
     * 本会话脚本组都归属它，不存在「借」的概念；钥匙卡下挂本会话组，
     * 默认只展开最新一把，点钥匙行展开/收起。握手 enckey 单独一行；
     * 其余分类仍是组聚合一行。entries 仍是分页/原始计数口径。 */
    private final List<Object> displayRows = new ArrayList<>();
    /** 已展开的会话钥匙 id（握手时刻；无握手记录的旧组为 "pre"）。 */
    private final Set<String> expandedSessions = new HashSet<>();
    /** 见过的会话 id：新出现的最新会话默认展开，加载更多带出的旧会话默认折叠。 */
    private final Set<String> seenSessions = new HashSet<>();
    /** XR脚本分类统计（已加载口径）：有钥匙会话数 / 无钥匙会话数 /
     * 脚本组数，状态条用。没抓到钥匙的会话不能算进「几把钥匙」。 */
    private int xrSessionCount;
    private int xrNoKeySessionCount;
    private int xrGroupCount;

    private EntryListAdapter adapter;
    /** “清空”按钮：删除放后台跑，删除中禁用防重入（P1-5）。 */
    private TextView clearBtn;
    /** 删除进行中标志，防重入。 */
    private volatile boolean deleting;

    /** 当前诊断文本对应的摘要（reload 里算出）。 */
    private String diagSummary;
    /** 绿灯闪烁动画（v2.0.10）：每次重绘先停掉旧的，避免泄漏与叠加。 */
    private final java.util.List<android.animation.ObjectAnimator> blinkAnimators =
            new ArrayList<>();

    /** 各维度已选中的标签（空 = 该维度不过滤）；行内 OR、行间 AND。
     * v2.0.18：旧的筛选栏和底部筛选面板已删，筛选只走搜索 + 类型 chips；
     * 业务/来源/接口三组恒为空（不过滤），集合和 buildFilter 留着备用。 */
    private final Set<String> selBusiness = new HashSet<>();
    private final Set<String> selType = new HashSet<>();
    private final Set<String> selSource = new HashSet<>();
    private final Set<String> selApi = new HashSet<>();
    /** 当前各标签的条数（reload 时算出，供筛选面板与点击重建用）。 */
    private Map<String, Integer> currentTagCounts = new HashMap<>();

    /** 每页条数（SQL LIMIT；“加载更多”每次追加一页）。 */
    private static final int PAGE_SIZE = 100;

    /** P0-1：加载代号，每次 reload() 加一；后台线程回主线程前核对代号，
     * 连续触发时丢弃过期结果；onDestroy() 时再加一，销毁后不回调。 */
    private volatile int loadGeneration;
    /** Activity 已销毁（后台回调的另一重 guard）。 */
    private volatile boolean destroyed;

    /** 索引数据库（App 私有 SQLite；抓取写入路径不动）。 */
    private CaptureIndexDb indexDb;
    /** 当前在看的索引文件（默认 index.jsonl；归档入口切到 index-*.jsonl）。 */
    private String currentIndexName = "index.jsonl";
    /** 当前筛选下符合条件的总条数（SQL COUNT；“加载更多”与统计用）。 */
    private int totalMatching;
    /** 全索引里 kind=http / kind=minihttp 的条数（顶部统计用，全索引口径）。 */
    private int httpCount;
    private int miniHttpCount;
    /** 占用字节数（数据库 meta 缓存；首次由重扫算出，导入时按新增累加）。 */
    private long cachedDirBytes = -1;
    /** 当前索引下各 kind 的条数（类型 chips 计数用）。 */
    private Map<String, Integer> kindCounts = new HashMap<>();
    /** 当前索引下各 hook 的条数（筛选面板“来源/接口”分组用）。 */
    private Map<String, Integer> hookCounts = new HashMap<>();

    /** 搜索框文字（为空不过滤）。 */
    private String searchText = "";
    /** 2.0.25 内容搜索：搜索词非空时，内容扫描产出的完整命中列表（按 time 倒序）；
     * 为 null 表示本次不是内容搜索（走 SQL 分页）。 */
    private List<Entry> contentSearchAll;
    /** 2.0.25 内容搜索：file → 内容片段（第一次命中前后文），列表副标题第二行用；
     * 没有片段表示名字命中。 */
    private Map<String, String> contentSnippets = new HashMap<>();
    /** 2.0.25 内容搜索：扫描是否到上限（候选/文件数/命中数），到上限时状态条里提示。 */
    private boolean contentSearchCapped;
    /** 搜索防抖：停 300ms 后才按新文字重查。 */
    private final Runnable searchRunnable = new Runnable() {
        @Override
        public void run() {
            String q = searchInput == null ? "" : searchInput.getText().toString().trim();
            if (!q.equals(searchText)) {
                searchText = q;
                reload();
            }
        }
    };
    /** 列表末尾的附加入口（v2.0.18：“加载更多”改成列表下固定按钮，
     * 不再占列表行；这里只剩归档相关入口）。 */
    private static final int EXTRA_ARCHIVE = 2;
    private static final int EXTRA_BACK_TO_CURRENT = 3;
    /** 与渲染时追加的附加行一一对应。 */
    private final List<Integer> extraActions = new ArrayList<>();
    /** 正在加载更多（防重入）。 */
    private boolean loadingMore;
    /** 正在 reload（加载更多时若 reload 在跑则不追加）。 */
    private boolean loading;

    /** 搜索框与分类筛选（onCreate 里绑定）。 */
    private EditText searchInput;
    /** 分类筛选行（LinearLayout 横向，单选；原预览稿的 全部/脚本/字节码/RPC/Mtop）。 */
    private android.widget.LinearLayout kindChipRow;
    /** “加载更多”固定按钮（列表下方，不跟列表一起滚）。 */
    private TextView btnLoadMore;
    private TextView loadMoreCountView;
    /** 版本角标与新版横幅（onCreate 里绑定）。 */
    private TextView versionChip;
    /** 新版横幅（v2.0.18：布局里是 LinearLayout + banner_bg，只调 View 的方法）。 */
    private View updateBanner;
    private TextView updateBannerText;
    /** 有新版时置 true（横幅与角标用）；最新版信息。 */
    private boolean hasUpdate;
    private String latestVersion = "";
    private String latestReleaseUrl = "";
    private String latestReleaseNotes = "";
    /** v2.0.24：最新版 Release 里 APK 资产的直链；为空时更新弹窗回落到打开 Release 页。 */
    private String latestApkUrl = "";
    /** v2.0.31：主页下载防重入（对齐设置页 updateDownloading）。 */
    private boolean updateDownloading;
    /** v2.0.31：安装结果广播接收器（结果回写横幅终态，不再只有 Toast）。 */
    private android.content.BroadcastReceiver installResultReceiver;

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
    }

    /** v2.0.60：四件套一组（同组后缀 _<group>_<tid>_<ts>）。
     * pieces：group=cipher/iv/params 三件的组记录，key=aead_key 钥匙，
     * aad=native AAD 原文（可选）。缺哪件在行里直接标缺，不靠人对后缀。 */
    static final class Xr40Group {
        String suffix;      // _<group>_<tid>_<ts>
        String groupId;     // group 号（后缀第一段）
        long ts;            // 后缀第三段 epoch 毫秒（组时间）
        Entry groupEntry;   // cipher/iv/params 组记录
        Entry keyEntry;     // 本组抓到的 aead_key 记录（会话钥匙的一次命中）
        XrKeySession session; // 归属的会话钥匙（XR脚本分类下赋值，可空）
        Entry aadEntry;     // aad 原文记录（可空）
        long cipherSize = -1;
        long ivSize = -1;
        long paramsSize = -1;
        long time() {
            if (ts > 0) return ts;
            Entry e = groupEntry != null ? groupEntry : keyEntry;
            return e == null ? 0 : e.time;
        }
        /** 密文三件齐，且归属会话有钥匙（或本组抓到钥匙）即可验签解密。 */
        boolean decryptable() {
            return groupEntry != null
                    && (keyEntry != null || (session != null && session.hasKey()));
        }
        long totalSize() {
            long n = 0;
            if (groupEntry != null) n += Math.max(0, groupEntry.size);
            if (keyEntry != null) n += Math.max(0, keyEntry.size);
            if (aadEntry != null) n += Math.max(0, aadEntry.size);
            return n;
        }
    }

    /** v2.0.63：一把会话钥匙 + 归属它的脚本组。会话边界以握手记录为准：
     * 组归属它之前最近一次握手的会话；握手记录未加载到的旧组进 "pre" 卡，
     * 标题明说握手未加载，不假装知道是哪把钥匙。钥匙本身不展示内容，
     * 只说有没有抓到（任一组 keyEntry 命中即本会话钥匙已抓到）。 */
    static final class XrKeySession {
        String id;              // 握手时刻字符串，或 "pre"
        Entry handshakeEntry;   // 会话起始握手记录（可空）
        final List<Xr40Group> groups = new ArrayList<>();
        boolean hasKey() {
            for (Xr40Group g : groups) {
                if (g.keyEntry != null) return true;
            }
            return false;
        }
        long keyTime() {
            long t = 0;
            for (Xr40Group g : groups) {
                if (g.keyEntry != null && (t == 0 || g.time() < t)) t = g.time();
            }
            return t;
        }
        long latestGroupTime() {
            long t = 0;
            for (Xr40Group g : groups) t = Math.max(t, g.time());
            return t;
        }
        long titleTime() {
            if (handshakeEntry != null && handshakeEntry.time > 0) {
                return handshakeEntry.time;
            }
            long kt = keyTime();
            return kt > 0 ? kt : latestGroupTime();
        }
    }

    private static final java.util.regex.Pattern XR40_SUFFIX =
            java.util.regex.Pattern.compile("_(\\d+)_(\\d+)_(\\d{10,})");

    /** 条目是哪件：group/key/aad/handshake，null=不是四件套记录。 */
    private static String xr40Piece(Entry e) {
        if (e == null || !"xr40sealed".equals(e.hook) || e.name == null) {
            return null;
        }
        String n = e.name;
        if (n.contains("aead_key")) return "key";
        if (n.contains("握手") || n.contains("enckey")) return "handshake";
        if (n.contains("四件套") || n.contains("group")) return "group";
        if (n.contains("aad")) return "aad";
        return null;
    }

    /** 从记录名解析组后缀；握手/无后缀返回 null。 */
    private static Xr40Group parseXr40Group(Entry e, String piece) {
        java.util.regex.Matcher m = XR40_SUFFIX.matcher(e.name);
        if (!m.find()) return null;
        Xr40Group g = new Xr40Group();
        g.suffix = m.group(0);
        g.groupId = m.group(1);
        try { g.ts = Long.parseLong(m.group(3)); } catch (Exception ignored) { }
        mergeXr40Piece(g, e, piece);
        return g;
    }

    private static void mergeXr40Piece(Xr40Group g, Entry e, String piece) {
        if ("group".equals(piece)) {
            g.groupEntry = e;
            g.cipherSize = xr40NamedSize(e.name, "cipher=");
            g.ivSize = xr40NamedSize(e.name, "iv=");
            g.paramsSize = xr40NamedSize(e.name, "params=");
        } else if ("key".equals(piece)) {
            g.keyEntry = e;
        } else if ("aad".equals(piece)) {
            g.aadEntry = e;
        }
    }

    /** 组记录名里 v2.0.60 起带的 cipher=N iv=N params=N；旧记录没有返回 -1。 */
    private static long xr40NamedSize(String name, String key) {
        int i = name.indexOf(key);
        if (i < 0) return -1;
        int s = i + key.length();
        int e = s;
        while (e < name.length() && Character.isDigit(name.charAt(e))) e++;
        if (e == s) return -1;
        try { return Long.parseLong(name.substring(s, e)); }
        catch (Exception ignored) { return -1; }
    }

    /** 当前是否在「XR脚本」分类（bin + xrs）。 */
    private boolean isXrScriptView() {
        return selType.size() == 2 && selType.contains("bin")
                && selType.contains("xrs");
    }

    /** entries → displayRows：同组四件套聚合到首次出现的位置，
     * 握手与普通条目原样一行。XR脚本分类下再按会话钥匙分组折叠。 */
    private void rebuildDisplayRows() {
        displayRows.clear();
        xrSessionCount = 0;
        xrNoKeySessionCount = 0;
        xrGroupCount = 0;
        // 搜索时同组另一件可能被滤掉，聚合会误报缺件：搜索态不聚合，
        // 每件单独一行、只标自己是什么，不下缺件结论。
        if (searchText != null && !searchText.isEmpty()) {
            displayRows.addAll(entries);
            return;
        }
        List<Object> aggregated = new ArrayList<>();
        java.util.Map<String, Xr40Group> bySuffix = new java.util.HashMap<>();
        List<Entry> handshakes = new ArrayList<>();
        for (Entry e : entries) {
            String piece = xr40Piece(e);
            if (piece == null || "handshake".equals(piece)) {
                aggregated.add(e);
                if ("handshake".equals(piece)) handshakes.add(e);
                continue;
            }
            Xr40Group parsed = parseXr40Group(e, piece);
            if (parsed == null) {
                aggregated.add(e);
                continue;
            }
            Xr40Group g = bySuffix.get(parsed.suffix);
            if (g == null) {
                bySuffix.put(parsed.suffix, parsed);
                aggregated.add(parsed);
            } else {
                mergeXr40Piece(g, e, piece);
            }
        }
        if (!isXrScriptView() || bySuffix.isEmpty()) {
            displayRows.addAll(aggregated);
            return;
        }
        // 按会话钥匙分组：aead_key 是会话级钥匙（2026-12-14 样本实证
        // 55 组 5 把），组归属它之前最近一次握手的会话，本来就是这把
        // 钥匙的组，不存在「借」。握手记录未加载到的旧组进 "pre" 卡。
        java.util.Collections.sort(handshakes,
                new java.util.Comparator<Entry>() {
                    @Override public int compare(Entry a, Entry b) {
                        return Long.compare(a.time, b.time);
                    }
                });
        java.util.Map<String, XrKeySession> sessions =
                new java.util.LinkedHashMap<>();
        for (Object o : aggregated) {
            if (!(o instanceof Xr40Group)) continue;
            Xr40Group g = (Xr40Group) o;
            Entry hs = null;
            for (Entry h : handshakes) {
                if (h.time > 0 && h.time <= g.time()) hs = h;
                else if (h.time > g.time()) break;
            }
            String id = hs == null ? "pre" : String.valueOf(hs.time);
            XrKeySession s = sessions.get(id);
            if (s == null) {
                s = new XrKeySession();
                s.id = id;
                s.handshakeEntry = hs;
                sessions.put(id, s);
            }
            g.session = s;
            s.groups.add(g);
        }
        for (XrKeySession s : sessions.values()) {
            if (s.hasKey()) xrSessionCount++;
            else xrNoKeySessionCount++;
        }
        xrGroupCount = bySuffix.size();
        // 默认展开：新出现的最新会话展开，加载更多带出的旧会话折叠；
        // 用户手动展开/收起的状态在 expandedSessions 里保留。
        String newestId = null;
        long newestTime = -1;
        for (XrKeySession s : sessions.values()) {
            if (s.latestGroupTime() > newestTime) {
                newestTime = s.latestGroupTime();
                newestId = s.id;
            }
        }
        for (XrKeySession s : sessions.values()) {
            if (!seenSessions.contains(s.id)) {
                seenSessions.add(s.id);
                if (s.id.equals(newestId)) expandedSessions.add(s.id);
            }
        }
        // 钥匙卡插在该会话最新一组的位置；组行只在展开时出现。
        Set<String> placed = new HashSet<>();
        for (Object o : aggregated) {
            if (o instanceof Xr40Group) {
                XrKeySession s = ((Xr40Group) o).session;
                if (s != null && !placed.contains(s.id)) {
                    placed.add(s.id);
                    displayRows.add(s);
                    if (expandedSessions.contains(s.id)) {
                        displayRows.addAll(s.groups);
                    }
                }
                continue;
            }
            displayRows.add(o);
        }
    }

    /** 一件的标签：名称 + ✓/✗缺 + 大小（已知才带）。 */
    private String xr40PieceLabel(String label, boolean present, long size) {
        if (!present) return label + " ✗缺";
        return label + " ✓" + (size > 0 ? formatSize(size) : "");
    }

    /** v2.0.65：组脚本名（面板解密后经上传响应回填），没回填返回 null。 */
    private String xr40ScriptName(Xr40Group g) {
        return com.tim.xrscriptcapture.xr40.ScriptNames.get(g.suffix);
    }

    /** 组行标题：有脚本名用脚本名（如 GameTask.js），没有退回组时间。 */
    private String xr40GroupTitle(Xr40Group g) {
        String name = xr40ScriptName(g);
        if (name != null) return name;
        String gt = formatLocalTime(g.time());
        return "密封脚本组 " + (gt.length() >= 19 ? gt.substring(5, 19) : gt);
    }

    /** 组行副标题：cipher/iv/params 逐件标签，缺件标红。钥匙不在组行
     * 重复说——它归属会话钥匙卡（XR脚本分类），组行只说密文三件。
     * v2.0.65：标题是脚本名时，原组标题/时间降到副标题首行。 */
    private CharSequence xr40GroupSub(Xr40Group g) {
        String[] parts = {
            xr40PieceLabel("cipher 密文", g.groupEntry != null, g.cipherSize),
            xr40PieceLabel("iv", g.groupEntry != null, g.ivSize),
            xr40PieceLabel("params 参数", g.groupEntry != null, g.paramsSize),
        };
        boolean[] present = {g.groupEntry != null, g.groupEntry != null,
                g.groupEntry != null};
        android.text.SpannableStringBuilder sb =
                new android.text.SpannableStringBuilder();
        if (xr40ScriptName(g) != null) {
            String gt = formatLocalTime(g.time());
            sb.append("密封脚本组 ")
              .append(gt.length() >= 19 ? gt.substring(5, 19) : gt)
              .append("\n");
        }
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) sb.append(" · ");
            int start = sb.length();
            sb.append(parts[i]);
            if (!present[i]) {
                sb.setSpan(new android.text.style.ForegroundColorSpan(0xFFC62828),
                        start, sb.length(),
                        android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            }
        }
        if (g.aadEntry != null) {
            sb.append(" · aad 原文 ✓").append(formatSize(g.aadEntry.size));
        }
        sb.append("\n组 ").append(shortGroupId(g.groupId));
        if (g.totalSize() > 0) {
            sb.append(" · 共 ").append(formatSize(g.totalSize()));
        }
        sb.append(g.decryptable() ? " · 可验签解密"
                : (g.groupEntry == null ? " · 缺密文组，暂不能解密"
                        : (g.session == null
                                ? " · 钥匙归属会话，见 XR脚本分类钥匙卡"
                                : " · 本会话无钥匙记录，暂不能解密")));
        return sb;
    }

    private static String shortGroupId(String groupId) {
        if (groupId == null) return "—";
        return groupId.length() > 6
                ? "…" + groupId.substring(groupId.length() - 6) : groupId;
    }

    /** 组详情：对应关系表（每件是什么、文件叫什么、齐没齐）。 */
    private String xr40GroupDetail(Xr40Group g) {
        StringBuilder sb = new StringBuilder();
        sb.append("密封脚本四件套（同一次 executeSealed）\n");
        sb.append("组时间：").append(formatLocalTime(g.time())).append("\n");
        sb.append("组号：").append(g.groupId)
          .append("（后缀 ").append(g.suffix).append("）\n\n");
        sb.append("对应关系（cipher/iv/params 同后缀；aead_key 是会话钥匙，"
                + "本会话脚本组共用）：\n");
        sb.append("· aead_key 会话钥匙：")
          .append(g.session != null && g.session.hasKey()
                  ? "✓ 本会话已抓到（见上方钥匙卡）"
                  : (g.keyEntry != null
                          ? "✓ 本组抓到 " + formatSize(
                                  g.keyEntry.size > 0 ? g.keyEntry.size : 32)
                          : (g.session == null
                                  ? "归属会话钥匙，见 XR脚本分类钥匙卡"
                                  : "✗ 本会话暂无钥匙记录（native 未命中或旧组）")))
          .append(g.keyEntry != null
                  ? "  aead_key" + g.suffix + ".bin\n" : "\n");
        sb.append("· cipher 密文：")
          .append(g.groupEntry == null ? "✗ 缺"
                  : "✓" + (g.cipherSize > 0 ? " " + formatSize(g.cipherSize) : ""))
          .append("  jfull_cipher").append(g.suffix).append(".bin\n");
        sb.append("· iv：")
          .append(g.groupEntry == null ? "✗ 缺"
                  : "✓" + (g.ivSize > 0 ? " " + formatSize(g.ivSize) : ""))
          .append("  aead_iv").append(g.suffix).append(".bin\n");
        sb.append("· params 参数（重建 AAD）：")
          .append(g.groupEntry == null ? "✗ 缺"
                  : "✓" + (g.paramsSize > 0 ? " " + formatSize(g.paramsSize) : ""))
          .append("  params").append(g.suffix).append(".txt\n");
        if (g.aadEntry != null) {
            sb.append("· aad 原文（可选）：✓ ")
              .append(formatSize(g.aadEntry.size))
              .append("  aad").append(g.suffix).append(".bin\n");
        }
        String scriptName = xr40ScriptName(g);
        if (scriptName != null) {
            sb.append("\n脚本名：").append(scriptName)
              .append("（Web 面板验签解密后回填）\n");
        } else {
            sb.append("\n脚本名要等 Web 面板验签解密后才知道，"
                    + "上传成功后经响应回填到组行标题；暂无回填记录。\n");
        }
        sb.append(g.decryptable()
                ? "密文三件齐、会话钥匙在：上传后可在面板验签解密入库。"
                : (g.groupEntry == null
                        ? "缺密文组：这一组暂不能解密，等重新触发。"
                        : (g.session == null
                                ? "钥匙归属会话：到 XR脚本分类看钥匙卡下"
                                        + "本会话有没有钥匙。"
                                : "本会话暂无钥匙记录：这一组暂不能解密，"
                                        + "等本会话任一组抓到钥匙或重新触发。")));
        return sb.toString();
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
        cleanupOldTrashDirs();

        // v2.0.18：标题只留名字，版本号放版本角标（version_chip），
        // v2.0.35：角标紧跟标题放左边，有新版时角标变红字“· 有新版”。
        try {
            android.widget.TextView titleView = findViewById(R.id.title_text);
            if (titleView != null) {
                titleView.setText("XR工具");
            }
        } catch (Throwable ignored) {
        }

        hintView = findViewById(R.id.hint);
        listView = findViewById(R.id.list);
        TextView refreshBtn = findViewById(R.id.btn_refresh);
        clearBtn = findViewById(R.id.btn_clear);
        Button permBtn = findViewById(R.id.btn_perm);

        // 顶栏（v2.0.7）：重启支付宝 + 设置页入口。
        // v2.0.9：重启先弹确认框，确认后才执行（电源图标 + 确认框，不再像刷新）。
        restartAlipayBtn = findViewById(R.id.btn_restart_alipay);
        restartAlipayBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                confirmRestartAlipay();
            }
        });
        setRestartAlipayIcon();
        findViewById(R.id.btn_settings).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(MainActivity.this, SettingsActivity.class));
            }
        });

        // v2.0.35：插件激活状态文字徽标（点一下开诊断面板，看各 Hook 点的灯）。
        pluginStatusBadge = findViewById(R.id.plugin_status_badge);
        pluginStatusBadge.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showDiagnosticsDialog();
            }
        });

        // v2.0.29：抓包开始/暂停开关。hook 一直挂着，暂停只是不写文件；
        // 状态写 capture_settings.json 的 paused，hook 侧最迟 2 秒读到。
        captureToggleBtn = findViewById(R.id.btn_capture_toggle);
        captureToggleBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                boolean paused = CaptureStore.isPaused();
                boolean ok = CaptureStore.setPaused(!paused);
                updateCaptureToggle();
                android.widget.Toast.makeText(MainActivity.this,
                        !ok ? "保存失败，暂停状态未生效"
                                : !paused ? "抓包已暂停（hook 还挂着，只是不写文件）" : "抓包已恢复",
                        android.widget.Toast.LENGTH_SHORT).show();
            }
        });

        // 预览稿：一行状态条是白底圆角条，点一下开诊断面板（诊断 + Hook 灯在面板里，不 inline 展开）。
        statusStrip = findViewById(R.id.status_strip);
        statusStripText = findViewById(R.id.status_strip_text);
        statusStripState = findViewById(R.id.status_strip_state);
        statusDot = findViewById(R.id.status_dot);
        statusStrip.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showDiagnosticsDialog();
            }
        });

        // v2.0.18：旧的筛选栏已删（筛选只走搜索 + 类型 chips），这里不再绑
        // filter_bar；绑了会空指针（布局里已没有这个 id）。
        // 预览稿：“加载更多”是蓝色文字链接（不跟列表一起滚），下面一行已加载数。
        btnLoadMore = findViewById(R.id.btn_load_more);
        loadMoreCountView = findViewById(R.id.load_more_count);
        btnLoadMore.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                loadMore();
            }
        });

        // v2.0.18：数据库 + 列表。adapter 是自定义卡片行；点条目直接取
        // entries.get(position)，末尾的附加行（历史归档 / 返回当前索引）走
        // handleExtraAction；“加载更多”是固定按钮，不占列表行。
        indexDb = CaptureIndexDb.getInstance(this);
        adapter = new EntryListAdapter();
        listView.setAdapter(adapter);
        listView.setOnItemClickListener(new AdapterView.OnItemClickListener() {
            @Override
            public void onItemClick(AdapterView<?> parent, View view, int position, long id) {
                if (position >= displayRows.size()) {
                    int extraIdx = position - displayRows.size();
                    if (extraIdx >= 0 && extraIdx < extraActions.size()) {
                        handleExtraAction(extraActions.get(extraIdx));
                    }
                    return;
                }
                Object rowObj = displayRows.get(position);
                if (rowObj instanceof XrKeySession) {
                    // 点钥匙行展开/收起本会话脚本组。
                    XrKeySession s = (XrKeySession) rowObj;
                    if (expandedSessions.contains(s.id)) {
                        expandedSessions.remove(s.id);
                    } else {
                        expandedSessions.add(s.id);
                    }
                    rebuildDisplayRows();
                    if (adapter != null) adapter.notifyDataSetChanged();
                    return;
                }
                if (rowObj instanceof Xr40Group) {
                    Xr40Group g = (Xr40Group) rowObj;
                    String scriptName = xr40ScriptName(g);
                    openTextViewer(scriptName != null ? scriptName
                                    : "密封脚本组 " + formatLocalTime(g.time()),
                            xr40GroupDetail(g));
                    return;
                }
                Entry e = (Entry) rowObj;
                if (e.file == null || e.file.isEmpty()) {
                    // 只有 index 的记录（trigger/xlight/h5）：看详情，不再弹“没有文件”。
                    openTextViewer(e.name, detailTextFor(e));
                    return;
                }
                File f = new File(CaptureStore.DIR, e.file);
                if (!f.exists()) {
                    // 文件已被删：顺手清掉库里这条脏行，再刷新。
                    Toast.makeText(MainActivity.this, "文件不存在（可能已被清空），已从列表移除",
                            Toast.LENGTH_SHORT).show();
                    if (indexDb != null) {
                        indexDb.deleteEntry(e.file, currentIndexName);
                    }
                    reload();
                    return;
                }
                if ("bin".equals(e.kind)) {
                    showBinDialog(f, e.file);
                } else {
                    openViewer(f, e.file);
                }
            }
        });

        // v2.0.18：搜索框（输完 300ms 后按文字重查）+ 类型 chips + 版本角标
        // + 新版横幅；底栏新增“历史归档”按钮。
        searchInput = findViewById(R.id.search_input);
        searchInput.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                searchInput.removeCallbacks(searchRunnable);
                searchInput.postDelayed(searchRunnable, 300);
            }
        });
        kindChipRow = findViewById(R.id.kind_chip_row);
        versionChip = findViewById(R.id.version_chip);
        updateBanner = findViewById(R.id.update_banner);
        updateBannerText = findViewById(R.id.update_banner_text);
        updateVersionChip();
        updateBanner.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showUpdateDialog();
            }
        });
        versionChip.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (hasUpdate) {
                    showUpdateDialog();
                } else {
                    checkUpdateManually();
                }
            }
        });
        findViewById(R.id.btn_archive).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showArchiveDialog();
            }
        });
        // 启动时自动检查更新（设置里可关；只在有新版时才出横幅/角标）。
        if (AppUpdateChecker.isCheckOnLaunchEnabled(this)) {
            AppUpdateChecker.checkUpdate(this, new AppUpdateChecker.UpdateCheckCallback() {
                @Override
                public void onResult(final AppUpdateChecker.Result result) {
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            if (destroyed) {
                                return;
                            }
                            hasUpdate = true;
                            latestVersion = result.latestVersion;
                            latestReleaseUrl = result.releaseUrl;
                            latestReleaseNotes = result.releaseNotes;
                            latestApkUrl = result.apkDownloadUrl == null
                                    ? "" : result.apkDownloadUrl;
                            updateVersionChip();
                            showUpdateBanner();
                        }
                    });
                }
            });
        }

        // v2.0.31：注册安装终态接收器——收到结果把横幅刷成终态，不再停在“正在打开安装”。
        registerInstallResultReceiver();

        refreshBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                reload();
            }
        });
        clearBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showClearDialog();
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
        // v2.0.29：顶栏开关与插件徽标每次回到主页都按最新状态刷新
        //（开关可能在设置页改过定时，徽标随 hook 状态变）。
        updateCaptureToggle();
        updatePluginStatusBadge();
        // v2.0.31：回前台读最后一笔安装终态（错过广播时兜底），刷横幅。
        String last = AppUpdateInstaller.getLastUiResult(this);
        if (last != null && updateBannerText != null && hasUpdate) {
            updateBannerText.setText(last);
        }
    }

    @Override
    protected void onDestroy() {
        destroyed = true;
        loadGeneration++; // 让已在跑的后台加载回主线程时丢弃结果
        // v2.0.31：注销安装结果接收器，避免泄漏。
        if (installResultReceiver != null) {
            try {
                unregisterReceiver(installResultReceiver);
            } catch (Exception ignored) {
            }
            installResultReceiver = null;
        }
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
        // 2.0.25 内容搜索：把搜索词带进详情页，进来直接定位到命中并高亮。
        if (searchText != null && !searchText.isEmpty()) {
            it.putExtra("query", searchText);
        }
        startActivity(it);
    }

    /** 打开一段文本（没有文件的 index 记录用）：ScriptViewActivity 的 "text" extra。 */
    private void openTextViewer(String title, String text) {
        Intent it = new Intent(MainActivity.this, ScriptViewActivity.class);
        it.putExtra("title", title);
        it.putExtra("text", text);
        // 2.0.25 内容搜索：把搜索词带进详情页，进来直接定位到命中并高亮。
        if (searchText != null && !searchText.isEmpty()) {
            it.putExtra("query", searchText);
        }
        startActivity(it);
    }

    /** 只有 index 的记录（trigger/xlight/h5）的详情文本。 */
    private String detailTextFor(Entry e) {
        StringBuilder sb = new StringBuilder();
        sb.append("时间：").append(displayTime(e)).append("\n");
        sb.append("来源：").append(e.hook).append("\n");
        sb.append("类型：").append(e.kind).append("\n");
        sb.append("标签：").append(joinTags(e.tags)).append("\n\n");
        if ("handshake".equals(xr40Piece(e))) {
            sb.append("握手 enckey：会话握手钥匙，已证伪不是脚本解密钥匙，"
                    + "不参与四件套解密。\n\n");
        } else if ("xlight".equals(e.kind)) {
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

    /** v2.0.18：刷新列表——数据层走数据库。后台线程：增量导入当前索引
     * （只读新增行）→ 按当前筛选/搜索查第一页（SQL LIMIT）→ 计数与分组
     * 统计（SQL COUNT/GROUP BY）→ 读诊断；完成后 runOnUiThread 一次性
     * 换上。加载代号过期或 Activity 已销毁时丢弃结果。
     * 首次（库里还没有占用字节数）时顺带做一次目录重扫（一次性迁移，
     * 顺便把未进索引的文件补进库、算出占用字节数）。 */
    private void reload() {
        boolean hasPerm = Environment.isExternalStorageManager();
        hintView.setVisibility(hasPerm ? View.GONE : View.VISIBLE);
        findViewById(R.id.btn_perm).setVisibility(hasPerm ? View.GONE : View.VISIBLE);

        final int gen = ++loadGeneration;
        loading = true;
        // 加载期间：已有列表保留；首次加载（列表为空）显示“加载中…”。
        if (entries.isEmpty() && adapter != null) {
            adapter.notifyDataSetChanged();
            if (statusStripText != null) {
                statusStripText.setText("加载中…");
            }
        }
        final String indexName = currentIndexName;
        final CaptureIndexDb.Filter filter = buildFilter();
        new Thread(new Runnable() {
            @Override
            public void run() {
                final LoadResult res = new LoadResult();
                File dir = CaptureStore.DIR;
                res.dirExists = dir.exists();
                if (res.dirExists && indexDb != null) {
                    indexDb.importIndex(new File(dir, indexName));
                    // 首次：库里还没有占用字节数时做一次目录重扫（一次性
                    // 迁移：补未进索引的文件、算占用字节数）。
                    if (indexDb.dirBytes() < 0) {
                        indexDb.rescanDirectory(dir);
                    }
                    res.entries = indexDb.queryEntries(indexName, filter, 0, PAGE_SIZE);
                    res.totalMatching = indexDb.countEntries(indexName, filter);
                    res.kindCounts = indexDb.countByKind(indexName);
                    Map<String, Integer> businessCounts =
                            indexDb.countByColumn(indexName, "business");
                    Map<String, Integer> hookCounts =
                            indexDb.countByColumn(indexName, "hook");
                    Map<String, Integer> apiCounts =
                            indexDb.countByColumn(indexName, "api");
                    // 筛选面板的计数是各维度的出现次数之和（与旧的逐条计数口径一致）。
                    res.tagCounts = new HashMap<>();
                    mergeCounts(res.tagCounts, businessCounts);
                    mergeCounts(res.tagCounts, res.kindCounts);
                    mergeCounts(res.tagCounts, hookCounts);
                    mergeCounts(res.tagCounts, apiCounts);
                    res.hookCounts = hookCounts;
                    res.httpCount = res.kindCounts.containsKey("http")
                            ? res.kindCounts.get("http").intValue() : 0;
                    res.miniHttpCount = res.kindCounts.containsKey("minihttp")
                            ? res.kindCounts.get("minihttp").intValue() : 0;
                    // 全目录占用读容量计数文件，与设置页同一口径
                    // （2026-12-20 审计）。数据库 meta 那份是增量累计，
                    // 只加 index 行大小、漏 index 本身与 sealed，数字
                    // 跟设置页对不上；它现在只剩上面「没算过就重扫
                    // 对账」的触发作用，不再拿来显示。
                    res.dirBytes = CaptureStore.dirTotalBytes();
                    // 2.0.25 内容搜索：搜索词非空时，名字命中与内容命中走同一趟扫描，
                    // 覆盖掉上面只按名字/hook/文件名的 SQL 结果。
                    if (filter.search != null && !filter.search.trim().isEmpty()) {
                        ContentSearchResult cs = runContentSearch(indexName, filter,
                                filter.search.trim(), dir);
                        res.contentSearchAll = cs.entries;
                        res.contentSnippets = cs.snippets;
                        res.contentSearchCapped = cs.capped;
                        res.entries = new ArrayList<>(cs.entries.subList(0,
                                Math.min(PAGE_SIZE, cs.entries.size())));
                        res.totalMatching = cs.entries.size();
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
                        loading = false;
                        entries.clear();
                        entries.addAll(res.entries);
                        currentTagCounts = res.tagCounts;
                        hookCounts = res.hookCounts;
                        kindCounts = res.kindCounts;
                        totalMatching = res.totalMatching;
                        httpCount = res.httpCount;
                        miniHttpCount = res.miniHttpCount;
                        cachedDirBytes = res.dirBytes;
                        // 2.0.25 内容搜索：搜索时换上扫描结果，否则清空（走 SQL 分页）。
                        contentSearchAll = res.contentSearchAll;
                        contentSnippets = res.contentSnippets;
                        contentSearchCapped = res.contentSearchCapped;
                        applyFilterAndRender();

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
                        diagText = diag;
                        // 诊断摘要（v2.0.6）：只看一行就知道正常与否，详情点状态条开面板。
                        if (!res.dirExists) {
                            diagSummary = "不正常（抓取目录不存在）";
                        } else if (noStatus) {
                            diagSummary = "不正常（模块未写诊断）";
                        } else if (diag.contains("hooked ")) {
                            diagSummary = "正常";
                        } else {
                            diagSummary = "不正常（未见已装 hook）";
                        }
                        updateStatusStrip();
                    }
                });
            }
        }, "XRScriptCapture-reload").start();
    }

    /** 后台加载一次 reload 的全部结果，主线程回调时一次性换上。 */
    private static final class LoadResult {
        boolean dirExists;
        List<Entry> entries = new ArrayList<>();
        int totalMatching;
        Map<String, Integer> tagCounts = new HashMap<>();
        Map<String, Integer> kindCounts = new HashMap<>();
        Map<String, Integer> hookCounts = new HashMap<>();
        int httpCount;
        int miniHttpCount;
        long dirBytes = -1;
        String diag = "";
        /** 2.0.25 内容搜索：完整命中列表（按 time 倒序），为 null 表示本次不是内容搜索。 */
        List<Entry> contentSearchAll;
        /** 2.0.25 内容搜索：file → 内容片段。 */
        Map<String, String> contentSnippets = new HashMap<>();
        /** 2.0.25 内容搜索：扫描是否到上限。 */
        boolean contentSearchCapped;
    }

    /** 当前筛选（四组维度 + 搜索文字）转成数据库查询条件。 */
    private CaptureIndexDb.Filter buildFilter() {
        CaptureIndexDb.Filter f = new CaptureIndexDb.Filter();
        f.business = new HashSet<>(selBusiness);
        f.types = new HashSet<>(selType);
        f.sources = new HashSet<>(selSource);
        f.apis = new HashSet<>(selApi);
        f.search = searchText;
        return f;
    }

    /** 2.0.25 内容搜索的结果：完整命中列表（按 time 倒序）+ 内容片段表 + 是否到上限。 */
    private static final class ContentSearchResult {
        List<Entry> entries = new ArrayList<>();
        Map<String, String> snippets = new HashMap<>();
        boolean capped;
    }

    /** 2.0.25 内容搜索：在当前筛选（除搜索词外）里取最近的候选，名字或内容含关键词即命中。
     * 大小写不敏感；.bin 与 >512KB 的文件不读内容；候选最多 5000 条、最多扫 2000 个文件、
     * 最多收 300 条命中，到上限就停（最近的优先）。在 reload 后台线程跑。 */
    private ContentSearchResult runContentSearch(String indexName,
                                                 CaptureIndexDb.Filter filter,
                                                 String keyword, File dir) {
        ContentSearchResult out = new ContentSearchResult();
        if (indexDb == null || dir == null) {
            return out;
        }
        String qLower = keyword.toLowerCase(java.util.Locale.US);
        // 去掉 search 的同筛选条件：候选是当前类型/业务/来源/接口选择下的最近条目。
        CaptureIndexDb.Filter noSearch = new CaptureIndexDb.Filter();
        noSearch.business = filter.business;
        noSearch.types = filter.types;
        noSearch.sources = filter.sources;
        noSearch.apis = filter.apis;
        List<Entry> candidates = indexDb.queryEntries(indexName, noSearch, 0, 5000);
        if (candidates.size() >= 5000) {
            out.capped = true;
        }
        java.util.HashSet<String> seen = new java.util.HashSet<>();
        int scanned = 0;
        for (Entry e : candidates) {
            if (out.entries.size() >= 300) {
                out.capped = true;
                break;
            }
            if (e == null || e.file == null || !seen.add(e.file)) {
                continue;
            }
            // 名字/hook/文件名命中（与原来 SQL LIKE 同义，大小写不敏感）。
            if (containsIgnoreCase(e.name, qLower) || containsIgnoreCase(e.hook, qLower)
                    || containsIgnoreCase(e.file, qLower)) {
                out.entries.add(e);
                continue;
            }
            // 内容命中：.bin 与大文件不读。
            if ("bin".equals(e.kind) || e.size > 512 * 1024) {
                continue;
            }
            if (scanned >= 2000) {
                out.capped = true;
                break;
            }
            File f = new File(dir, e.file);
            if (!f.isFile()) {
                continue;
            }
            scanned++;
            String snippet = findContentSnippet(f, qLower);
            if (snippet != null) {
                out.entries.add(e);
                out.snippets.put(e.file, snippet);
            }
        }
        return out;
    }

    /** 2.0.25：字符串是否大小写不敏感地包含关键词（qLower 已小写）。 */
    private static boolean containsIgnoreCase(String s, String qLower) {
        return s != null && s.toLowerCase(java.util.Locale.US).contains(qLower);
    }

    /** 2.0.25 内容搜索：在文件里找关键词第一次出现的位置，返回前后文片段；找不到返回 null。
     * 片段是前 40 字 + 关键词 + 后 60 字，空白折叠成一个空格。 */
    private static String findContentSnippet(File f, String qLower) {
        java.io.FileInputStream in = null;
        try {
            long len = f.length();
            if (len <= 0 || len > 512 * 1024) {
                return null;
            }
            byte[] data = new byte[(int) len];
            in = new java.io.FileInputStream(f);
            int off = 0;
            while (off < data.length) {
                int n = in.read(data, off, data.length - off);
                if (n < 0) {
                    break;
                }
                off += n;
            }
            String text = new String(data, 0, off, java.nio.charset.StandardCharsets.UTF_8);
            String lower = text.toLowerCase(java.util.Locale.US);
            int idx = lower.indexOf(qLower);
            if (idx < 0) {
                return null;
            }
            int start = Math.max(0, idx - 40);
            int end = Math.min(text.length(), idx + qLower.length() + 60);
            String snippet = text.substring(start, end);
            snippet = snippet.replaceAll("\\s+", " ").trim();
            if (start > 0) {
                snippet = "…" + snippet;
            }
            if (end < text.length()) {
                snippet = snippet + "…";
            }
            return snippet;
        } catch (Exception e) {
            return null;
        } finally {
            if (in != null) {
                try {
                    in.close();
                } catch (Exception ignored) {
                }
            }
        }
    }

    /** 2.0.25：在文本里把关键词（大小写不敏感）的每次出现标黄底；没有关键词或没命中时原样返回。 */
    private static CharSequence highlightKeyword(String text, String keyword) {
        if (text == null) {
            return "";
        }
        if (keyword == null || keyword.isEmpty()) {
            return text;
        }
        String lower = text.toLowerCase(java.util.Locale.US);
        String qLower = keyword.toLowerCase(java.util.Locale.US);
        android.text.SpannableString sp = new android.text.SpannableString(text);
        boolean found = false;
        int from = 0;
        while (true) {
            int idx = lower.indexOf(qLower, from);
            if (idx < 0) {
                break;
            }
            sp.setSpan(new android.text.style.BackgroundColorSpan(0xFFFFFF00),
                    idx, idx + qLower.length(),
                    android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            found = true;
            from = idx + qLower.length();
        }
        return found ? sp : text;
    }

    /** 2.0.25：在 SpannableStringBuilder 的 [start, 结束) 区间里把关键词标黄底。 */
    private static void highlightKeywordIn(android.text.SpannableStringBuilder sb,
                                           int start, String keyword) {
        if (keyword == null || keyword.isEmpty()) {
            return;
        }
        String text = sb.toString();
        String lower = text.toLowerCase(java.util.Locale.US);
        String qLower = keyword.toLowerCase(java.util.Locale.US);
        int from = start;
        while (true) {
            int idx = lower.indexOf(qLower, from);
            if (idx < 0) {
                break;
            }
            sb.setSpan(new android.text.style.BackgroundColorSpan(0xFFFFFF00),
                    idx, idx + qLower.length(),
                    android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            from = idx + qLower.length();
        }
    }

    private static void mergeCounts(Map<String, Integer> into, Map<String, Integer> from) {
        for (Map.Entry<String, Integer> e : from.entrySet()) {
            Integer n = into.get(e.getKey());
            into.put(e.getKey(), (n == null ? 0 : n.intValue()) + e.getValue().intValue());
        }
    }

    /** “加载更多”：按当前筛选再查下一页，追加到列表。期间若 reload()
     * 发生（代号变了），本次结果丢弃。 */
    private void loadMore() {
        if (loadingMore || loading || entries.size() >= totalMatching || indexDb == null) {
            return;
        }
        // 2.0.25 内容搜索：从已扫出的完整命中列表里取下一页，不再查 SQL。
        if (contentSearchAll != null) {
            int from = entries.size();
            int to = Math.min(contentSearchAll.size(), from + PAGE_SIZE);
            if (from < to) {
                entries.addAll(contentSearchAll.subList(from, to));
                applyFilterAndRender();
            }
            return;
        }
        loadingMore = true;
        final int gen = loadGeneration;
        final String indexName = currentIndexName;
        final CaptureIndexDb.Filter filter = buildFilter();
        final int offset = entries.size();
        new Thread(new Runnable() {
            @Override
            public void run() {
                final List<Entry> page =
                        indexDb.queryEntries(indexName, filter, offset, PAGE_SIZE);
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        loadingMore = false;
                        if (destroyed || gen != loadGeneration) {
                            return;
                        }
                        entries.addAll(page);
                        applyFilterAndRender();
                    }
                });
            }
        }, "XRScriptCapture-load-more").start();
    }

    /** 渲染已加载的条目 + 末尾附加入口，同时刷新状态卡、类型 chips 与
     * “加载更多”固定按钮。条目是数据库按当前筛选查出来的（已是过滤后）；
     * 这里只做渲染，不再内存过滤、不再分页。 */
    private void applyFilterAndRender() {
        rebuildDisplayRows();
        extraActions.clear();
        if (isViewingArchive()) {
            extraActions.add(EXTRA_BACK_TO_CURRENT);
        } else {
            extraActions.add(EXTRA_ARCHIVE);
        }
        if (adapter != null) {
            adapter.notifyDataSetChanged();
        }
        // 预览稿：加载更多是蓝色文字链接，下面一行“已加载 N / 共 M 条”。
        if (btnLoadMore != null) {
            if (entries.size() < totalMatching) {
                btnLoadMore.setVisibility(View.VISIBLE);
                btnLoadMore.setText("加载更多");
            } else {
                btnLoadMore.setVisibility(View.GONE);
            }
        }
        if (loadMoreCountView != null) {
            if (entries.size() < totalMatching) {
                loadMoreCountView.setVisibility(View.VISIBLE);
                // XR脚本分类的分页单位是原始记录（组/钥匙/握手各一条），
                // 与钥匙卡/组数不是一个口径，标注「条记录」免得对不上。
                loadMoreCountView.setText("已加载 " + entries.size()
                        + " / 共 " + totalMatching
                        + (isXrScriptView() ? " 条记录" : " 条"));
            } else {
                loadMoreCountView.setVisibility(View.GONE);
            }
        }
        updateStatusStrip();
        buildKindChips();
    }

    /** 附加入口的点击处理。 */
    private void handleExtraAction(int action) {
        if (action == EXTRA_ARCHIVE) {
            showArchiveDialog();
        } else if (action == EXTRA_BACK_TO_CURRENT) {
            currentIndexName = "index.jsonl";
            reload();
        }
    }

    private boolean isViewingArchive() {
        return !"index.jsonl".equals(currentIndexName);
    }

    /** P1-1：历史归档入口——点开时才扫目录列出 index-*.jsonl，点一个就
     * 按需加载该归档索引；在看归档时首项为返回当前索引。 */
    private void showArchiveDialog() {
        final List<String> names = new ArrayList<>();
        File dir = CaptureStore.DIR;
        // 2026-12-20：只取名字（归档索引一直在顶层），不给五万多个
        // 文件各建一个 File 对象；这是在主线程上跑的。
        String[] namesOnDisk = dir.exists() ? dir.list() : null;
        names.addAll(listArchiveIndexes(namesOnDisk));
        final boolean viewingArchive = isViewingArchive();
        final String[] items = new String[names.size() + (viewingArchive ? 1 : 0)];
        int i = 0;
        if (viewingArchive) {
            items[i++] = "返回当前索引（index.jsonl）";
        }
        for (String n : names) {
            items[i++] = n;
        }
        if (items.length == 0) {
            Toast.makeText(this, "暂无历史归档", Toast.LENGTH_SHORT).show();
            return;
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
                        reload();
                    }
                })
                .show();
    }

    /** 预览稿：一行状态条是白底圆角条。内容：绿点 + “N 条 · 占用 · 最新 HH:MM”
     *（数字加粗），右边“正常 ›”/“不正常 ›”；绿点正常绿、不正常红。
     * 占用还没算出来时显示“计算中…”。 */
    private void updateStatusStrip() {
        if (statusStripText == null) {
            return;
        }
        String totalNum = entries.size() < totalMatching
                ? "已加载 " + entries.size() + " / 共 " + totalMatching
                : String.valueOf(totalMatching);
        // 条数是当前筛选口径，占用是全目录口径，标注清楚免得对不上
        //（如选「XR脚本」时 0 条 · 8.29MB，8.29 是整个抓取目录）。
        String used = cachedDirBytes < 0 ? "计算中…"
                : "全目录 " + formatSize(cachedDirBytes);
        String last = entries.isEmpty() ? "—" : displayTime(entries.get(0));
        // 最新时间只取 HH:MM（预览稿是“最新 19:00”）。
        if (last.length() >= 16) {
            last = last.substring(11, 16);
        }
        // v2.0.63：XR脚本分类按钥匙/组口径报（原始记录条数与界面
        // 卡片数对不上是旧口径的坑）；未加载完时明说已加载口径。
        // 占用仍是全目录口径，标注不变。
        String text;
        if (isXrScriptView() && xrGroupCount > 0
                && (searchText == null || searchText.isEmpty())) {
            String xrNum = xrSessionCount + " 把钥匙 · " + xrGroupCount + " 组脚本"
                    + (xrNoKeySessionCount > 0
                            ? " · " + xrNoKeySessionCount + " 个会话无钥匙" : "");
            if (entries.size() < totalMatching) {
                xrNum = "已加载 " + xrNum + "（共 " + totalMatching + " 条记录）";
            }
            totalNum = xrNum;
            text = xrNum + " · " + used + " · 最新 " + last;
        } else {
            text = totalNum + " 条 · " + used + " · 最新 " + last;
        }
        // 2.0.25 内容搜索：扫描到上限时提示只列出部分结果。
        if (contentSearchCapped) {
            text += " · 内容搜索到上限";
        }
        android.text.SpannableString span =
                new android.text.SpannableString(text);
        // 数字加粗：条数、占用、最新时间三段。
        boldSpan(span, text, totalNum);
        boldSpan(span, text, used);
        boldSpan(span, text, last);
        statusStripText.setText(span);
        boolean ok = "正常".equals(diagSummary);
        if (statusStripState != null) {
            statusStripState.setText(ok ? "正常 ›" : (diagSummary == null ? "—" : "不正常 ›"));
        }
        if (statusDot != null) {
            statusDot.setTextColor(ok ? 0xFF1A9E54 : 0xFFB00020);
        }
    }

    /** v2.0.35：顶栏抓包开关的图标颜色。无边框按钮（与设置图标同高同风格），
     * 抓的时候绿字暂停图标（点一下暂停），停了灰字开始图标（点一下恢复）。
     * 状态读 capture_settings.json 的 paused。 */
    private void updateCaptureToggle() {
        if (captureToggleBtn == null) {
            return;
        }
        boolean paused = CaptureStore.isPaused();
        captureToggleBtn.setImageResource(paused ? R.drawable.ic_play : R.drawable.ic_pause);
        captureToggleBtn.setContentDescription(paused ? "开始抓包" : "暂停抓包");
        captureToggleBtn.setColorFilter(paused ? 0xFF9E9E9E : 0xFF1A9E54);
    }

    /** v2.0.35：重启支付宝按钮用支付宝自己的图标（像 mod 首页那样），取不到
     * 时回落到原来的电源图标。图标裁圆、缩到 24dp，与设置图标同高。 */
    private void setRestartAlipayIcon() {
        if (restartAlipayBtn == null) {
            return;
        }
        try {
            android.graphics.drawable.Drawable d = getPackageManager()
                    .getApplicationIcon("com.eg.android.AlipayGphone");
            android.graphics.Bitmap bmp = circularIconBitmap(d, 24);
            if (bmp != null) {
                restartAlipayBtn.setImageBitmap(bmp);
                return;
            }
        } catch (Throwable ignored) {
        }
        restartAlipayBtn.setImageResource(R.drawable.ic_restart);
    }

    /** 把任意 Drawable 画进指定 dp 尺寸的圆形 Bitmap（取不到尺寸时回落 96px）。 */
    private android.graphics.Bitmap circularIconBitmap(
            android.graphics.drawable.Drawable d, int sizeDp) {
        try {
            int sizePx = (int) (sizeDp * getResources().getDisplayMetrics().density + 0.5f);
            if (sizePx <= 0) {
                sizePx = 96;
            }
            int w = d.getIntrinsicWidth() > 0 ? d.getIntrinsicWidth() : sizePx;
            int h = d.getIntrinsicHeight() > 0 ? d.getIntrinsicHeight() : sizePx;
            android.graphics.Bitmap src = android.graphics.Bitmap.createBitmap(
                    w, h, android.graphics.Bitmap.Config.ARGB_8888);
            android.graphics.Canvas c = new android.graphics.Canvas(src);
            d.setBounds(0, 0, w, h);
            d.draw(c);
            android.graphics.Bitmap scaled = android.graphics.Bitmap.createScaledBitmap(
                    src, sizePx, sizePx, true);
            android.graphics.Bitmap out = android.graphics.Bitmap.createBitmap(
                    sizePx, sizePx, android.graphics.Bitmap.Config.ARGB_8888);
            android.graphics.Canvas oc = new android.graphics.Canvas(out);
            android.graphics.Paint p = new android.graphics.Paint(
                    android.graphics.Paint.ANTI_ALIAS_FLAG);
            oc.drawCircle(sizePx / 2f, sizePx / 2f, sizePx / 2f, p);
            p.setXfermode(new android.graphics.PorterDuffXfermode(
                    android.graphics.PorterDuff.Mode.SRC_IN));
            oc.drawBitmap(scaled, 0, 0, p);
            return out;
        } catch (Throwable ignored) {
            return null;
        }
    }

    /** v2.0.35：顶栏插件激活状态文字徽标，代替原来的圆点。读 hook_status.json：
     * 心跳新鲜（updated 在 10 分钟内）且有绿灯=已激活（绿）；心跳新鲜但还没
     * 绿灯=待启动（黄）；没文件或心跳过期=未激活（灰）——模块在 LSPosed 里停用
     * 后 hook 不跑、心跳停，旧文件里的绿灯再也不会被当成“已激活”。 */
    private void updatePluginStatusBadge() {
        if (pluginStatusBadge == null) {
            return;
        }
        String stateText = "未激活";
        int bgRes = R.drawable.badge_status_grey_bg;
        int textColor = 0xFF757575;
        String json = CaptureStore.readHookStatusJson();
        if (json != null && !json.isEmpty()) {
            try {
                org.json.JSONObject root = new org.json.JSONObject(json);
                long updated = root.optLong("updated", 0);
                boolean fresh = updated > 0
                        && System.currentTimeMillis() - updated < 10 * 60 * 1000L;
                org.json.JSONObject points = root.optJSONObject("points");
                boolean anyGreen = false;
                if (points != null) {
                    java.util.Iterator<String> keys = points.keys();
                    while (keys.hasNext()) {
                        org.json.JSONObject p = points.optJSONObject(keys.next());
                        if (p != null
                                && p.optInt("state", CaptureStore.HOOK_STATE_GRAY)
                                        == CaptureStore.HOOK_STATE_GREEN) {
                            anyGreen = true;
                            break;
                        }
                    }
                }
                if (fresh && anyGreen) {
                    stateText = "已激活";
                    bgRes = R.drawable.badge_status_green_bg;
                    textColor = 0xFF1A9E54;
                } else if (fresh) {
                    stateText = "待启动";
                    bgRes = R.drawable.badge_status_yellow_bg;
                    textColor = 0xFFF9A825;
                }
            } catch (Throwable ignored) {
            }
        }
        pluginStatusBadge.setText(stateText);
        pluginStatusBadge.setBackgroundResource(bgRes);
        pluginStatusBadge.setTextColor(textColor);
        pluginStatusBadge.setContentDescription(stateText);
    }

    /** 把 text 里第一次出现的 piece 加粗。 */
    private static void boldSpan(android.text.SpannableString span, String text, String piece) {
        if (piece == null || piece.isEmpty()) {
            return;
        }
        int i = text.indexOf(piece);
        if (i < 0) {
            return;
        }
        span.setSpan(new android.text.style.StyleSpan(android.graphics.Typeface.BOLD),
                i, i + piece.length(), android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
    }

    /** 预览稿：快捷筛选是分类文字（全部/脚本/XR脚本/RPC/Mtop/HTTP/小程序…），
     * 只有选中的有浅蓝药丸底，其他是纯文字；横向滚动单行，不折行。
     * 单选：点一下按该分类过滤，再点取消（回到全部）。
     * 条数为 0 的分类不显示；“全部”恒显示。 */
    private void buildKindChips() {
        if (kindChipRow == null) {
            return;
        }
        kindChipRow.removeAllViews();
        addCategoryChip(null, "全部");
        if (kindCounts != null) {
            for (String kind : TYPE_ORDER) {
                // XR脚本是用户点名要常驻的筛选（重要）：不管当前有没有条目都显示，
                // 其余分类仍按“有条目才显示”。
                if ("bin".equals(kind)) {
                    addCategoryChip(xrScriptKinds(), categoryName(kind));
                    continue;
                }
                Integer n = kindCounts.get(kind);
                if (n == null || n.intValue() <= 0) {
                    continue;
                }
                addCategoryChip(java.util.Collections.singleton(kind), categoryName(kind));
            }
        }
    }

    /** “XR脚本”分类含两种 kind：旧 .bin（kind="bin"）与新密封明文脚本
     *（kind="xrs"）。筛选、清空、计数三处都按这个展开，别只算一种。 */
    private static java.util.Set<String> xrScriptKinds() {
        java.util.Set<String> s = new java.util.HashSet<>();
        s.add("bin");
        s.add("xrs");
        return s;
    }

    /** kindCounts 里 XR脚本的条数（bin + xrs 两项之和）。 */
    private static int xrScriptCount(java.util.Map<String, Integer> counts) {
        if (counts == null) {
            return 0;
        }
        int n = 0;
        Integer b = counts.get("bin");
        Integer x = counts.get("xrs");
        if (b != null) {
            n += b.intValue();
        }
        if (x != null) {
            n += x.intValue();
        }
        return n;
    }

    /** 分类显示名（v2.0.35：旧 .bin 与新密封明文脚本同属“XR脚本”分类）。 */
    private static String categoryName(String kind) {
        if ("js".equals(kind)) {
            return "脚本";
        }
        if ("bin".equals(kind) || "xrs".equals(kind)) {
            return "XR脚本";
        }
        if ("rpc".equals(kind)) {
            return "RPC";
        }
        if ("mtop".equals(kind)) {
            return "Mtop";
        }
        if ("http".equals(kind)) {
            return "HTTP";
        }
        if ("minihttp".equals(kind)) {
            return "小程序";
        }
        return kind;
    }

    /** 一个分类文字：选中（kinds==null 表全部且未选类型，或 selType 恰好等于
     * 该分类的 kind 集）时浅蓝药丸底 + 深色字，否则透明底 + 深灰字。 */
    private void addCategoryChip(final java.util.Set<String> kinds, String label) {
        final TextView tv = new TextView(this);
        tv.setText(label);
        tv.setTextSize(14);
        int padH = (int) (14 * getResources().getDisplayMetrics().density);
        int padV = (int) (7 * getResources().getDisplayMetrics().density);
        tv.setPadding(padH, padV, padH, padV);
        boolean selected = kinds == null ? selType.isEmpty()
                : selType.equals(kinds);
        if (selected) {
            tv.setBackgroundResource(R.drawable.chip_selected_bg);
            tv.setTextColor(0xFF212121);
            tv.setTypeface(null, android.graphics.Typeface.BOLD);
        } else {
            tv.setBackgroundResource(0);
            tv.setTextColor(0xFF616161);
        }
        android.widget.LinearLayout.LayoutParams lp =
                new android.widget.LinearLayout.LayoutParams(
                        android.widget.LinearLayout.LayoutParams.WRAP_CONTENT,
                        android.widget.LinearLayout.LayoutParams.WRAP_CONTENT);
        int margin = (int) (4 * getResources().getDisplayMetrics().density);
        lp.setMargins(margin, 0, margin, 0);
        tv.setLayoutParams(lp);
        tv.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (kinds == null) {
                    selType.clear();
                } else if (selType.equals(kinds)) {
                    selType.clear();
                } else {
                    selType.clear();
                    selType.addAll(kinds);
                }
                reload();
            }
        });
        kindChipRow.addView(tv);
    }

    /** 预览稿：版本角标是粉底红字药丸。有新版时显示“vX.Y.Z · 有新版”，
     * 粉底红字；没新版时只显示当前版本，灰字浅灰底（v2.0.36：平时也有底色）。 */
    private void updateVersionChip() {
        if (versionChip == null) {
            return;
        }
        String text = "v" + BuildConfig.VERSION_NAME;
        if (hasUpdate && latestVersion != null && !latestVersion.isEmpty()) {
            text += " · 有新版";
            versionChip.setBackgroundResource(R.drawable.version_chip_bg);
            versionChip.setTextColor(0xFFD32F2F);
        } else {
            versionChip.setBackgroundResource(R.drawable.chip_grey_bg);
            versionChip.setTextColor(0xFF888888);
        }
        versionChip.setText(text);
    }

    /** 新版横幅（有新版时才显示）。 */
    private void showUpdateBanner() {
        if (updateBanner == null || updateBannerText == null) {
            return;
        }
        if (!hasUpdate) {
            updateBanner.setVisibility(View.GONE);
            return;
        }
        updateBanner.setVisibility(View.VISIBLE);
        updateBannerText.setText("发现新版 v" + latestVersion + "，点此更新");
    }

    /** 新版弹窗：版本号 + 更新说明 + 下载并安装（应用内下 APK 后调系统安装；
     * 该 Release 没挂 APK 时回落到打开 Release 页）。 */
    private void showUpdateDialog() {
        if (!hasUpdate) {
            return;
        }
        String notes = latestReleaseNotes == null ? "" : latestReleaseNotes;
        if (notes.length() > 2000) {
            notes = notes.substring(0, 2000) + "……";
        }
        final boolean hasApk = latestApkUrl != null && !latestApkUrl.isEmpty();
        new AlertDialog.Builder(this)
                .setTitle("发现新版 v" + latestVersion)
                .setMessage("当前版本 v" + BuildConfig.VERSION_NAME
                        + "，最新版本 v" + latestVersion + "。\n\n" + notes)
                .setPositiveButton(hasApk ? "下载并安装" : "查看更新",
                        new android.content.DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(android.content.DialogInterface d, int which) {
                        if (hasApk) {
                            downloadAndInstallUpdate();
                        } else {
                            openReleasePage();
                        }
                    }
                })
                .setNegativeButton("稍后", null)
                .show();
    }

    /** v2.0.24：主页面入口的应用内下载安装；进度写横幅，失败 Toast。 */
    private void downloadAndInstallUpdate() {
        // v2.0.31：防重入——下载/安装中点横幅会重复起线程、重复 commit 会话。
        if (updateDownloading) {
            return;
        }
        updateDownloading = true;
        AppUpdateInstaller.clearLastUiResult(this); // 清旧终态，避免盖住本轮进度
        final AppUpdateInstaller.DownloadListener updateListener =
                new AppUpdateInstaller.DownloadListener() {
                    @Override
                    public void onStatus(String text) {
                        if (destroyed) {
                            return;
                        }
                        if (updateBannerText != null) {
                            updateBannerText.setText(text);
                        }
                    }

                    // v2.0.33：下载完弹对话框，用户点“安装”再装（点击时 Activity 在前台，
                    // 走和手动安装同一条链路；不再由后台接收器去拉确认界面）。
                    @Override
                    public void onDownloaded(final java.io.File apkFile) {
                        if (destroyed) {
                            return;
                        }
                        if (updateBannerText != null) {
                            updateBannerText.setText("下载完成，点击“安装”开始更新");
                        }
                        new AlertDialog.Builder(MainActivity.this)
                                .setTitle("新版已下载")
                                .setMessage("v" + latestVersion + " 已下载完成，点击“安装”交给系统安装器。")
                                .setPositiveButton("安装", new android.content.DialogInterface.OnClickListener() {
                                    @Override
                                    public void onClick(android.content.DialogInterface d, int which) {
                                        // 传入独立的状态监听器，避免引用 updateListener 自身
                                        // （它在自己的初始化表达式里，javac 判定可能未初始化）
                                        AppUpdateInstaller.installOnUserClick(
                                                MainActivity.this, apkFile,
                                                new AppUpdateInstaller.Listener() {
                                                    @Override
                                                    public void onStatus(String text) {
                                                        if (!destroyed && updateBannerText != null) {
                                                            updateBannerText.setText(text);
                                                        }
                                                    }

                                                    @Override
                                                    public void onFinished(boolean ok) {
                                                        // 与下载阶段一致：成功不解锁，终态由安装结果广播解锁
                                                        if (!ok) {
                                                            updateDownloading = false;
                                                            if (!destroyed && updateBannerText != null) {
                                                                showUpdateBanner();
                                                            }
                                                        }
                                                    }
                                                });
                                    }
                                })
                                .setNegativeButton("稍后", new android.content.DialogInterface.OnClickListener() {
                                    @Override
                                    public void onClick(android.content.DialogInterface d, int which) {
                                        updateDownloading = false;
                                        if (updateBannerText != null) {
                                            showUpdateBanner();
                                        }
                                    }
                                })
                                .setCancelable(false)
                                .show();
                    }

                    @Override
                    public void onFinished(boolean ok) {
                        if (destroyed) {
                            return;
                        }
                        // v2.0.31：commit 成功会立刻 onFinished(true)，此时安装未结束，
                        // 不解锁；失败（下载失败/看门狗超时）才解锁。真正的成功终态
                        // 由安装结果广播解锁（见 registerInstallResultReceiver）。
                        if (!ok) {
                            updateDownloading = false;
                            if (updateBannerText != null) {
                                showUpdateBanner();
                            }
                        }
                    }
                };
        AppUpdateInstaller.downloadAndInstall(this, latestApkUrl, latestVersion, updateListener);
    }

    /** v2.0.31：注册安装终态广播——成功/失败都把横幅刷成终态（修缺陷 4）。 */
    private void registerInstallResultReceiver() {
        installResultReceiver = new android.content.BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent intent) {
                if (destroyed || intent == null || updateBannerText == null) {
                    return;
                }
                boolean ok = intent.getBooleanExtra(AppUpdateInstaller.EXTRA_INSTALL_OK, false);
                String msg = intent.getStringExtra(AppUpdateInstaller.EXTRA_INSTALL_MSG);
                String text = (ok ? "安装成功" : "安装失败")
                        + (msg == null || msg.isEmpty() ? "" : "：" + msg);
                updateBannerText.setText(text);
                updateDownloading = false; // 终态到了，允许再次点
            }
        };
        android.content.IntentFilter filter = new android.content.IntentFilter(
                AppUpdateInstaller.ACTION_INSTALL_UI_RESULT);
        try {
            if (android.os.Build.VERSION.SDK_INT >= 33) {
                registerReceiver(installResultReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
            } else {
                registerReceiver(installResultReceiver, filter);
            }
        } catch (Exception e) {
            installResultReceiver = null;
        }
    }

    /** 打开最新版的 Release 页（浏览器；没 APK 直链时的回落）。 */
    private void openReleasePage() {
        AppUpdateInstaller.openReleasePage(this, latestReleaseUrl);
    }

    /** 手动检查更新（点版本角标时）：三种结果都 Toast。 */
    private void checkUpdateManually() {
        Toast.makeText(this, "正在检查更新…", Toast.LENGTH_SHORT).show();
        AppUpdateChecker.checkUpdateWithResult(this, new AppUpdateChecker.UpdateCheckCallback() {
            @Override
            public void onResult(final AppUpdateChecker.Result result) {
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (destroyed) {
                            return;
                        }
                        switch (result.status) {
                            case FOUND:
                                hasUpdate = true;
                                latestVersion = result.latestVersion;
                                latestReleaseUrl = result.releaseUrl;
                                latestReleaseNotes = result.releaseNotes;
                                latestApkUrl = result.apkDownloadUrl == null
                                        ? "" : result.apkDownloadUrl;
                                updateVersionChip();
                                showUpdateBanner();
                                showUpdateDialog();
                                break;
                            case UP_TO_DATE:
                                Toast.makeText(MainActivity.this, "已是最新版",
                                        Toast.LENGTH_SHORT).show();
                                break;
                            case FAILED:
                            default:
                                Toast.makeText(MainActivity.this, "检查失败，请稍后再试",
                                        Toast.LENGTH_SHORT).show();
                                break;
                        }
                    }
                });
            }
        });
    }

    /** v2.0.18：卡片式列表行（类型徽标 + 文件名 + hook·类型·大小·时间）。
     * 末尾附加行：加载更多 / 历史归档 / 返回当前索引；列表为空且正在加载
     * 时显示一行“加载中…”。 */
    private final class EntryListAdapter extends BaseAdapter {
        @Override
        public int getCount() {
            int n = displayRows.size() + extraActions.size();
            if (loading && entries.isEmpty()) {
                n += 1;
            }
            return n;
        }

        @Override
        public Object getItem(int position) {
            return position < displayRows.size() ? displayRows.get(position) : null;
        }

        @Override
        public long getItemId(int position) {
            return position;
        }

        @Override
        public int getViewTypeCount() {
            return 3; // 条目 / 附加行 / 加载中
        }

        @Override
        public int getItemViewType(int position) {
            if (position < displayRows.size()) {
                return 0;
            }
            // “加载中”行是最后一行（在附加入口之后）；只在首次加载
            // （列表空且正在加载）时出现。
            if (loading && entries.isEmpty()
                    && position == displayRows.size() + extraActions.size()) {
                return 2;
            }
            return 1;
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            int type = getItemViewType(position);
            if (type == 2) {
                TextView tv = new TextView(MainActivity.this);
                tv.setText("加载中…");
                tv.setPadding(24, 24, 24, 24);
                tv.setTextSize(14);
                return tv;
            }
            if (type == 1) {
                int extraIdx = position - displayRows.size();
                TextView tv = new TextView(MainActivity.this);
                tv.setPadding(24, 24, 24, 24);
                tv.setTextSize(14);
                tv.setTextColor(0xFF1565C0);
                int action = extraActions.get(extraIdx);
                if (action == EXTRA_BACK_TO_CURRENT) {
                    tv.setText("▲ 返回当前索引（index.jsonl）");
                } else {
                    tv.setText("▦ 历史归档（点击查看）");
                }
                return tv;
            }
            View row = convertView;
            if (row == null) {
                row = LayoutInflater.from(MainActivity.this)
                        .inflate(R.layout.item_entry, parent, false);
            }
            TextView badge = row.findViewById(R.id.entry_badge);
            TextView title = row.findViewById(R.id.entry_title);
            TextView sub = row.findViewById(R.id.entry_sub);
            Object rowObj = displayRows.get(position);
            float density = getResources().getDisplayMetrics().density;
            // 复用行先复位缩进/底色，各分支再按需设置。
            row.setPadding(0, 0, 0, 0);
            row.setBackgroundColor(0xFFFFFFFF);
            if (rowObj instanceof XrKeySession) {
                // v2.0.63：会话钥匙卡——钥匙下挂本会话脚本组，可折叠。
                XrKeySession s = (XrKeySession) rowObj;
                boolean hasKey = s.hasKey();
                boolean expanded = expandedSessions.contains(s.id);
                badge.setSingleLine(true);
                badge.setText("🔑 钥匙");
                badge.setTextColor(hasKey ? 0xFF2E7D32 : 0xFFC62828);
                android.graphics.drawable.GradientDrawable kb =
                        new android.graphics.drawable.GradientDrawable();
                kb.setColor(hasKey ? 0xFFE8F5E9 : 0xFFFFEBEE);
                kb.setCornerRadius(4 * density);
                badge.setBackground(kb);
                row.setBackgroundColor(hasKey ? 0xFFF4FAF4 : 0xFFFFF6F6);
                String st = formatLocalTime(s.titleTime());
                String when = st.length() >= 16 ? st.substring(5, 16) : st;
                title.setText(("pre".equals(s.id)
                        ? "会话钥匙 aead_key · 更早（握手记录未加载）"
                        : "会话钥匙 aead_key · " + when)
                        + (expanded ? "  ▾" : "  ▸"));
                android.text.SpannableStringBuilder ssb =
                        new android.text.SpannableStringBuilder();
                ssb.append("32B · 本会话脚本共用 · ")
                   .append(String.valueOf(s.groups.size())).append(" 组 · ");
                int mark = ssb.length();
                ssb.append(hasKey ? "可用" : "无钥匙记录，组暂不能解密");
                ssb.setSpan(new android.text.style.ForegroundColorSpan(
                        hasKey ? 0xFF2E7D32 : 0xFFC62828),
                        mark, ssb.length(),
                        android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                if (s.handshakeEntry != null) {
                    String ht = displayTime(s.handshakeEntry);
                    if (ht.length() >= 19) ht = ht.substring(11, 19);
                    ssb.append("\n握手 ").append(ht)
                       .append("（enckey，不是解密钥匙）");
                }
                sub.setText(ssb);
                return row;
            }
            if (rowObj instanceof Xr40Group) {
                // 脚本组行：徽标说能不能解，标题脚本名（无回填退回
                // 组时间），副标题 cipher/iv/params 逐件标签（缺件
                // 标红）；钥匙在卡片层。
                Xr40Group g = (Xr40Group) rowObj;
                boolean ok = g.decryptable();
                if (g.session != null) {
                    row.setPadding((int) (20 * density), 0, 0, 0);
                }
                // 非 XR脚本分类下没做会话归属，不下「无钥匙」结论。
                boolean unknownKey = !ok && g.groupEntry != null
                        && g.session == null;
                badge.setText(ok ? "脚本组✓"
                        : (g.groupEntry == null ? "缺密文组"
                                : (unknownKey ? "脚本组" : "无钥匙")));
                badge.setTextColor(ok ? 0xFF2E7D32
                        : (unknownKey ? 0xFF546E7A : 0xFFC62828));
                android.graphics.drawable.GradientDrawable gb =
                        new android.graphics.drawable.GradientDrawable();
                gb.setColor(ok ? 0xFFE8F5E9
                        : (unknownKey ? 0xFFECEFF1 : 0xFFFFEBEE));
                gb.setCornerRadius(4 * density);
                badge.setBackground(gb);
                title.setText(xr40GroupTitle(g));
                sub.setText(xr40GroupSub(g));
                return row;
            }
            Entry e = (Entry) rowObj;
            String piece = xr40Piece(e);
            if ("key".equals(piece) || "group".equals(piece)
                    || "aad".equals(piece)) {
                // 搜索态单件行：只标自己是什么，不下缺件结论
                // （同组其余件可能被搜索滤掉）。
                badge.setText("key".equals(piece) ? "钥匙"
                        : ("group".equals(piece) ? "脚本组" : "aad"));
                badge.setTextColor(0xFF2E7D32);
                android.graphics.drawable.GradientDrawable pb =
                        new android.graphics.drawable.GradientDrawable();
                pb.setColor(0xFFE8F5E9);
                pb.setCornerRadius(4 * density);
                badge.setBackground(pb);
                // v2.0.65：搜索态 group 单件行查到回填脚本名也用脚本名当标题。
                String pieceScriptName = "group".equals(piece)
                        ? com.tim.xrscriptcapture.xr40.ScriptNames
                                .getForEntryName(e.name)
                        : null;
                title.setText("key".equals(piece)
                        ? "aead_key 会话钥匙（本会话脚本共用）"
                        : ("group".equals(piece)
                                ? (pieceScriptName != null ? pieceScriptName
                                        : "密封脚本组（cipher/iv/params）")
                                : "aad 原文（可选）"));
                String pt = displayTime(e);
                if (pt.length() >= 19) pt = pt.substring(11, 19);
                sub.setText(pt + " · " + formatSize(e.size)
                        + (pieceScriptName != null
                                ? " · 密封脚本组（cipher/iv/params）" : "")
                        + " · 搜索态单件显示，齐缺看 XR脚本分类");
                return row;
            }
            if ("handshake".equals(piece)) {
                badge.setText("握手");
                badge.setTextColor(0xFF546E7A);
                android.graphics.drawable.GradientDrawable hb =
                        new android.graphics.drawable.GradientDrawable();
                hb.setColor(0xFFECEFF1);
                hb.setCornerRadius(4 * getResources().getDisplayMetrics().density);
                badge.setBackground(hb);
                title.setText("握手 enckey（不是解密钥匙）");
                String ht = displayTime(e);
                if (ht.length() >= 19) ht = ht.substring(11, 19);
                sub.setText(ht + " · " + formatSize(e.size) + " · 会话握手，不参与解密");
                return row;
            }
            badge.setText(categoryName(e.kind));
            // 预览稿：徽标是浅底 + 类型色文字（不是深底白字）。
            badge.setTextColor(kindColor(e.kind));
            android.graphics.drawable.GradientDrawable badgeBg =
                    new android.graphics.drawable.GradientDrawable();
            badgeBg.setColor(kindBgColor(e.kind));
            badgeBg.setCornerRadius(4 * getResources().getDisplayMetrics().density);
            badge.setBackground(badgeBg);
            // 预览稿：接口名当标题（e.name，如“ri3 post”），文件名退到详情里。
            // 2.0.25 内容搜索：标题里出现关键词时标黄底。
            String titleText = (e.name == null || e.name.isEmpty()) ? e.file : e.name;
            title.setText(highlightKeyword(titleText, searchText));
            // 预览稿副标题：时间（HH:MM:SS）· 大小 · hook。
            String t = displayTime(e);
            if (t.length() >= 19) {
                t = t.substring(11, 19);
            }
            String subText = t + " · " + formatSize(e.size) + " · " + e.hook;
            // 2.0.25 内容搜索：有片段的条目副标题加第二行显示命中片段，关键词标黄底。
            String snippet = contentSnippets.get(e.file);
            if (snippet != null && !snippet.isEmpty()) {
                android.text.SpannableStringBuilder sb =
                        new android.text.SpannableStringBuilder(subText);
                sb.append('\n');
                int start = sb.length();
                sb.append(snippet);
                highlightKeywordIn(sb, start, searchText);
                sub.setText(sb);
            } else {
                sub.setText(subText);
            }
            return row;
        }
    }

    /** 类型徽标文字配色（按原预览稿：HTTP 绿、小程序青）。 */
    private static int kindColor(String kind) {
        if ("js".equals(kind)) {
            return 0xFF2E7D32;
        }
        if ("bin".equals(kind)) {
            return 0xFF6A1B9A;
        }
        if ("rpc".equals(kind) || "mtop".equals(kind)) {
            return 0xFF1565C0;
        }
        if ("http".equals(kind)) {
            return 0xFF2E7D32;
        }
        if ("minihttp".equals(kind)) {
            return 0xFF00838F;
        }
        if ("trigger".equals(kind) || "xlight".equals(kind) || "h5".equals(kind)) {
            return 0xFF00838F;
        }
        if ("dis".equals(kind)) {
            return 0xFF5D4037;
        }
        return 0xFF757575;
    }

    /** 类型徽标浅底配色（与 kindColor 配对，预览稿的浅蓝底蓝字）。 */
    private static int kindBgColor(String kind) {
        if ("js".equals(kind)) {
            return 0xFFE8F5E9;
        }
        if ("bin".equals(kind)) {
            return 0xFFF3E5F5;
        }
        if ("rpc".equals(kind) || "mtop".equals(kind)) {
            return 0xFFDBEAFE;
        }
        if ("http".equals(kind)) {
            return 0xFFE8F5E9;
        }
        if ("minihttp".equals(kind)) {
            return 0xFFE0F2F1;
        }
        if ("trigger".equals(kind) || "xlight".equals(kind) || "h5".equals(kind)) {
            return 0xFFE0F2F1;
        }
        if ("dis".equals(kind)) {
            return 0xFFEFEBE9;
        }
        return 0xFFF5F5F5;
    }

    /** 预览稿：点一行状态条开诊断面板（诊断文本 + Hook 灯在面板里，不 inline 展开）。
     * 面板是 AlertDialog + ScrollView：上半是诊断文本（等宽），下半是 Hook 点灯列表。
     * 关面板时停掉灯的闪烁动画，避免泄漏。 */
    private void showDiagnosticsDialog() {
        android.widget.LinearLayout content =
                new android.widget.LinearLayout(this);
        content.setOrientation(android.widget.LinearLayout.VERTICAL);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        content.setPadding(pad, pad, pad, pad);

        TextView diag = new TextView(this);
        diag.setText(diagText == null || diagText.isEmpty() ? "暂无诊断信息。" : diagText);
        diag.setTextSize(12);
        diag.setTypeface(android.graphics.Typeface.MONOSPACE);
        content.addView(diag);

        TextView hookTitle = new TextView(this);
        hookTitle.setText("Hook 点");
        hookTitle.setTextSize(12);
        hookTitle.setTypeface(null, android.graphics.Typeface.BOLD);
        hookTitle.setPadding(0, pad / 2, 0, pad / 4);
        content.addView(hookTitle);

        android.widget.LinearLayout hookList =
                new android.widget.LinearLayout(this);
        hookList.setOrientation(android.widget.LinearLayout.VERTICAL);
        content.addView(hookList);
        renderHookStatus(hookList);

        android.widget.ScrollView scroll = new android.widget.ScrollView(this);
        scroll.addView(content);
        new android.app.AlertDialog.Builder(this)
                .setTitle("诊断")
                .setView(scroll)
                .setPositiveButton("关闭", new android.content.DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(android.content.DialogInterface d, int which) {
                        d.dismiss();
                    }
                })
                .setOnDismissListener(new android.content.DialogInterface.OnDismissListener() {
                    @Override
                    public void onDismiss(android.content.DialogInterface d) {
                        for (android.animation.ObjectAnimator a : blinkAnimators) {
                            try {
                                a.cancel();
                            } catch (Throwable ignored) {
                            }
                        }
                        blinkAnimators.clear();
                    }
                })
                .show();
    }

    /** Hook 点图形化诊断（v2.0.10，v2.0.13 改配色）：读 hook_status.json，
     * 按红→黄→绿→灰→黑排序渲染进给定的容器（诊断面板里的灯列表）。
     * 红/黄/绿/灰闪烁（alpha 动画），黑灯常亮。
     * 黑 = 配置里未启用，灰 = 已启用但类还没加载（未加载）。
     * 文件不存在时只显示一行提示（hook 进程还没写过状态，重启支付宝跑一轮
     * XR 任务后就有）。 */
    private void renderHookStatus(android.widget.LinearLayout target) {
        if (target == null) {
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
        target.removeAllViews();

        String json = CaptureStore.readHookStatusJson();
        if (json == null || json.isEmpty()) {
            android.widget.TextView hint = new android.widget.TextView(this);
            hint.setText("暂无 Hook 点状态：重启支付宝、跑一轮 XR 任务后再点刷新。");
            hint.setTextSize(12);
            hint.setTextColor(0xFF888888);
            target.addView(hint);
            return;
        }

        // 解析出每点的状态，拼成待渲染项。
        java.util.List<HookStatusItem> items = new ArrayList<>();
        try {
            org.json.JSONObject root = new org.json.JSONObject(json);
            org.json.JSONObject points = root.optJSONObject("points");
            long updated = root.optLong("updated", 0);
            boolean fresh = updated > 0
                    && System.currentTimeMillis() - updated < 10 * 60 * 1000L;
            boolean[] pointEnabled = CaptureStore.readHookPointSettings();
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
                // v2.0.46：配置里关了的点一律黑灯（不被旧绿灯误导）；
                // 心跳过期时绿/黄灯降灰并标注过期；没上报过按灰灯。
                if (i < pointEnabled.length && !pointEnabled[i]) {
                    state = CaptureStore.HOOK_STATE_BLACK;
                    detail = "disabled in hooks.json";
                } else if (!fresh && state != CaptureStore.HOOK_STATE_BLACK) {
                    state = CaptureStore.HOOK_STATE_GRAY;
                    detail = (detail == null || detail.isEmpty() ? "" : detail + " · ")
                            + "状态已过期（hook 心跳停了，重启支付宝后刷新）";
                }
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
            target.addView(hint);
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
            target.addView(buildHookStatusRow(item));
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

    /** P1-1：DIR 下的归档索引文件（index-*.jsonl），文件名含时间戳，
     * 倒序即最新在前；用本轮 reload 共用的 listFiles() 结果，不再扫目录。 */
    private static List<String> listArchiveIndexes(String[] namesOnDisk) {
        List<String> out = new ArrayList<>();
        if (namesOnDisk == null) {
            return out;
        }
        for (String n : namesOnDisk) {
            if (n.startsWith("index-") && n.endsWith(".jsonl")) {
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
    /** 清空对话框：分类与快捷筛选同一套动态生成（TYPE_ORDER + kindCounts，XR脚本常驻），勾选要删的类型，默认全选。 */
    private void showClearDialog() {
        final List<String> kinds = new ArrayList<>();
        final List<String> labels = new ArrayList<>();
        if (kindCounts != null) {
            for (String kind : TYPE_ORDER) {
                // 与 buildKindChips 同一套规则：XR脚本不管有没有条目都显示，其余有条目才显示。
                if (!"bin".equals(kind)) {
                    Integer n = kindCounts.get(kind);
                    if (n == null || n.intValue() <= 0) {
                        continue;
                    }
                }
                kinds.add(kind);
                labels.add(labelForClear(kind));
            }
        }
        if (kinds.isEmpty()) {
            Toast.makeText(this, "没有可清空的抓取", Toast.LENGTH_SHORT).show();
            return;
        }
        final boolean[] checked = new boolean[kinds.size()];
        for (int i = 0; i < checked.length; i++) {
            checked[i] = true; // 默认全选：一点“删除”就是全部清空，和原来行为一致。
        }
        new AlertDialog.Builder(this)
                .setTitle("清空抓取")
                .setMessage("默认全选=整库清空：连带删除 sealed/ 密文与密钥、归档索引、"
                        + "已上传/待上传记录，只保留设置与状态文件。取消勾选后按类型删，"
                        + "只删勾选类型。XR40Capture 四件套不在此目录，不受影响。")
                .setMultiChoiceItems(labels.toArray(new String[0]), checked,
                        new android.content.DialogInterface.OnMultiChoiceClickListener() {
                            @Override
                            public void onClick(android.content.DialogInterface d, int which, boolean isChecked) {
                                checked[which] = isChecked;
                            }
                        })
                .setPositiveButton("删除", new android.content.DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(android.content.DialogInterface d, int which) {
                        Set<String> selected = new HashSet<>();
                        for (int i = 0; i < kinds.size(); i++) {
                            if (checked[i]) {
                                // XR脚本勾上时 bin 与 xrs 一起删。
                                if ("bin".equals(kinds.get(i))) {
                                    selected.addAll(xrScriptKinds());
                                } else {
                                    selected.add(kinds.get(i));
                                }
                            }
                        }
                        if (selected.isEmpty()) {
                            Toast.makeText(MainActivity.this, "未选择任何类型", Toast.LENGTH_SHORT).show();
                            return;
                        }
                        // v2.0.36：先走 requestDelete：正在抓取时再弹一框确认暂停，
                        // 暂停、等停稳后才删；已暂停时直接删。
                        requestDelete(selected);
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    private String labelForClear(String kind) {
        Integer n = kindCounts != null ? kindCounts.get(kind) : null;
        if ("bin".equals(kind)) {
            n = xrScriptCount(kindCounts);
        }
        String name = categoryName(kind);
        // XR脚本的删除单位是原始记录（组/钥匙/握手各一条），不是钥匙卡数。
        return n == null ? name : name + "（" + n.intValue()
                + ("bin".equals(kind) ? " 条记录）" : " 条）");
    }

    /** 清空时不动的文件：配置/状态/索引（与 CaptureIndexDb.SKIP_NAMES 一致，另加归档索引）。 */
    private static boolean isClearPreserved(String name) {
        return "status.log".equals(name)
                || "capture_settings.json".equals(name)
                || "hooks.json".equals(name)
                || "hook_status.json".equals(name)
                || "upload_settings.json".equals(name)
                || "sealed_forced.txt".equals(name)
                || "uploaded_md5.txt".equals(name)
                || "upload_pending.txt".equals(name)
                || "dir_bytes.txt".equals(name)
                || name.contains(".tmp")
                || "index.jsonl".equals(name)
                || (name.startsWith("index-") && name.endsWith(".jsonl"));
    }

    /** v2.0.36 清空入口：记下原来是抓取中还是已暂停。
     * 正在抓取时再弹一框确认“清空期间将暂停抓包，清空完成后恢复到抓取状态”；
     * 已暂停时直接删、删完保持暂停。 */
    private void requestDelete(final Set<String> kinds) {
        if (CaptureStore.isPaused()) {
            executeDelete(kinds, false);
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("暂停抓包")
                .setMessage("清空期间将暂停抓包，清空完成后恢复到抓取状态。确定吗？")
                .setPositiveButton("暂停并清空", new android.content.DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(android.content.DialogInterface d, int which) {
                        executeDelete(kinds, true);
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    /** v2.0.36 清空执行：needPauseAndRestore 为 true 表示原来在抓取，
     * 先暂停、同步右上角图标、出“正在暂停抓包服务”、等停稳再删，
     * 删完恢复抓取并同步图标；为 false 表示原来已暂停，全程不改暂停状态。 */
    private void executeDelete(final Set<String> kinds, final boolean needPauseAndRestore) {
        if (deleting) {
            return;
        }
        deleting = true;
        if (clearBtn != null) {
            clearBtn.setEnabled(false);
        }
        if (needPauseAndRestore) {
            CaptureStore.setPaused(true);
            updateCaptureToggle();
            Toast.makeText(this, "正在暂停抓包服务", Toast.LENGTH_SHORT).show();
        }
        new Thread(new Runnable() {
            @Override
            public void run() {
                if (needPauseAndRestore) {
                    waitForCapturePaused(CaptureStore.DIR);
                }
                final boolean allSelected = isAllSelected(kinds);
                try {
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            if (!destroyed) {
                                Toast.makeText(MainActivity.this, "开始清空文件", Toast.LENGTH_SHORT).show();
                            }
                        }
                    });
                    if (allSelected) {
                        deleteAllInternal();
                    } else {
                        deleteByKindsInternal(kinds);
                    }
                } catch (Throwable ignored) {
                    // 删文件/清库中途出错也不把抓包一直晾在暂停里，finally 里恢复原状态。
                } finally {
                    if (needPauseAndRestore) {
                        CaptureStore.setPaused(false);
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
                        updateCaptureToggle();
                        Toast.makeText(MainActivity.this,
                                needPauseAndRestore ? "已清空，抓包已恢复" : "已清空",
                                Toast.LENGTH_SHORT).show();
                        if (allSelected) {
                            // 归档也随清空删掉了，回到当前索引。
                            currentIndexName = "index.jsonl";
                        }
                        reload();
                    }
                });
            }
        }, "XRScriptCapture-delete").start();
    }

    /** 全选（勾了对话框里所有分类）= 整库清空，和原来“清空全部抓取”一致。 */
    private boolean isAllSelected(Set<String> kinds) {
        boolean allSelected = kindCounts != null;
        if (allSelected) {
            for (String kind : TYPE_ORDER) {
                if ("bin".equals(kind)) {
                    if (!kinds.contains(kind)) {
                        allSelected = false;
                        break;
                    }
                    continue;
                }
                Integer n = kindCounts.get(kind);
                if (n != null && n.intValue() > 0 && !kinds.contains(kind)) {
                    allSelected = false;
                    break;
                }
            }
        }
        return allSelected;
    }

    /** 等抓包真正停下再删：hook 侧每 2 秒重读一次设置，先睡 2.5 秒等它读到
     * paused；再看目录是否稳定（文件数/总字节 1 秒内不变），写队列里已排队
     * 的记录落盘后目录就不再变；最多再等 5 秒，超时也继续删（不再无限等）。 */
    private void waitForCapturePaused(File dir) {
        try {
            Thread.sleep(2500);
        } catch (InterruptedException ignored) {
        }
        long[] prev = dirSnapshot(dir);
        for (int i = 0; i < 5; i++) {
            try {
                Thread.sleep(1000);
            } catch (InterruptedException ignored) {
                break;
            }
            long[] cur = dirSnapshot(dir);
            if (cur[0] == prev[0] && cur[1] == prev[1]) {
                return;
            }
            prev = cur;
        }
    }

    private long[] dirSnapshot(File dir) {
        // 2026-12-20：只看 index.jsonl 的长度与 mtime。旧版全目录数文件
        // 加字节，五万多个文件要数至多六遍，而且新抓包进日期子目录后
        // 顶层根本看不到变化。写盘队列每条记录都是先写内容文件、再追加
        // index，index 不再长就说明队列排空了（点名册/密封追加行不进
        // index，量小且清空保留 sealed 语义不变，不值得为它扫目录）。
        if (dir == null) {
            return new long[]{0, 0};
        }
        File index = new File(dir, "index.jsonl");
        return new long[]{index.exists() ? index.length() : 0,
                index.exists() ? index.lastModified() : 0};
    }

    /** 按 kind 清空内部实现：只删勾选类型的文件与索引行。
     * v2.0.36：删文件改 4 线程并行；删完不再调全量 rescanDirectory
     * （那趟重扫逐行查全表、逐文件对账，是按分类清空慢的大头），
     * 只重算目录占用字节数。 */
    private void deleteByKindsInternal(final Set<String> kinds) {
        File dir = CaptureStore.DIR;
        List<String> dbFiles = new ArrayList<>();
        if (indexDb != null) {
            dbFiles = indexDb.deleteByKinds(currentIndexName, kinds);
        }
        Set<String> toDelete = new HashSet<>(dbFiles);
        // 兜底：磁盘上有、库里没有的文件，按文件名 kind 补删。
        // 2026-12-20：顶层平铺 + 日期子目录，toDelete 里存相对路径，
        // 与库里删出来的 file 同口径，下面的 new File(dir, name) 直接成立。
        for (Map.Entry<String, File> entry
                : CaptureStore.listTopAndDatedFiles(dir).entrySet()) {
            String name = entry.getValue().getName();
            if (isClearPreserved(name) || toDelete.contains(entry.getKey())) {
                continue;
            }
            if (kinds.contains(CaptureIndexDb.kindForFile(name))) {
                toDelete.add(entry.getKey());
            }
        }
        List<File> targets = new ArrayList<>();
        for (String name : toDelete) {
            targets.add(new File(dir, name));
        }
        deleteFilesParallel(targets);
        if (indexDb != null) {
            indexDb.updateDirBytes(dir);
        }
    }

    /** 整库清空内部实现：目录改名 + 后台慢慢删，界面立刻回“已清空”。
     * 保留文件（状态/设置）先随目录整体改名，再移回新建的空目录；
     * 索引文件随旧目录一起进回收站删掉，库用 clearAll() 一次清掉。
     * 改名失败时回落到并行逐个删。 */
    private void deleteAllInternal() {
        File dir = CaptureStore.DIR;
        File[] files = dir.listFiles();
        if (files == null) {
            if (indexDb != null) {
                indexDb.clearAll();
            }
            return;
        }
        File trash = new File(dir.getParentFile(),
                "XRScriptCapture-trash-" + System.currentTimeMillis());
        boolean renamed = false;
        try {
            if (dir.renameTo(trash)) {
                if (dir.mkdirs() || dir.exists()) {
                    renamed = true;
                    String[] preserved = {"status.log", "capture_settings.json",
                            "hooks.json", "hook_status.json", "upload_settings.json"};
                    for (String name : preserved) {
                        File src = new File(trash, name);
                        if (src.exists()) {
                            src.renameTo(new File(dir, name));
                        }
                    }
                } else {
                    // 新空目录建不出来：把旧目录移回来，走并行逐个删的回落路。
                    trash.renameTo(dir);
                }
            }
        } catch (Throwable ignored) {
        }
        if (renamed) {
            if (indexDb != null) {
                indexDb.clearAll();
            }
            // 容量计数随旧目录进了回收站，在新目录写一份 0 的新一代，
            // 支付宝进程采用后立刻恢复抓取（保留文件那几 KB 由校准收）。
            CaptureStore.resetCapacityCounter(0);
            deleteTrashInBackground(trash);
            return;
        }
        List<File> targets = new ArrayList<>();
        for (File f : files) {
            if (isDeleteAllPreserved(f.getName())) {
                continue;
            }
            if (f.isDirectory()) {
                // 日期子目录/sealed：f.delete() 删不掉非空目录，递归删
                // （旧版 sealed 在这条回落路上其实一直没删掉）。
                deleteDirectoryRecursive(f);
            } else {
                targets.add(f);
            }
        }
        deleteFilesParallel(targets);
        if (indexDb != null) {
            indexDb.clearAll();
        }
        CaptureStore.resetCapacityCounter(CaptureStore.scanDirBytesRecursive(dir));
    }

    private static boolean isDeleteAllPreserved(String name) {
        return "status.log".equals(name)
                || "capture_settings.json".equals(name)
                || "hooks.json".equals(name)
                || "hook_status.json".equals(name)
                || "upload_settings.json".equals(name);
    }

    /** 4 线程并行删文件（FUSE 下单线程逐个 unlink 是过万条清空慢的主因）。 */
    private static void deleteFilesParallel(List<File> files) {
        if (files == null || files.isEmpty()) {
            return;
        }
        int threads = Math.min(4, files.size());
        final java.util.concurrent.CountDownLatch latch =
                new java.util.concurrent.CountDownLatch(files.size());
        java.util.concurrent.ExecutorService pool =
                java.util.concurrent.Executors.newFixedThreadPool(threads);
        for (final File f : files) {
            pool.execute(new Runnable() {
                @Override
                public void run() {
                    try {
                        f.delete();
                    } catch (Throwable ignored) {
                    } finally {
                        latch.countDown();
                    }
                }
            });
        }
        pool.shutdown();
        try {
            latch.await();
        } catch (InterruptedException ignored) {
        }
    }

    /** 后台慢慢删改名后的旧目录；删完再删目录本身。 */
    private static void deleteTrashInBackground(final File trash) {
        new Thread(new Runnable() {
            @Override
            public void run() {
                deleteDirectoryRecursive(trash);
            }
        }, "XRScriptCapture-delete-trash").start();
    }

    private static void deleteDirectoryRecursive(File dir) {
        if (dir == null || !dir.exists()) {
            return;
        }
        File[] files = dir.listFiles();
        if (files != null) {
            List<File> targets = new ArrayList<>();
            for (File f : files) {
                if (f.isDirectory()) {
                    deleteDirectoryRecursive(f);
                } else {
                    targets.add(f);
                }
            }
            deleteFilesParallel(targets);
        }
        try {
            dir.delete();
        } catch (Throwable ignored) {
        }
    }

    /** 启动时清理上次没删完的旧回收站目录（上次清空时 App 被杀导致残留）。 */
    private void cleanupOldTrashDirs() {
        final File parent = CaptureStore.DIR.getParentFile();
        if (parent == null) {
            return;
        }
        File[] files = parent.listFiles();
        if (files == null) {
            return;
        }
        for (final File f : files) {
            if (f.isDirectory() && f.getName().startsWith("XRScriptCapture-trash-")) {
                deleteTrashInBackground(f);
            }
        }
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
