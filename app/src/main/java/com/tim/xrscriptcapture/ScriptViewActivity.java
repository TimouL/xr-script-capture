package com.tim.xrscriptcapture;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Typeface;
import android.os.Bundle;
import android.text.Editable;
import android.text.SpannableString;
import android.text.TextWatcher;
import android.text.style.BackgroundColorSpan;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** Shows one captured file in full, monospace, scrollable.
 * v2.0: also shows a text passed in the "text" Intent extra (for index-only
 * records — trigger/xlight/h5 — that have no file), and no longer truncates
 * the display at 512 KB: captured content is shown in full.
 * v2.0.8 (spec §3 P1-3): readFully() 放后台线程，读完再 setText；首屏只
 * 显示前 200KB（或前 2,000 行，先到为准），加“加载全文”按钮；.bin 的
 * hex 展示已限 4,096 字节（HEX_SHOW），保持不动。
 * v2.0.18：加复制全文、站内搜索（上一个/下一个 + 匹配数 + 高亮）、行号
 * 开关、元数据行（大小/时间/类型）。复制用原文（不带行号）；搜索在全文
 * 里做（首屏截断时先自动加载全文）。 */
public class ScriptViewActivity extends Activity {

private static final int HEX_SHOW = 4096;

/** 首屏截断上限：前 200KB 或前 2,000 行（先到为准）。 */
private static final int FIRST_SCREEN_BYTES = 200 * 1024;
private static final int FIRST_SCREEN_LINES = 2000;

private TextView bodyView;
/** “加载全文”按钮：布局文件里没有，代码里加到根布局末尾，平时隐藏。 */
private Button loadFullBtn;
/** 全文（非 .bin 时）：后台线程读完解码后存这里，“加载全文”直接取，不重读。 */
private String fullText;
/** Activity 已销毁（后台回调的 guard）。 */
private volatile boolean destroyed;
/** v2.0.18：元数据行、搜索框、匹配信息、格式化切换、文件名、底部提示。 */
private TextView metaView;
private TextView kindBadgeView;
private TextView fileNameView;
private TextView bottomHintView;
private EditText searchInput;
private TextView matchInfoView;
private TextView prevMatchView;
private TextView nextMatchView;
private TextView formatBtn;
private TextView rawBtn;
/** .bin 操作行：解码状态 + 解码查看 / 查看原始 hex（只在 .bin 时显示）。 */
private android.view.View binActionRow;
private TextView binDecodeStatusView;
/** .bin 的 hex 文本（解码后可切回来）；解码出的反汇编文本。 */
private String binHexText = null;
private String binDisText = null;
/** 当前 .bin 文件（解码用）。 */
private java.io.File binFile = null;
/** 当前是否格式化显示（默认开，预览稿的“格式化”选中）。 */
private boolean formattedOn = true;
/** 当前显示的文本（可能带行号）；搜索在它上面做。 */
private String displayedText = "";
/** 行号：预览稿默认显示行号，不再提供开关。 */
private boolean lineNumbersOn = true;
/** 搜索匹配的起始偏移（按 displayedText 计）；当前是第几个。 */
private final List<Integer> matchOffsets = new ArrayList<>();
private int currentMatch = -1;
/** 当前是否只显示了首屏（截断）；搜索时先加载全文。 */
private boolean truncated;

@Override
protected void onCreate(Bundle savedInstanceState) {
super.onCreate(savedInstanceState);
setContentView(R.layout.activity_script_view);

TextView titleView = findViewById(R.id.title);
bodyView = findViewById(R.id.body);
bodyView.setTypeface(Typeface.MONOSPACE);

// 预览稿：顶栏返回 ‹ + 标题 + 类型徽标 + 复制图标；搜索是浅灰药丸。
findViewById(R.id.btn_back).setOnClickListener(new View.OnClickListener() {
@Override
public void onClick(View v) {
finish();
}
});
kindBadgeView = findViewById(R.id.kind_badge);
fileNameView = findViewById(R.id.file_name);
bottomHintView = findViewById(R.id.bottom_hint);
binActionRow = findViewById(R.id.bin_action_row);
binDecodeStatusView = findViewById(R.id.bin_decode_status);
findViewById(R.id.btn_bin_decode).setOnClickListener(new View.OnClickListener() {
    @Override
    public void onClick(View v) {
        decodeBinInViewer();
    }
});
findViewById(R.id.btn_bin_hex).setOnClickListener(new View.OnClickListener() {
    @Override
    public void onClick(View v) {
        showBinHex();
    }
});
formatBtn = findViewById(R.id.btn_format);
rawBtn = findViewById(R.id.btn_raw);
formatBtn.setOnClickListener(new View.OnClickListener() {
@Override
public void onClick(View v) {
setFormatted(true);
}
});
rawBtn.setOnClickListener(new View.OnClickListener() {
@Override
public void onClick(View v) {
setFormatted(false);
}
});
updateFormatToggle();

// v2.0.18：元数据行 + 工具栏（复制 / 搜索 / 上一个下一个）。
metaView = findViewById(R.id.meta);
searchInput = findViewById(R.id.search_input);
matchInfoView = findViewById(R.id.match_info);
prevMatchView = findViewById(R.id.btn_prev_match);
nextMatchView = findViewById(R.id.btn_next_match);
findViewById(R.id.btn_copy).setOnClickListener(new View.OnClickListener() {
@Override
public void onClick(View v) {
copyFullText();
}
});
searchInput.addTextChangedListener(new TextWatcher() {
@Override
public void beforeTextChanged(CharSequence s, int start, int count, int after) {
}

@Override
public void onTextChanged(CharSequence s, int start, int before, int count) {
}

@Override
public void afterTextChanged(Editable s) {
doSearch(s.toString());
}
});
prevMatchView.setOnClickListener(new View.OnClickListener() {
@Override
public void onClick(View v) {
moveMatch(-1);
}
});
nextMatchView.setOnClickListener(new View.OnClickListener() {
@Override
public void onClick(View v) {
moveMatch(1);
}
});
// 2.0.25：从主列表搜索点进来时，自动填搜索词；内容加载完 applyDisplayText
// 会按它重跑 doSearch，直接定位到第一个命中并高亮。
String initialQuery = getIntent().getStringExtra("query");
if (initialQuery != null && !initialQuery.isEmpty() && searchInput != null) {
searchInput.setText(initialQuery);
}

loadFullBtn = new Button(this);
loadFullBtn.setText("加载全文");
loadFullBtn.setVisibility(View.GONE);
loadFullBtn.setOnClickListener(new View.OnClickListener() {
@Override
public void onClick(View v) {
showFullText();
}
});
View root = ((android.view.ViewGroup) findViewById(android.R.id.content)).getChildAt(0);
if (root instanceof LinearLayout) {
((LinearLayout) root).addView(loadFullBtn);
}

String title = getIntent().getStringExtra("title");
titleView.setText(title == null? "": title);
// v2.0：没有文件的 index 记录直接传文本进来显示。
String text = getIntent().getStringExtra("text");
if (text != null) {
fullText = text;
truncated = false;
kindBadgeView.setText("FILE");
kindBadgeView.setTextColor(0xFF757575);
kindBadgeView.setVisibility(View.VISIBLE);
fileNameView.setText("");
updateMeta("index 记录", -1, 0);
applyDisplayText();
return;
}
String path = getIntent().getStringExtra("path");
if (path == null) {
bodyView.setText("无文件");
return;
}
File f = new File(path);
if (!f.exists()) {
bodyView.setText("文件不存在（可能已被清空）");
return;
}
final boolean isBin = path.endsWith(".bin");
bodyView.setText("加载中…");
final File file = f;
// 预览稿：顶栏类型徽标（浅蓝底蓝字药丸，大写）+ 文件名一行。
String kind = kindOf(path);
kindBadgeView.setText(kind.toUpperCase(java.util.Locale.US));
kindBadgeView.setTextColor(kindColor(kind));
android.graphics.drawable.GradientDrawable badgeBg =
        new android.graphics.drawable.GradientDrawable();
badgeBg.setColor(kindBgColor(kind));
badgeBg.setCornerRadius(4 * getResources().getDisplayMetrics().density);
kindBadgeView.setBackground(badgeBg);
fileNameView.setText(file.getName());
updateMeta(kindOf(path), file.length(), file.lastModified());
new Thread(new Runnable() {
@Override
public void run() {
try {
final byte[] data = readFully(file);
// 文本解码与首屏截断都在后台算，主线程只 setText。
final String decoded;
final FirstScreen first;
if (isBin) {
decoded = null;
first = null;
} else {
decoded = new String(data, StandardCharsets.UTF_8);
first = firstScreen(decoded);
}
runOnUiThread(new Runnable() {
@Override
public void run() {
if (destroyed) {
return;
}
if (isBin) {
fullText = "\n"
+ "大小：" + data.length + " 字节，仅展示前 "
+ Math.min(data.length, HEX_SHOW) + " 字节的 hex：\n\n"
+ hexDump(data, HEX_SHOW);
binHexText = fullText;
binFile = file;
// 预览稿：.bin 多一行解码操作（解码查看 / 查看原始 hex）。
binActionRow.setVisibility(View.VISIBLE);
java.io.File disFile = new java.io.File(file.getParentFile(),
file.getName() + ".dis.txt");
binDecodeStatusView.setText(disFile.exists()
? "已解码 .dis.txt" : "未解码");
truncated = false;
applyDisplayText();
loadFullBtn.setVisibility(View.GONE);
} else {
fullText = decoded;
truncated = first.truncated;
applyDisplayText();
loadFullBtn.setVisibility(first.truncated ? View.VISIBLE : View.GONE);
// 预览稿元数据：补 MD5 8 位与内容片段。
updateMetaDetail(md5First8(data), extractSnippet(decoded));
}
}
});
} catch (final Exception e) {
runOnUiThread(new Runnable() {
@Override
public void run() {
if (destroyed) {
return;
}
bodyView.setText("读取失败：" + e);
}
});
}
}}, "XRScriptCapture-view").start();
}

@Override
protected void onDestroy() {
destroyed = true;
super.onDestroy();
}

/** “加载全文”：全文已在内存里，直接换上，不重读文件。 */
private void showFullText() {
if (fullText != null) {
truncated = false;
applyDisplayText();
loadFullBtn.setVisibility(View.GONE);
}
}

/** v2.0.18：把 fullText（或首屏）按格式化开关与行号拼成 displayedText，
 * 显示到 bodyView；截断时末尾加提示行；再按当前搜索词重新高亮。 */
private void applyDisplayText() {
if (fullText == null) {
return;
}
String base = truncated ? firstScreen(fullText).text : fullText;
if (formattedOn) {
base = prettyJson(base);
}
if (lineNumbersOn) {
base = addLineNumbers(base);
}
if (truncated) {
FirstScreen fs = firstScreen(fullText);
base += "\n\n……（已截断，只显示前 " + fs.shownLines + " 行，共 "
+ fs.totalLines + " 行）";
}
displayedText = base;
bodyView.setText(displayedText);
updateBottomHint();
doSearch(searchInput == null ? "" : searchInput.getText().toString());
}

/** 底部提示：未截断且只有 1 行时显示“本条只有 1 行，已是全文”。 */
private void updateBottomHint() {
if (bottomHintView == null) {
return;
}
if (!truncated && fullText != null) {
int lines = 1;
for (int i = 0; i < fullText.length(); i++) {
if (fullText.charAt(i) == '\n') {
lines++;
}
}
if (lines <= 1) {
bottomHintView.setText("本条只有 1 行，已是全文");
bottomHintView.setVisibility(View.VISIBLE);
return;
}
}
bottomHintView.setVisibility(View.GONE);
}

/** 每行前加“行号 | ”（右对齐，宽度按总行数定）。 */
private static String addLineNumbers(String text) {
int total = 1;
for (int i = 0; i < text.length(); i++) {
if (text.charAt(i) == '\n') {
total++;
}
}
// 文本以换行结尾时，末尾没有新行，行数减一。
if (text.length() > 0 && text.endsWith("\n")) {
total--;
}
int width = String.valueOf(Math.max(1, total)).length();
StringBuilder sb = new StringBuilder(text.length() + total * (width + 3));
int line = 1;
int start = 0;
while (start < text.length()) {
int nl = text.indexOf('\n', start);
int end = nl < 0 ? text.length() : nl + 1;
sb.append(String.format("%" + width + "d | ", line));
sb.append(text, start, end);
line++;
if (nl < 0) {
break;
}
start = end;
}
return sb.toString();
}

/** v2.0.18：复制全文（原文，不带行号、不带截断提示）到剪贴板。 */
private void copyFullText() {
if (fullText == null || fullText.isEmpty()) {
Toast.makeText(this, "没有可复制的内容", Toast.LENGTH_SHORT).show();
return;
}
ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
if (cm == null) {
Toast.makeText(this, "复制失败：剪贴板不可用", Toast.LENGTH_SHORT).show();
return;
}
cm.setPrimaryClip(ClipData.newPlainText("XR脚本", fullText));
Toast.makeText(this, "已复制全文（" + fullText.length() + " 字）",
Toast.LENGTH_SHORT).show();
}

/** v2.0.18：站内搜索。空串清除高亮；首屏截断时先加载全文再搜；
 * 命中全部标浅黄，当前命中的标橙色并滚动到该行。 */
private void doSearch(String query) {
matchOffsets.clear();
currentMatch = -1;
// 预览稿：命中数与上下箭头只在有搜索词时出现。
boolean searching = query != null && !query.isEmpty();
setMatchControlsVisible(searching);
if (!searching) {
if (matchInfoView != null) {
matchInfoView.setText("");
}
bodyView.setText(displayedText);
return;
}
if (truncated) {
showFullText();
return;
}
String hay = displayedText;
// 2.0.25：大小写不敏感（与主列表内容搜索一致）；在小写副本上找位置，在原文本上标高亮。
String hayLower = hay.toLowerCase(java.util.Locale.US);
String qLower = query.toLowerCase(java.util.Locale.US);
int from = 0;
while (true) {
int idx = hayLower.indexOf(qLower, from);
if (idx < 0) {
break;
}
matchOffsets.add(idx);
from = idx + qLower.length();
}
if (matchOffsets.isEmpty()) {
matchInfoView.setText("没有找到“" + query + "”");
bodyView.setText(displayedText);
return;
}
currentMatch = 0;
highlightMatches(query);
}

/** 搜索控件（命中数 + 上一个/下一个）只在有搜索词时显示。 */
private void setMatchControlsVisible(boolean visible) {
int v = visible ? View.VISIBLE : View.GONE;
if (matchInfoView != null) {
matchInfoView.setVisibility(v);
}
if (prevMatchView != null) {
prevMatchView.setVisibility(v);
}
if (nextMatchView != null) {
nextMatchView.setVisibility(v);
}
}

/** 高亮全部匹配，当前匹配用橙色，滚动到当前匹配所在行。 */
private void highlightMatches(String query) {
if (matchOffsets.isEmpty() || currentMatch < 0) {
return;
}
SpannableString sp = new SpannableString(displayedText);
for (int i = 0; i < matchOffsets.size(); i++) {
int s = matchOffsets.get(i);
int e = Math.min(displayedText.length(), s + query.length());
int color = i == currentMatch ? 0xFFFF9800 : 0xFFFFFF00;
sp.setSpan(new BackgroundColorSpan(color), s, e,
android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
}
bodyView.setText(sp);
matchInfoView.setText((currentMatch + 1) + " / " + matchOffsets.size());
scrollToMatch(matchOffsets.get(currentMatch));
}

/** 上一个 / 下一个匹配（循环）。 */
private void moveMatch(int delta) {
if (matchOffsets.isEmpty()) {
return;
}
String query = searchInput.getText().toString();
currentMatch = (currentMatch + delta + matchOffsets.size()) % matchOffsets.size();
highlightMatches(query);
}

/** 滚动到指定偏移所在行（bodyView 在 ScrollView 里，取行顶）。 */
private void scrollToMatch(final int offset) {
bodyView.post(new Runnable() {
@Override
public void run() {
android.text.Layout layout = bodyView.getLayout();
if (layout == null) {
return;
}
int line = layout.getLineForOffset(Math.min(offset, displayedText.length()));
int y = layout.getLineTop(line);
View parent = (View) bodyView.getParent();
while (parent != null && !(parent instanceof android.widget.ScrollView)) {
parent = (View) parent.getParent();
}
if (parent != null) {
((android.widget.ScrollView) parent).smoothScrollTo(0, Math.max(0, y - 40));
}
}
});
}

/** v2.0.18：元数据行——类型 / 大小 / 修改时间（index 记录没有文件时只显示类型）。 */
/** 预览稿元数据行：时间（HH:MM:SS）· 大小 · MD5 8 位 · 内容片段。
 * MD5 与片段要等文件读完才有，先填时间与大小，读完再补（updateMetaDetail）。 */
private String metaBase = "";
private String metaDetail = "";

private void updateMeta(String kind, long size, long lastModified) {
if (metaView == null) {
return;
}
StringBuilder sb = new StringBuilder();
if (lastModified > 0) {
java.text.SimpleDateFormat f = new java.text.SimpleDateFormat(
"HH:mm:ss", java.util.Locale.getDefault());
sb.append(f.format(new java.util.Date(lastModified)));
}
if (size >= 0) {
if (sb.length() > 0) {
sb.append(" · ");
}
sb.append(formatSize(size));
}
metaBase = sb.toString();
refreshMeta();
}

/** 文件读完后补 MD5 8 位与内容片段（主线程调）。 */
private void updateMetaDetail(String md5, String snippet) {
StringBuilder sb = new StringBuilder();
if (md5 != null && !md5.isEmpty()) {
sb.append("MD5 8 位 ").append(md5);
}
if (snippet != null && !snippet.isEmpty()) {
if (sb.length() > 0) {
sb.append(" · ");
}
sb.append(snippet);
}
metaDetail = sb.toString();
refreshMeta();
}

private void refreshMeta() {
if (metaView == null) {
return;
}
String text = metaBase;
if (!metaDetail.isEmpty()) {
text += " · " + metaDetail;
}
metaView.setText(text);
}

/** MD5 前 8 位十六进制（小写）。 */
private static String md5First8(byte[] data) {
try {
java.security.MessageDigest md = java.security.MessageDigest.getInstance("MD5");
byte[] d = md.digest(data);
StringBuilder sb = new StringBuilder();
for (int i = 0; i < 4; i++) {
sb.append(String.format(java.util.Locale.US, "%02x", d[i] & 0xff));
}
return sb.toString();
} catch (Exception e) {
return "";
}
}

/** 内容片段：优先取响应里的 memo（农场/森林 RPC 回包的提示语），
 * 没有 memo 就取首个非空行，截到 20 字。 */
private static String extractSnippet(String text) {
if (text == null) {
return "";
}
int memo = text.indexOf("\"memo\"");
if (memo >= 0) {
int colon = text.indexOf(':', memo + 6);
int q1 = colon >= 0 ? text.indexOf('"', colon + 1) : -1;
int q2 = q1 >= 0 ? text.indexOf('"', q1 + 1) : -1;
if (q1 >= 0 && q2 > q1) {
String m = text.substring(q1 + 1, q2);
if (!m.isEmpty()) {
return m.length() > 20 ? m.substring(0, 20) + "…" : m;
}
}
}
for (String line : text.split("\n")) {
String t = line.trim();
if (!t.isEmpty()) {
t = t.replaceAll("^[{\\[\" ]+|[,}\\]\" ]+$", "");
if (!t.isEmpty()) {
return t.length() > 20 ? t.substring(0, 20) + "…" : t;
}
}
}
return "";
}

/** 格式化切换：格式化（选中浅蓝药丸底）/ 原始。 */
private void setFormatted(boolean on) {
if (formattedOn == on) {
return;
}
formattedOn = on;
updateFormatToggle();
applyDisplayText();
}

private void updateFormatToggle() {
if (formatBtn == null || rawBtn == null) {
return;
}
if (formattedOn) {
formatBtn.setBackgroundResource(R.drawable.chip_selected_bg);
formatBtn.setTextColor(0xFF212121);
formatBtn.setTypeface(null, android.graphics.Typeface.BOLD);
rawBtn.setBackgroundResource(0);
rawBtn.setTextColor(0xFF616161);
rawBtn.setTypeface(null, android.graphics.Typeface.NORMAL);
} else {
rawBtn.setBackgroundResource(R.drawable.chip_selected_bg);
rawBtn.setTextColor(0xFF212121);
rawBtn.setTypeface(null, android.graphics.Typeface.BOLD);
formatBtn.setBackgroundResource(0);
formatBtn.setTextColor(0xFF616161);
formatBtn.setTypeface(null, android.graphics.Typeface.NORMAL);
}
}

/** JSON 美化（2 空格缩进）；不是 JSON 或解析失败时返回原文。 */
private static String prettyJson(String text) {
if (text == null) {
return "";
}
String t = text.trim();
try {
if (t.startsWith("{")) {
return new org.json.JSONObject(t).toString(2);
}
if (t.startsWith("[")) {
return new org.json.JSONArray(t).toString(2);
}
} catch (Exception e) {
// 不是 JSON，按原文显示。
}
return text;
}

/** 类型徽标文字配色（与主页 kindColor 一致）。 */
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
if ("http".equals(kind) || "minihttp".equals(kind)) {
return 0xFFEF6C00;
}
if ("trigger".equals(kind) || "xlight".equals(kind) || "h5".equals(kind)) {
return 0xFF00838F;
}
if ("dis".equals(kind)) {
return 0xFF5D4037;
}
return 0xFF757575;
}

/** 类型徽标浅底配色（与主页 kindBgColor 一致）。 */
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
if ("http".equals(kind) || "minihttp".equals(kind)) {
return 0xFFFFF3E0;
}
if ("trigger".equals(kind) || "xlight".equals(kind) || "h5".equals(kind)) {
return 0xFFE0F2F1;
}
if ("dis".equals(kind)) {
return 0xFFEFEBE9;
}
return 0xFFF5F5F5;
}

/** 按文件名后缀定类型（与主页 kind 口径一致）。 */
private static String kindOf(String path) {
if (path.endsWith(".dis.txt")) {
return "dis";
}
if (path.endsWith(".js")) {
return "js";
}
if (path.endsWith(".bin")) {
return "bin";
}
return "file";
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

/** 首屏截断结果。 */
private static final class FirstScreen {
String text;
boolean truncated;
int shownLines;
int totalLines;
}

/** 取全文的首屏：按行累加，到 2,000 行或 200KB（UTF-8 字节数）先到为准，
 * 停在行尾；全文在限额内时 truncated=false，直接显示全文。 */
private static FirstScreen firstScreen(String full) {
FirstScreen r = new FirstScreen();
int totalLines = 0;
for (int i = 0; i < full.length(); i++) {
if (full.charAt(i) == '\n') {
totalLines++;
}
}
if (full.length() > 0 && !full.endsWith("\n")) {
totalLines++;
}
r.totalLines = totalLines;
int end = 0;
int lines = 0;
int bytes = 0;
while (end < full.length() && lines < FIRST_SCREEN_LINES) {
int nl = full.indexOf('\n', end);
int lineEnd = nl < 0 ? full.length() : nl + 1;
int lineBytes = utf8Bytes(full, end, lineEnd);
// 首行再大也显示一行，避免首屏空白；之后的行超出限额就停。
if (lines > 0 && bytes + lineBytes > FIRST_SCREEN_BYTES) {
break;
}
bytes += lineBytes;
end = lineEnd;
lines++;
if (nl < 0) {
break;
}
}
r.shownLines = lines;
r.truncated = end < full.length();
r.text = full.substring(0, end);
return r;
}

/** [start, end) 的 UTF-8 字节数（代理对按 4 字节计）。 */
private static int utf8Bytes(String s, int start, int end) {
int n = 0;
for (int i = start; i < end; i++) {
char c = s.charAt(i);
if (c < 0x80) {
n += 1;
} else if (c < 0x800) {
n += 2;
} else if (Character.isHighSurrogate(c) && i + 1 < end
&& Character.isLowSurrogate(s.charAt(i + 1))) {
n += 4;
i++;
} else {
n += 3;
}
}
return n;
}

private static byte[] readFully(File f) throws Exception {
ByteArrayOutputStream out = new ByteArrayOutputStream();
try (FileInputStream in = new FileInputStream(f)) {
byte[] buf = new byte[8192];
int n;
while ((n = in.read(buf))!= -1) {
out.write(buf, 0, n);
}
}
return out.toByteArray();
}

/** 预览稿：.bin 点“解码查看”——在本页直接打开反汇编，不用来回跳。
 * 已有 .dis.txt 就直接读，没有就现解并写一份（与主页解码同一套逻辑）。 */
private void decodeBinInViewer() {
if (binFile == null) {
return;
}
if (binDisText != null) {
fullText = binDisText;
truncated = false;
applyDisplayText();
return;
}
final java.io.File disFile = new java.io.File(binFile.getParentFile(),
binFile.getName() + ".dis.txt");
binDecodeStatusView.setText("正在解码…");
new Thread(new Runnable() {
@Override
public void run() {
try {
String text;
if (disFile.exists()) {
text = new String(readFully(disFile),
java.nio.charset.StandardCharsets.UTF_8);
} else {
byte[] data = readFully(binFile);
try (java.io.InputStream op =
getAssets().open("quickjs-opcode.h")) {
text = QbcDisassembler.disassemble(data, op,
"QuickJS bytecode disassembly - "
+ binFile.getName());
}
try (java.io.OutputStreamWriter w =
new java.io.OutputStreamWriter(
new java.io.FileOutputStream(disFile),
java.nio.charset.StandardCharsets.UTF_8)) {
w.write(text);
}
}
final String disText = text;
runOnUiThread(new Runnable() {
@Override
public void run() {
if (destroyed) {
return;
}
binDisText = disText;
binDecodeStatusView.setText("已解码 .dis.txt");
fullText = disText;
truncated = false;
applyDisplayText();
}
});
} catch (final Exception e) {
runOnUiThread(new Runnable() {
@Override
public void run() {
if (destroyed) {
return;
}
binDecodeStatusView.setText("解码失败");
android.widget.Toast.makeText(ScriptViewActivity.this,
"解码失败：" + e.getMessage(),
android.widget.Toast.LENGTH_LONG).show();
}
});
}
}
}, "XRScriptCapture-viewer-decode").start();
}

/** .bin 点“查看原始 hex”——切回 hex 展示。 */
private void showBinHex() {
if (binHexText == null) {
return;
}
fullText = binHexText;
truncated = false;
applyDisplayText();
}

private static String hexDump(byte[] data, int max) {
int n = Math.min(data.length, max);
StringBuilder sb = new StringBuilder(n * 3 + n / 16 * 10);
for (int i = 0; i < n; i += 16) {
sb.append(String.format("%08x ", i));
for (int j = 0; j < 16; j++) {
if (i + j < n) {
sb.append(String.format("%02x ", data[i + j] & 0xff));
} else {
sb.append(" ");
}
if (j == 7) {
sb.append(" ");
}
}
sb.append(" |");
for (int j = 0; j < 16 && i + j < n; j++) {
byte b = data[i + j];
sb.append((b >= 0x20 && b < 0x7f)? (char) b: '.');
}
sb.append("|\n");
}
return sb.toString();
}
}
