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
/** v2.0.18：元数据行、搜索框、匹配信息、行号开关。 */
private TextView metaView;
private EditText searchInput;
private TextView matchInfoView;
private Button lineNumBtn;
/** 当前显示的文本（可能带行号）；搜索在它上面做。 */
private String displayedText = "";
/** 是否显示行号。 */
private boolean lineNumbersOn;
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

// v2.0.18：元数据行 + 工具栏（复制 / 搜索 / 上一个下一个 / 行号）。
metaView = findViewById(R.id.meta);
searchInput = findViewById(R.id.search_input);
matchInfoView = findViewById(R.id.match_info);
lineNumBtn = findViewById(R.id.btn_line_numbers);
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
findViewById(R.id.btn_prev_match).setOnClickListener(new View.OnClickListener() {
@Override
public void onClick(View v) {
moveMatch(-1);
}
});
findViewById(R.id.btn_next_match).setOnClickListener(new View.OnClickListener() {
@Override
public void onClick(View v) {
moveMatch(1);
}
});
lineNumBtn.setOnClickListener(new View.OnClickListener() {
@Override
public void onClick(View v) {
lineNumbersOn = !lineNumbersOn;
lineNumBtn.setBackgroundColor(lineNumbersOn ? 0xFF1565C0 : 0x00000000);
applyDisplayText();
}
});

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
truncated = false;
applyDisplayText();
loadFullBtn.setVisibility(View.GONE);
} else {
fullText = decoded;
truncated = first.truncated;
applyDisplayText();
loadFullBtn.setVisibility(first.truncated ? View.VISIBLE : View.GONE);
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

/** v2.0.18：把 fullText（或首屏）按行号开关拼成 displayedText，显示到
 * bodyView；截断时末尾加提示行；再按当前搜索词重新高亮。 */
private void applyDisplayText() {
if (fullText == null) {
return;
}
String base = truncated ? firstScreen(fullText).text : fullText;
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
doSearch(searchInput == null ? "" : searchInput.getText().toString());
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
if (query == null || query.isEmpty()) {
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
int from = 0;
while (true) {
int idx = hay.indexOf(query, from);
if (idx < 0) {
break;
}
matchOffsets.add(idx);
from = idx + query.length();
}
if (matchOffsets.isEmpty()) {
matchInfoView.setText("没有找到“" + query + "”");
bodyView.setText(displayedText);
return;
}
currentMatch = 0;
highlightMatches(query);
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
matchInfoView.setText("第 " + (currentMatch + 1) + " / " + matchOffsets.size()
+ " 个");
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
private void updateMeta(String kind, long size, long lastModified) {
if (metaView == null) {
return;
}
StringBuilder sb = new StringBuilder();
sb.append("类型：").append(kind);
if (size >= 0) {
sb.append(" · 大小：").append(formatSize(size));
}
if (lastModified > 0) {
java.text.SimpleDateFormat f = new java.text.SimpleDateFormat(
"yyyy-MM-dd HH:mm:ss", java.util.Locale.getDefault());
sb.append(" · 修改：").append(f.format(new java.util.Date(lastModified)));
}
metaView.setText(sb.toString());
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
