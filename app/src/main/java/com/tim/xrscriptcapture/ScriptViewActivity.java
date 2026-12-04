package com.tim.xrscriptcapture;

import android.app.Activity;
import android.graphics.Typeface;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;

/** Shows one captured file in full, monospace, scrollable.
 * v2.0: also shows a text passed in the "text" Intent extra (for index-only
 * records — trigger/xlight/h5 — that have no file), and no longer truncates
 * the display at 512 KB: captured content is shown in full.
 * v2.0.8 (spec §3 P1-3): readFully() 放后台线程，读完再 setText；首屏只
 * 显示前 200KB（或前 2,000 行，先到为准），加“加载全文”按钮；.bin 的
 * hex 展示已限 4,096 字节（HEX_SHOW），保持不动。 */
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

@Override
protected void onCreate(Bundle savedInstanceState) {
super.onCreate(savedInstanceState);
setContentView(R.layout.activity_script_view);

TextView titleView = findViewById(R.id.title);
bodyView = findViewById(R.id.body);
bodyView.setTypeface(Typeface.MONOSPACE);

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
bodyView.setText(text);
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
bodyView.setText("\n"
+ "大小：" + data.length + " 字节，仅展示前 "
+ Math.min(data.length, HEX_SHOW) + " 字节的 hex：\n\n"
+ hexDump(data, HEX_SHOW));
loadFullBtn.setVisibility(View.GONE);
} else {
fullText = decoded;
bodyView.setText(first.text
+ (first.truncated
? "\n\n……（已截断，只显示前 " + first.shownLines + " 行，共 "
+ first.totalLines + " 行）"
: ""));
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
bodyView.setText(fullText);
loadFullBtn.setVisibility(View.GONE);
}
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
