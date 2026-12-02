package com.tim.xrscriptcapture;

import android.app.Activity;
import android.graphics.Typeface;
import android.os.Bundle;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;

/** Shows one captured file in full, monospace, scrollable.
 * v2.0: also shows a text passed in the "text" Intent extra (for index-only
 * records — trigger/xlight/h5 — that have no file), and no longer truncates
 * the display at 512 KB: captured content is shown in full. */
public class ScriptViewActivity extends Activity {

private static final int HEX_SHOW = 4096;

@Override
protected void onCreate(Bundle savedInstanceState) {
super.onCreate(savedInstanceState);
setContentView(R.layout.activity_script_view);

TextView titleView = findViewById(R.id.title);
TextView bodyView = findViewById(R.id.body);
bodyView.setTypeface(Typeface.MONOSPACE);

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
try {
byte[] data = readFully(f);
if (path.endsWith(".bin")) {
bodyView.setText("\n"
+ "大小：" + data.length + " 字节，仅展示前 "
+ Math.min(data.length, HEX_SHOW) + " 字节的 hex：\n\n"
+ hexDump(data, HEX_SHOW));
} else {
bodyView.setText(new String(data, StandardCharsets.UTF_8));
}
} catch (Exception e) {
bodyView.setText("读取失败：" + e);
}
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
