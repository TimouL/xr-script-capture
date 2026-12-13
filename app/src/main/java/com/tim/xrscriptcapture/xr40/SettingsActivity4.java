package com.tim.xrscriptcapture.xr40;

import android.app.Activity;
import android.os.Bundle;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;
import java.io.File;

/**
 * XR 4.0 四件套设置页（v2.0.46 自审修复）：
 * - 删掉从未接通的“抓取范围”死项；queue/data 待上传文件数实时显示。
 * - 保存失败 Toast 反馈并回滚开关；onPause 保存服务地址；地址 trim+校验。
 * - ScrollView + dp 内边距（旧版写死 48px、小屏溢出）。
 * 主/分身各装一份，无「抓主号/抓分身」开关，来源按 user id 自动标记。
 * 不引用 HookEntry4（compileOnly，插件自身进程引用会闪退）。
 */
public class SettingsActivity4 extends Activity {
    private Config cfg;
    private EditText serverEdit;
    private TextView statView;
    private boolean uiUpdating;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        cfg = Config.load();
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(16);
        root.setPadding(pad, pad, pad, pad);
        TextView title = new TextView(this);
        title.setText("XR 4.0 四件套抓取\n数据源 · 只抓取，不加工");
        title.setTextSize(18);
        root.addView(title);
        TextView note = new TextView(this);
        note.setText("抓取须同时满足：本页总开关开、抓取开关页 xr40sealed 点开、"
                + "未手动暂停且在定时窗口内、未超容量上限。");
        note.setTextSize(12);
        root.addView(note);
        root.addView(row("抓取总开关", "关闭后四件套不抓（原 sealed 明文抓取不受影响）", 0));
        root.addView(row("自动上传", "成组后上传 Web 服务（cipher/iv/params/encKey）", 1));
        root.addView(row("仅 Wi-Fi 上传", "非 Wi-Fi 时攒在本地，下次触发再传", 2));
        TextView serverLabel = new TextView(this);
        serverLabel.setText("Web 服务地址（留空=不上传）");
        root.addView(serverLabel);
        serverEdit = new EditText(this);
        serverEdit.setHint("http://192.168.1.10:8000");
        serverEdit.setText(cfg.server);
        serverEdit.setSingleLine(true);
        serverEdit.setOnFocusChangeListener((v, f) -> { if (!f) saveServer(); });
        root.addView(serverEdit);
        TextView dirs = new TextView(this);
        dirs.setText("目录：config/ 设置 · data/ 四件套 · queue/ 待上传批次（分离存放）\n"
                + Paths.base().getAbsolutePath());
        dirs.setTextSize(12);
        root.addView(dirs);
        statView = new TextView(this);
        root.addView(statView);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(root);
        setContentView(scroll);
        refreshStat();
    }

    @Override protected void onResume() {
        super.onResume();
        refreshStat();
    }

    @Override protected void onPause() {
        saveServer();
        super.onPause();
    }

    private void refreshStat() {
        if (statView == null) return;
        int data = countFiles(Paths.dataDir());
        int queue = 0;
        File[] batches = Paths.queueDir().listFiles();
        if (batches != null) {
            for (File batch : batches) {
                if (batch.isDirectory()) queue += countFiles(batch);
                else queue++;
            }
        }
        statView.setText("待上传：data " + data + " 个文件 · queue " + queue
                + " 个文件（上传成功后自动删除）");
    }

    private static int countFiles(File dir) {
        File[] fs = dir == null ? null : dir.listFiles(
                (d, n) -> (n.endsWith(".bin") || n.endsWith(".txt")) && !n.contains(".tmp"));
        return fs == null ? 0 : fs.length;
    }

    private Switch row(String t, String d, int idx) {
        Switch s = new Switch(this);
        s.setText(t + "\n" + d);
        s.setChecked(idx == 0 ? cfg.master : idx == 1 ? cfg.autoUpload : cfg.wifiOnly);
        s.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        s.setOnCheckedChangeListener((v, c) -> {
            if (uiUpdating) return;
            boolean old = idx == 0 ? cfg.master : idx == 1 ? cfg.autoUpload : cfg.wifiOnly;
            if (idx == 0) cfg.master = c; else if (idx == 1) cfg.autoUpload = c; else cfg.wifiOnly = c;
            if (!cfg.save()) {
                if (idx == 0) cfg.master = old; else if (idx == 1) cfg.autoUpload = old; else cfg.wifiOnly = old;
                uiUpdating = true;
                s.setChecked(old);
                uiUpdating = false;
                Toast.makeText(this, "保存失败，设置未生效", Toast.LENGTH_SHORT).show();
            }
        });
        return s;
    }

    private void saveServer() {
        if (serverEdit == null || cfg == null) return;
        String v = serverEdit.getText().toString().trim();
        if (!v.isEmpty() && !v.startsWith("http://") && !v.startsWith("https://")) {
            Toast.makeText(this, "服务地址须以 http:// 或 https:// 开头，未保存",
                    Toast.LENGTH_SHORT).show();
            return;
        }
        if (v.equals(cfg.server)) return;
        String old = cfg.server;
        cfg.server = v;
        if (!cfg.save()) {
            cfg.server = old;
            Toast.makeText(this, "保存失败，服务地址未生效", Toast.LENGTH_SHORT).show();
        } else {
            Toast.makeText(this, v.isEmpty() ? "已保存：不上传" : "已保存服务地址",
                    Toast.LENGTH_SHORT).show();
        }
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
