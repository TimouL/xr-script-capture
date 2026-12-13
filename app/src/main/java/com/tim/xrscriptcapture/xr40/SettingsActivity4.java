package com.tim.xrscriptcapture.xr40;

import android.app.Activity;
import android.os.Bundle;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.Switch;
import android.widget.TextView;

/**
 * 设置页（按预览）：总开关/自动上传/仅WiFi/服务地址/抓取范围/命中crash统计。
 * 主/分身各装一份，无「抓主号/抓分身」开关。Miuix 风格为目标，
 * 第一周期沿用原生控件保交付（规范补记，未证实项见 README）。
 */
public class SettingsActivity4 extends Activity {
    private Config cfg;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        cfg = Config.load();
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(48, 48, 48, 48);
        TextView title = new TextView(this);
        title.setText("XR 抓取插件 4.0\n数据源 · 只抓取，不加工");
        title.setTextSize(18);
        root.addView(title);
        root.addView(row("抓取总开关", "关闭后全部不抓", 0));
        root.addView(row("自动上传", "抓到即传 Web 服务", 1));
        root.addView(row("仅 Wi-Fi 上传", "省流量，攒批再传", 2));
        root.addView(edit("Web 服务地址", true));
        root.addView(edit("抓取范围", false));
        TextView dirs = new TextView(this);
        dirs.setText("配置目录 config/ · 数据目录 data/ · 上传队列 queue/（分离存放）");
        root.addView(dirs);
        TextView stat = new TextView(this);
        // 不引用 HookEntry4：它 implements IXposedHookLoadPackage（compileOnly），
        // 插件自身进程无 LSPosed 注入，引用即 NoClassDefFoundError 闪退（alpha2 实证）。
        stat.setText("命中/crash 统计见 Web 面板监测");
        root.addView(stat);
        setContentView(root);
    }

    private Switch row(String t, String d, int idx) {
        Switch s = new Switch(this);
        s.setText(t + "\n" + d);
        s.setChecked(idx == 0 ? cfg.master : idx == 1 ? cfg.autoUpload : cfg.wifiOnly);
        s.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        s.setOnCheckedChangeListener((v, c) -> { if (idx == 0) cfg.master = c; else if (idx == 1) cfg.autoUpload = c; else cfg.wifiOnly = c; cfg.save(); });
        return s;
    }

    private EditText edit(String hint, boolean isServer) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setText(isServer ? cfg.server : cfg.scope);
        e.setOnFocusChangeListener((v, f) -> {
            if (!f) { if (isServer) cfg.server = e.getText().toString(); else cfg.scope = e.getText().toString(); cfg.save(); }
        });
        return e;
    }
}
