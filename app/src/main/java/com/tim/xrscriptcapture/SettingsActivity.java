package com.tim.xrscriptcapture;

import android.app.Activity;
import android.app.TimePickerDialog;
import android.os.Bundle;
import android.view.KeyEvent;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.TimePicker;
import android.widget.Toast;

/** 设置页（v2.0.7）：从主界面移出来的全部设置——抓取类型（7 类 Hook
 * 勾选 + 预设 + 各类别已抓条数）、定时抓取、容量上限。主界面只留顶栏、
 * 状态卡、筛选栏、列表、底栏。改动立即写文件；Hook 勾选改动需重启
 * 支付宝后生效（主界面右上角 ↻ 按钮一点就重启）。 */
public class SettingsActivity extends Activity {

    /** Hook 开关：7 类勾选框 + 预设按钮；改动写 hooks.json，重启支付宝生效。 */
    private TextView hookTitle;
    private CheckBox[] hookBoxes = new CheckBox[CaptureStore.HOOK_KEYS.length];
    private boolean[] hookEnabled = new boolean[CaptureStore.HOOK_KEYS.length];
    /** 当前各 Hook 类别的已抓条数（onResume 时重算，供勾选框标签用）。 */
    private int[] hookCounts = new int[CaptureStore.HOOK_KEYS.length];
    /** refreshHookUi 里 setChecked 会触发监听，用它防递归保存。 */
    private boolean hookUiUpdating;

    /** 定时抓取设置：开关 + 开始/结束时间，写 capture_settings.json，hook 侧读。 */
    private Switch schedSwitch;
    private Button schedStartBtn;
    private Button schedEndBtn;
    private boolean schedEnabled;
    private int schedStartMin;
    private int schedEndMin;
    /** 容量设置：上限 MB（默认 500）+ 不限制复选。 */
    private EditText capacityInput;
    private Switch unlimitedSwitch;
    private TextView capacityHint;
    private int capacityMb;
    private boolean unlimited;
    /** refreshSchedUi 里 setChecked 会触发监听，用它防递归保存。 */
    private boolean schedUiUpdating;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_settings);

        // 定时抓取：开关默认关（全天抓取）；开时只在窗口内记录。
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
        // 容量设置：上限 MB 输入框 + 不限制开关；不限制开时输入框置灰（值保留）。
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
                Toast.makeText(SettingsActivity.this, unlimited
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

        // Hook 开关：7 类勾选框 + 预设；改动写 hooks.json，重启支付宝生效。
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
    }

    @Override
    protected void onResume() {
        super.onResume();
        hookCounts = CaptureStore.countHookCategories();
        refreshHookUi();
        refreshSchedUi();
    }

    /** Hook 开关 UI：勾选框状态 + “类别（条数）”标签 + 标题里的启用数。 */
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
        Toast.makeText(this, "已保存：改动需重启支付宝后生效",
                Toast.LENGTH_SHORT).show();
    }

    /** 一键预设：一次设好 7 类勾选并保存。 */
    private void applyHookPreset(boolean[] preset, String name) {
        hookEnabled = preset.clone();
        CaptureStore.saveHookSettings(hookEnabled);
        refreshHookUi();
        Toast.makeText(this, "已应用预设“" + name + "”，重启支付宝后生效",
                Toast.LENGTH_SHORT).show();
    }

    /** 定时抓取设置与容量设置：从 capture_settings.json 读当前值。 */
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
            long used = dirTotalBytes(CaptureStore.DIR);
            String capText = unlimited ? "不限制" : capacityMb + "MB";
            capacityHint.setText("已用 " + formatSize(used) + " / 上限 " + capText
                    + (unlimited ? "" : "（超了会停写，清空后恢复）"));
        } finally {
            schedUiUpdating = false;
        }
    }

    /** 目录实际占用（每次现扫，hook 进程新抓的文件也能算进来）。 */
    private static long dirTotalBytes(java.io.File dir) {
        long total = 0;
        if (dir == null) {
            return 0;
        }
        java.io.File[] files = dir.listFiles();
        if (files != null) {
            for (java.io.File f : files) {
                if (f.isFile()) {
                    total += f.length();
                }
            }
        }
        return total;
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
}
