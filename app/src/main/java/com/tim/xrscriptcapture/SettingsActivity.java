package com.tim.xrscriptcapture;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.TimePickerDialog;
import android.content.Context;
import android.content.Intent;
import android.graphics.Typeface;
import android.os.Bundle;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.KeyEvent;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.TimePicker;
import android.widget.Toast;

import com.tim.xrscriptcapture.xr40.Config;
import com.tim.xrscriptcapture.xr40.Paths;
import com.tim.xrscriptcapture.xr40.TaskTrigger;
import com.tim.xrscriptcapture.xr40.TriggerLog;
import com.tim.xrscriptcapture.xr40.Uploader;

/** 设置页（v2.0.8）：Hook 配置成分层配置页——大类分组（平铺，不是卡片）
 * 下面展开 hook 点，每点一行开关 +
 * hook 名（等宽字体）+ 分级徽章 + 用途说明；顶部 3 个预设（全部开启 /
 * 只抓脚本 / 全部关闭）+ 汇总行“已开启 X / HOOK_POINT_KEYS.length 个 hook 点”。卡片与行由
 * CaptureStore.HOOK_POINT_* 表驱动；开关改动实时保存到 hooks.json
 *（点级读写），重启支付宝后生效。其余设置：定时抓取、容量上限、
 * 自动上传（§6.5：开关 + 仓库名 + Token + 测试连接 + 上次上传状态）。
 * P1-4：类别条数（countHookPoints）在后台线程算，index.jsonl 的 mtime
 * 未变时用缓存；P0-3：目录占用只在 onResume 时算一次。 */
public class SettingsActivity extends Activity {

    /** 大类 key → 中文名；HOOK_POINT_CATEGORIES 里的大类共 8 个。 */
    private static final String[] CATEGORY_KEYS = {
            "script", "rpc", "mtop", "xlight", "http", "h5", "trigger", "mini"};
    private static final String[] CATEGORY_NAMES = {
            "脚本", "RPC", "Mtop", "xlight", "厂商 HTTP", "H5", "触发", "小程序"};
    /** 只抓脚本预设开的点：sealed（密封明文/预取）+ xr40sealed（四件套，
     * 含 cipher/iv/params/aead_key）。qj3 已证无效下线，不再含。文案须明说含四件套。 */
    private static final String[] SCRIPT_ONLY_KEYS = {"sealed", "xr40sealed"};
    /** 自动上传仓库名默认值（§6.5；用户可改，不写死在上传逻辑里）。 */
    private static final String DEFAULT_UPLOAD_REPO = "TimouL/xr-reverse-research";

    private static final int TIER_CORE = 1;
    private static final int TIER_COMMON = 2;
    // Tier 3（备用）无常量：HOOK_POINT_TIERS 里除 1/2 外一律按备用处理。

    /** Hook 点开关，长度与顺序与 CaptureStore.HOOK_POINT_KEYS 一致。 */
    private boolean[] pointEnabled = new boolean[0];
    /** 各 hook 点的已抓条数（countHookPoints 口径：点的 hook 字段等于该点
     * hook 名的记入该点），后台线程算，mtime 未变时用缓存。 */
    private int[] pointCounts = new int[0];
    private long lastIndexMtime = -2; // -2 = 从未算过
    private boolean pointCountsLoaded;
    private final Object countLock = new Object();
    /** 后台读回来的设置只在用户没有新改动时才应用（防覆盖刚点的开关）。 */
    private int hookEditSeq;
    private Switch[] pointSwitches = new Switch[0];
    private TextView[] pointDescViews = new TextView[0];
    private TextView[] categoryCountViews = new TextView[0];
    private TextView[] categoryArrowViews = new TextView[0];
    private LinearLayout[] categoryPointLists = new LinearLayout[0];
    private boolean[] categoryExpanded = new boolean[0];
    private int[] categoryOfPoint = new int[0];
    /** 点所属的卡片序号（buildHookCards 里由首次出现顺序算好）。 */
    private int[] categoryCardOfPoint = new int[0];
    private TextView hookSummary;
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
    private android.widget.ProgressBar capacityBar;
    private int capacityMb;
    private boolean unlimited;
    /** refreshSchedUi 里 setChecked 会触发监听，用它防递归保存。 */
    private boolean schedUiUpdating;
    /** 目录占用缓存：只在 onResume 时算一次，不在每次设置改动时重算（P0-3）。 */
    private long cachedDirBytes;

    /** 自动上传配置（§6.5）：开关 + 仓库名 + Token + 测试连接 + 上次状态。 */
    private Switch uploadSwitch;
    private EditText uploadRepoInput;
    private EditText uploadTokenInput;
    private TextView uploadTestBtn;
    private TextView uploadTestResult;
    private TextView uploadLast;
    private boolean uploadUiUpdating;
    /** 代理设置（v2.0.10）：开关 + 地址，写 upload_settings.json；测试连接自动走代理。 */
    private Switch proxySwitch;
    private EditText proxyAddressInput;

    /** v2.0.18：目录维护（重新扫描）+ 应用更新区。 */
    private TextView rescanResult;
    private TextView updateCurrent;
    private TextView updateLatest;
    private TextView updateHasNew;
    private TextView updatePublished;
    private Switch updateLaunchSwitch;
    private TextView updateStatus;
    private TextView updateNotes;
    private Button updateOpenBtn;
    private String latestReleaseUrl;
    /** v2.0.24：最新版 Release 里 APK 资产的直链（查更新时取到）；为空表示该
     * Release 没挂 APK，更新按钮回落到打开 Release 页。 */
    private String latestApkUrl = "";
    private boolean updateDownloading;
    /** v2.0.31：安装结果广播接收器（终态回写状态行）。 */
    private android.content.BroadcastReceiver installResultReceiver;

    /** XR 4.0 四件套设置（v2.0.47 并入本页卡片，原单独 SettingsActivity4 页已删）：
     * 总开关/自动上传/仅 Wi-Fi/服务地址/待上传数，读写 xr40 Config 不变。
     * 两层开关：本卡总开关是 4.0 总闸，「抓取开关」卡里的 xr40sealed 是名册点开关，
     * 两者都开才抓（hook 侧守门不变）。 */
    private Config xr40Cfg;
    private Switch xr40MasterSwitch;
    private Switch xr40AutoUploadSwitch;
    private Switch xr40WifiSwitch;
    private Switch xr40AutoTriggerSwitch;
    private EditText xr40ServerInput;
    private TextView xr40Stat;
    /** refreshXr40Ui 里 setChecked 会触发监听，用它防递归保存。 */
    private boolean xr40UiUpdating;
    /** 待上传文件数（后台算，-1=未算完）；卡头摘要与卡内行共用。 */
    private int xr40PendingFiles = -1;

    /** 设置页分块卡片（2026-12-10）：6 张卡，顺序 抓取开关/时间与容量/GitHub 同步/
     * 目录维护/XR 4.0 四件套/应用更新；默认只展开抓取开关，其余收起。
     * XR 4.0 卡在速跳片里不单列（chipIds 对应位为 0）。 */
    private android.widget.ScrollView settingsScroll;
    private android.view.View[] settingCardBodies = new android.view.View[0];
    private TextView[] settingCardSummaries = new TextView[0];
    private TextView[] settingCardChevrons = new TextView[0];
    private TextView[] settingCardChips = new TextView[0];
    private boolean[] settingCardExpanded = new boolean[0];

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_settings);
        setupSettingCards();
        setupXr40Settings();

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
        capacityBar = findViewById(R.id.capacity_bar);
        unlimitedSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                if (schedUiUpdating) {
                    return;
                }
                unlimited = isChecked;
                boolean ok = writeSchedSettings();
                refreshSchedUi();
                if (!ok) return;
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
        cachedDirBytes = -1;
        refreshDirBytesAsync();
        refreshSchedUi();

        // Hook 配置页：大类卡片 + 点行（总数 HOOK_POINT_KEYS.length），由 HOOK_POINT_* 表驱动。
        hookSummary = findViewById(R.id.hook_summary);
        pointEnabled = CaptureStore.readHookPointSettings();
        buildHookCards();
        // 预览稿：顶栏返回 ‹ 回主页。
        findViewById(R.id.btn_back).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });
        findViewById(R.id.preset_all).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                boolean[] preset = new boolean[CaptureStore.HOOK_POINT_KEYS.length];
                java.util.Arrays.fill(preset, true);
                // 完善项9：“全部开启”不含已证无效下线点（qj3/强制冷 miss）；
                // 未证实点（pw0/mtop/ii3/m_ok）是用户显式全开，包含在内。
                for (int i = 0; i < preset.length; i++) {
                    if (CaptureStore.isRetiredHookPoint(CaptureStore.HOOK_POINT_KEYS[i])) {
                        preset[i] = false;
                    }
                }
                applyHookPreset(preset, "全部开启（不含已下线点）");
            }
        });
        findViewById(R.id.preset_script).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                boolean[] preset = new boolean[CaptureStore.HOOK_POINT_KEYS.length];
                for (String key : SCRIPT_ONLY_KEYS) {
                    int idx = indexOfPointKey(key);
                    if (idx >= 0) {
                        preset[idx] = true;
                    }
                }
                applyHookPreset(preset, "只抓脚本（含四件套）");
            }
        });
        findViewById(R.id.preset_none).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                applyHookPreset(
                        new boolean[CaptureStore.HOOK_POINT_KEYS.length], "全部关闭");
            }
        });
        refreshHookUi();

        // 自动上传配置（§6.5）：开关默认关；仓库名默认 TimouL/xr-reverse-research；
        // Token 密码式掩码输入（XML 里 inputType=textPassword，退出重进仍掩码）。
        uploadSwitch = findViewById(R.id.upload_switch);
        uploadRepoInput = findViewById(R.id.upload_repo);
        uploadTokenInput = findViewById(R.id.upload_token);
        uploadTestBtn = findViewById(R.id.upload_test);
        uploadTestResult = findViewById(R.id.upload_test_result);
        uploadLast = findViewById(R.id.upload_last);
        proxySwitch = findViewById(R.id.proxy_switch);
        proxyAddressInput = findViewById(R.id.proxy_address);
        uploadUiUpdating = true;
        try {
            setSwitchGreen(uploadSwitch);
            uploadSwitch.setChecked(RepoUploader.isUploadEnabled());
            String repo = RepoUploader.getRepo();
            uploadRepoInput.setText(repo == null || repo.trim().isEmpty()
                    ? DEFAULT_UPLOAD_REPO : repo.trim());
            String token = RepoUploader.getToken();
            if (token != null) {
                uploadTokenInput.setText(token);
            }
            // 代理设置（v2.0.10）：开关默认关；地址默认 127.0.0.1:7890；
            // 开关关时地址框置灰不可点、原值保留。
            setSwitchGreen(proxySwitch);
            proxySwitch.setChecked(RepoUploader.isProxyEnabled());
            String proxyAddr = RepoUploader.getProxyAddress();
            proxyAddressInput.setText(proxyAddr == null || proxyAddr.trim().isEmpty()
                    ? RepoUploader.DEFAULT_PROXY_ADDRESS : proxyAddr.trim());
            proxyAddressInput.setEnabled(RepoUploader.isProxyEnabled());
        } finally {
            uploadUiUpdating = false;
        }
        uploadSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                if (uploadUiUpdating) {
                    return;
                }
                if (!RepoUploader.setUploadEnabled(isChecked)) {
                    Toast.makeText(SettingsActivity.this, "保存失败，自动上传开关未生效",
                            Toast.LENGTH_SHORT).show();
                    return;
                }
                Toast.makeText(SettingsActivity.this, isChecked
                        ? "已开启自动上传：有新 bin 时上传到仓库"
                        : "已关闭自动上传", Toast.LENGTH_SHORT).show();
            }
        });
        proxySwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                if (uploadUiUpdating) {
                    return;
                }
                if (!RepoUploader.setProxyEnabled(isChecked)) {
                    Toast.makeText(SettingsActivity.this, "保存失败，代理开关未生效",
                            Toast.LENGTH_SHORT).show();
                    return;
                }
                proxyAddressInput.setEnabled(isChecked);
                Toast.makeText(SettingsActivity.this, isChecked
                        ? "已开启代理：GitHub 上传与测试走代理地址"
                        : "已关闭代理：GitHub 上传与测试直连", Toast.LENGTH_SHORT).show();
            }
        });
        View.OnFocusChangeListener uploadSaveOnBlur = new View.OnFocusChangeListener() {
            @Override
            public void onFocusChange(View v, boolean hasFocus) {
                if (!hasFocus) {
                    saveUploadInputs();
                }
            }
        };
        uploadRepoInput.setOnFocusChangeListener(uploadSaveOnBlur);
        uploadTokenInput.setOnFocusChangeListener(uploadSaveOnBlur);
        proxyAddressInput.setOnFocusChangeListener(uploadSaveOnBlur);
        TextView.OnEditorActionListener uploadSaveOnDone =
                new TextView.OnEditorActionListener() {
                    @Override
                    public boolean onEditorAction(TextView v, int actionId, KeyEvent event) {
                        if (actionId == EditorInfo.IME_ACTION_DONE
                                || actionId == EditorInfo.IME_ACTION_GO) {
                            saveUploadInputs();
                            return true;
                        }
                        return false;
                    }
                };
        uploadRepoInput.setOnEditorActionListener(uploadSaveOnDone);
        uploadTokenInput.setOnEditorActionListener(uploadSaveOnDone);
        proxyAddressInput.setOnEditorActionListener(uploadSaveOnDone);
        uploadTestBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                testUploadConnection();
            }
        });
        refreshUploadLast();

        // v2.0.18：目录维护——手动对账（数据库索引 vs 抓取目录）。
        rescanResult = findViewById(R.id.rescan_result);
        findViewById(R.id.btn_rescan).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                rescanResult.setText("正在扫描…");
                new Thread(new Runnable() {
                    @Override
                    public void run() {
                        final String result = CaptureIndexDb.getInstance(SettingsActivity.this)
                                .rescanDirectory(CaptureStore.DIR);
                        runOnUiThread(new Runnable() {
                            @Override
                            public void run() {
                                if (result == null) {
                                    rescanResult.setText("扫描失败：目录不可用");
                                } else {
                                    rescanResult.setText("已对账：新增 " + result.split("/")[0]
                                            + " 条，清理 " + result.split("/")[1] + " 条");
                                }
                            }
                        });
                    }
                }, "XRScriptCapture-rescan").start();
            }
        });

        // v2.0.18：应用更新——当前版本 / 已知最新版 / 启动检查开关 / 手动重查。
        updateCurrent = findViewById(R.id.update_current);
        updateLatest = findViewById(R.id.update_latest);
        updateHasNew = findViewById(R.id.update_has_new);
        updatePublished = findViewById(R.id.update_published);
        updateLaunchSwitch = findViewById(R.id.update_launch_switch);
        updateStatus = findViewById(R.id.update_status);
        updateNotes = findViewById(R.id.update_notes);
        updateOpenBtn = findViewById(R.id.btn_update_open);
        updateCurrent.setText("当前版本：v" + BuildConfig.VERSION_NAME);
        setSwitchGreen(updateLaunchSwitch);
        refreshUpdateUi();
        updateLaunchSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                AppUpdateChecker.setCheckOnLaunchEnabled(SettingsActivity.this, isChecked);
                Toast.makeText(SettingsActivity.this, isChecked
                        ? "已开启：启动时检查更新" : "已关闭：启动时不检查更新",
                        Toast.LENGTH_SHORT).show();
            }
        });
        findViewById(R.id.btn_update_check).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                checkUpdateInSettings();
            }
        });
        updateOpenBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                // v2.0.24：有 APK 直链就应用内下载并安装；没直链回落到打开 Release 页。
                downloadAndInstallUpdate();
            }
        });
        // v2.0.31：注册安装终态接收器——把 updateStatus 刷成终态。
        registerInstallResultReceiver();
        refreshSettingCardSummaries();
    }

    /** 设置页分块卡片（2026-12-10）：卡头点一下展开/收起；速跳片点一下展开那张卡并
     * 滚到它。默认只展开抓取开关。 */
    private void setupSettingCards() {
        settingsScroll = findViewById(R.id.settings_scroll);
        int[] headIds = {R.id.card_hooks_head, R.id.card_time_head, R.id.card_github_head,
                R.id.card_dir_head, R.id.card_xr40_head, R.id.card_update_head};
        int[] bodyIds = {R.id.card_hooks_body, R.id.card_time_body, R.id.card_github_body,
                R.id.card_dir_body, R.id.card_xr40_body, R.id.card_update_body};
        int[] summaryIds = {R.id.card_hooks_summary, R.id.card_time_summary,
                R.id.card_github_summary, R.id.card_dir_summary, R.id.card_xr40_summary,
                R.id.card_update_summary};
        int[] chevronIds = {R.id.card_hooks_chevron, R.id.card_time_chevron,
                R.id.card_github_chevron, R.id.card_dir_chevron, R.id.card_xr40_chevron,
                R.id.card_update_chevron};
        // XR 4.0 卡没有速跳 chip（v2.0.47 去掉单独入口），对应位填 0。
        int[] chipIds = {R.id.chip_jump_hooks, R.id.chip_jump_time, R.id.chip_jump_github,
                R.id.chip_jump_dir, 0, R.id.chip_jump_update};
        settingCardBodies = new android.view.View[headIds.length];
        settingCardSummaries = new TextView[headIds.length];
        settingCardChevrons = new TextView[headIds.length];
        settingCardChips = new TextView[headIds.length];
        settingCardExpanded = new boolean[headIds.length];
        settingCardExpanded[0] = true;
        for (int i = 0; i < headIds.length; i++) {
            final int idx = i;
            settingCardBodies[i] = findViewById(bodyIds[i]);
            settingCardSummaries[i] = findViewById(summaryIds[i]);
            settingCardChevrons[i] = findViewById(chevronIds[i]);
            settingCardChips[i] = chipIds[i] == 0 ? null : findViewById(chipIds[i]);
            android.view.View head = findViewById(headIds[i]);
            if (head != null) {
                head.setOnClickListener(new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        setSettingCardExpanded(idx, !settingCardExpanded[idx]);
                    }
                });
            }
            if (settingCardChips[i] != null) {
                settingCardChips[i].setOnClickListener(new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        jumpToSettingCard(idx);
                    }
                });
            }
            setSettingCardExpanded(i, settingCardExpanded[i]);
        }
    }

    private void setSettingCardExpanded(int idx, boolean expanded) {
        if (idx < 0 || idx >= settingCardExpanded.length) {
            return;
        }
        settingCardExpanded[idx] = expanded;
        if (settingCardBodies[idx] != null) {
            settingCardBodies[idx].setVisibility(
                    expanded ? View.VISIBLE : View.GONE);
        }
        if (settingCardChevrons[idx] != null) {
            settingCardChevrons[idx].setText(expanded ? "⌄" : "›");
        }
        if (settingCardChips[idx] != null) {
            settingCardChips[idx].setBackgroundResource(expanded
                    ? R.drawable.chip_selected_bg : R.drawable.chip_grey_bg);
        }
    }

    /** 速跳片：展开那张卡，滚到它顶上。 */
    private void jumpToSettingCard(final int idx) {
        if (idx < 0 || idx >= settingCardExpanded.length) {
            return;
        }
        setSettingCardExpanded(idx, true);
        if (settingsScroll == null) {
            return;
        }
        final int[] cardIds = {R.id.card_hooks, R.id.card_time, R.id.card_github,
                R.id.card_dir, R.id.card_xr40, R.id.card_update};
        final android.view.View card = findViewById(cardIds[idx]);
        if (card == null) {
            return;
        }
        settingsScroll.post(new Runnable() {
            @Override
            public void run() {
                settingsScroll.smoothScrollTo(0, card.getTop());
            }
        });
    }

    /** 卡头一行状态摘要：收起时看它就够了。读现有控件的文字/状态，不另存。 */
    private void refreshSettingCardSummaries() {
        if (settingCardSummaries.length == 0) {
            return;
        }
        if (hookSummary != null && settingCardSummaries[0] != null) {
            settingCardSummaries[0].setText(hookSummary.getText());
        }
        if (settingCardSummaries[1] != null) {
            String cap = unlimited ? "不限制" : capacityMb + "MB";
            settingCardSummaries[1].setText(
                    (schedEnabled ? "定时抓取开" : "定时抓取关") + " · 上限 " + cap);
        }
        if (settingCardSummaries[2] != null && uploadLast != null) {
            String last = String.valueOf(uploadLast.getText()).replace("上次上传：", "");
            settingCardSummaries[2].setText(
                    (uploadSwitch != null && uploadSwitch.isChecked() ? "自动上传开" : "自动上传关")
                            + " · 上次上传：" + last);
        }
        if (settingCardSummaries[3] != null) {
            settingCardSummaries[3].setText("重新扫描目录");
        }
        if (settingCardSummaries.length > 4 && settingCardSummaries[4] != null
                && xr40Cfg != null) {
            settingCardSummaries[4].setText(
                    (xr40Cfg.master ? "总开关开" : "总开关关")
                            + " · " + (xr40Cfg.autoUpload ? "自动上传开" : "自动上传关")
                            + " · 待上传 " + (xr40PendingFiles < 0
                                    ? "—" : xr40PendingFiles + " 个文件"));
        }
        if (settingCardSummaries.length > 5 && settingCardSummaries[5] != null) {
            String latest = AppUpdateChecker.getLastKnownLatest(this);
            settingCardSummaries[5].setText("当前 v" + BuildConfig.VERSION_NAME
                    + " · 最新" + (latest == null || latest.isEmpty() ? "未检查" : " v" + latest));
        }
    }

    /** XR 4.0 四件套卡（v2.0.47）：逻辑原样搬自已删的 SettingsActivity4——
     * Config 读写不变，保存失败 Toast 并回滚开关，服务地址 trim+格式校验、
     * 失焦/onPause 保存。主/分身各装一份，无「抓主号/抓分身」开关，
     * 来源按 user id 自动标记。不引用 HookEntry4（compileOnly）。 */
    private void setupXr40Settings() {
        xr40Cfg = Config.load();
        xr40MasterSwitch = findViewById(R.id.xr40_master_switch);
        xr40AutoUploadSwitch = findViewById(R.id.xr40_auto_upload_switch);
        xr40WifiSwitch = findViewById(R.id.xr40_wifi_switch);
        xr40AutoTriggerSwitch = findViewById(R.id.xr40_auto_trigger_switch);
        xr40ServerInput = findViewById(R.id.xr40_server_input);
        xr40Stat = findViewById(R.id.xr40_stat);
        TextView dirs = findViewById(R.id.xr40_dirs);
        if (dirs != null) {
            dirs.setText("目录：config/ 设置 · data/ 四件套 · queue/ 待上传批次（分离存放）\n"
                    + Paths.base().getAbsolutePath());
        }
        xr40UiUpdating = true;
        xr40MasterSwitch.setChecked(xr40Cfg.master);
        xr40AutoUploadSwitch.setChecked(xr40Cfg.autoUpload);
        xr40WifiSwitch.setChecked(xr40Cfg.wifiOnly);
        if (xr40AutoTriggerSwitch != null) {
            xr40AutoTriggerSwitch.setChecked(xr40Cfg.autoTriggerAfterHandshake);
        }
        xr40ServerInput.setText(xr40Cfg.server);
        xr40UiUpdating = false;
        xr40MasterSwitch.setOnCheckedChangeListener(
                new CompoundButton.OnCheckedChangeListener() {
                    @Override
                    public void onCheckedChanged(CompoundButton b, boolean c) {
                        onXr40SwitchChanged(0, c);
                    }
                });
        xr40AutoUploadSwitch.setOnCheckedChangeListener(
                new CompoundButton.OnCheckedChangeListener() {
                    @Override
                    public void onCheckedChanged(CompoundButton b, boolean c) {
                        onXr40SwitchChanged(1, c);
                    }
                });
        xr40WifiSwitch.setOnCheckedChangeListener(
                new CompoundButton.OnCheckedChangeListener() {
                    @Override
                    public void onCheckedChanged(CompoundButton b, boolean c) {
                        onXr40SwitchChanged(2, c);
                    }
                });
        if (xr40AutoTriggerSwitch != null) {
            xr40AutoTriggerSwitch.setOnCheckedChangeListener(
                    new CompoundButton.OnCheckedChangeListener() {
                        @Override
                        public void onCheckedChanged(CompoundButton b, boolean c) {
                            onXr40SwitchChanged(3, c);
                        }
                    });
        }
        setupXr40TriggerButtons();
        xr40ServerInput.setOnFocusChangeListener(new View.OnFocusChangeListener() {
            @Override
            public void onFocusChange(View v, boolean hasFocus) {
                if (!hasFocus) {
                    saveXr40Server();
                }
            }
        });
        xr40ServerInput.setOnEditorActionListener(new TextView.OnEditorActionListener() {
            @Override
            public boolean onEditorAction(TextView v, int actionId, KeyEvent event) {
                if (actionId == EditorInfo.IME_ACTION_DONE
                        || actionId == EditorInfo.IME_ACTION_GO) {
                    saveXr40Server();
                    return true;
                }
                return false;
            }
        });
        final android.widget.Button uploadNow = findViewById(R.id.xr40_upload_now);
        if (uploadNow != null) {
            uploadNow.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    saveXr40Server();
                    uploadNow.setEnabled(false);
                    uploadNow.setText("上传中…");
                    Uploader.uploadNow(SettingsActivity.this, new Uploader.Callback() {
                        @Override
                        public void onDone(final String msg) {
                            runOnUiThread(new Runnable() {
                                @Override
                                public void run() {
                                    uploadNow.setEnabled(true);
                                    uploadNow.setText("立即上传待上传文件");
                                    Toast.makeText(SettingsActivity.this, msg,
                                            Toast.LENGTH_LONG).show();
                                    refreshXr40StatAsync();
                                }
                            });
                        }
                    });
                }
            });
        }
        refreshXr40StatAsync();
    }

    /** 任务触发（v2.0.57）：读 XRadiant.db tasks 表列任务，
     *  多选或全部发强制执行广播（isForce=true）。读库在后台线程。 */
    private void setupXr40TriggerButtons() {
        refreshXr40TriggerStatAsync();
        Button select = findViewById(R.id.xr40_trigger_select);
        if (select != null) {
            select.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { showXr40TaskPicker(); }
            });
        }
        Button all = findViewById(R.id.xr40_trigger_all);
        if (all != null) {
            all.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    new Thread(new Runnable() {
                        @Override public void run() {
                            final java.util.List<TaskTrigger.Task> tasks =
                                    TaskTrigger.loadTasks(SettingsActivity.this);
                            runOnUiThread(new Runnable() {
                                @Override public void run() {
                                    if (tasks.isEmpty()) {
                                        Toast.makeText(SettingsActivity.this,
                                                "读不到 XR 任务表（XRadiant.db 不存在或为空）",
                                                Toast.LENGTH_LONG).show();
                                        return;
                                    }
                                    int n = TaskTrigger.sendForce(
                                            SettingsActivity.this,
                                            TaskTrigger.allIds(tasks));
                                    Toast.makeText(SettingsActivity.this,
                                            "已强制触发全部 " + n + " 个任务（入队结果看 XR 日志）",
                                            Toast.LENGTH_LONG).show();
                                }
                            });
                        }
                    }, "XRScriptCapture-xr40-trigger").start();
                }
            });
        }
    }

    /** 今日自动/手动触发次数（解析 XR runtime.log，见 TaskTrigger.todayStats）。 */
    private void refreshXr40TriggerStatAsync() {
        final TextView tv = findViewById(R.id.xr40_trigger_stat);
        if (tv == null) return;
        new Thread(new Runnable() {
            @Override public void run() {
                final TaskTrigger.TodayStats st = TaskTrigger.todayStats();
                final TriggerLog.Today self = TriggerLog.today();
                runOnUiThread(new Runnable() {
                    @Override public void run() {
                        if (isFinishing()) return;
                        // 完善项11：手动以插件自记为准，日志手动含插件触发，
                        // 差值=web 面板等外部触发；自动轮次插件看不到仍靠日志。
                        int external = Math.max(0, st.manualCount
                                - self.manualCount - self.handshakeAutoCount);
                        int manual = self.manualCount + external;
                        tv.setText("今日触发：自动 " + st.autoRounds
                                + " 轮 · 手动 " + manual + " 次（插件自记 "
                                + self.manualCount + " · 面板等 " + external
                                + (self.handshakeAutoCount > 0
                                        ? " · 握手自动 " + self.handshakeAutoCount : "")
                                + "）"
                                + (st.logFound ? "" : "（读不到 XR 日志，自动/面板数缺）"));
                    }
                });
            }
        }, "XRScriptCapture-xr40-trigger-stat").start();
    }

    private void showXr40TaskPicker() {
        new Thread(new Runnable() {
            @Override public void run() {
                final java.util.List<TaskTrigger.Task> tasks =
                        TaskTrigger.loadTasks(SettingsActivity.this);
                final TaskTrigger.TodayStats stats = TaskTrigger.todayStats();
                final TriggerLog.Today selfLog = TriggerLog.today();
                runOnUiThread(new Runnable() {
                    @Override public void run() {
                        if (isFinishing()) return;
                        if (tasks.isEmpty()) {
                            Toast.makeText(SettingsActivity.this,
                                    "读不到 XR 任务表（XRadiant.db 不存在或为空）",
                                    Toast.LENGTH_LONG).show();
                            return;
                        }
                        CharSequence[] labels = new CharSequence[tasks.size()];
                        final boolean[] checked = new boolean[tasks.size()];
                        for (int i = 0; i < tasks.size(); i++) {
                            TaskTrigger.Task t = tasks.get(i);
                            int auto = stats.autoFor(t.menuId);
                            Integer selfN = selfLog.manualById.get(t.id);
                            int manual = Math.max(stats.manualFor(t.name),
                                    selfN == null ? 0 : selfN);
                            labels[i] = t.name + "（" + t.id + "）· 今日自动 "
                                    + auto + " · 手动 " + manual;
                        }
                        new AlertDialog.Builder(SettingsActivity.this)
                                .setTitle("选择任务强制触发（共 " + tasks.size()
                                        + " 个）\n今日自动 " + stats.autoRounds
                                        + " 轮 · 手动 " + stats.manualCount + " 次")
                                .setMultiChoiceItems(labels, checked,
                                        new android.content.DialogInterface
                                                .OnMultiChoiceClickListener() {
                                            @Override
                                            public void onClick(
                                                    android.content.DialogInterface d,
                                                    int which, boolean isChecked) {
                                                checked[which] = isChecked;
                                            }
                                        })
                                .setPositiveButton("强制触发所选",
                                        new android.content.DialogInterface.OnClickListener() {
                                            @Override
                                            public void onClick(
                                                    android.content.DialogInterface d, int w) {
                                                java.util.List<Long> sel =
                                                        new java.util.ArrayList<>();
                                                for (int i = 0; i < tasks.size(); i++) {
                                                    if (checked[i]) sel.add(tasks.get(i).id);
                                                }
                                                if (sel.isEmpty()) {
                                                    Toast.makeText(SettingsActivity.this,
                                                            "未选择任务", Toast.LENGTH_SHORT).show();
                                                    return;
                                                }
                                                long[] ids = new long[sel.size()];
                                                for (int i = 0; i < sel.size(); i++) {
                                                    ids[i] = sel.get(i);
                                                }
                                                int n = TaskTrigger.sendForce(
                                                        SettingsActivity.this, ids);
                                                Toast.makeText(SettingsActivity.this,
                                                        "已强制触发所选 " + n
                                                                + " 个任务（入队结果看 XR 日志）",
                                                        Toast.LENGTH_LONG).show();
                                            }
                                        })
                                .setNegativeButton("取消", null)
                                .show();
                    }
                });
            }
        }, "XRScriptCapture-xr40-picker").start();
    }

    private void onXr40SwitchChanged(int idx, boolean checked) {
        if (xr40UiUpdating || xr40Cfg == null) {
            return;
        }
        boolean old = idx == 0 ? xr40Cfg.master
                : idx == 1 ? xr40Cfg.autoUpload
                : idx == 2 ? xr40Cfg.wifiOnly : xr40Cfg.autoTriggerAfterHandshake;
        if (idx == 0) {
            xr40Cfg.master = checked;
        } else if (idx == 1) {
            xr40Cfg.autoUpload = checked;
        } else if (idx == 2) {
            xr40Cfg.wifiOnly = checked;
        } else {
            xr40Cfg.autoTriggerAfterHandshake = checked;
        }
        if (!xr40Cfg.save()) {
            if (idx == 0) {
                xr40Cfg.master = old;
            } else if (idx == 1) {
                xr40Cfg.autoUpload = old;
            } else if (idx == 2) {
                xr40Cfg.wifiOnly = old;
            } else {
                xr40Cfg.autoTriggerAfterHandshake = old;
            }
            xr40UiUpdating = true;
            (idx == 0 ? xr40MasterSwitch
                    : idx == 1 ? xr40AutoUploadSwitch
                    : idx == 2 ? xr40WifiSwitch : xr40AutoTriggerSwitch).setChecked(old);
            xr40UiUpdating = false;
            Toast.makeText(this, "保存失败，设置未生效", Toast.LENGTH_SHORT).show();
        }
        refreshSettingCardSummaries();
    }

    private void saveXr40Server() {
        if (xr40ServerInput == null || xr40Cfg == null) {
            return;
        }
        String v = xr40ServerInput.getText().toString().trim();
        if (!v.isEmpty() && !v.startsWith("http://") && !v.startsWith("https://")) {
            Toast.makeText(this, "服务地址须以 http:// 或 https:// 开头，未保存",
                    Toast.LENGTH_SHORT).show();
            return;
        }
        if (v.equals(xr40Cfg.server)) {
            return;
        }
        String old = xr40Cfg.server;
        xr40Cfg.server = v;
        if (!xr40Cfg.save()) {
            xr40Cfg.server = old;
            Toast.makeText(this, "保存失败，服务地址未生效", Toast.LENGTH_SHORT).show();
        } else {
            Toast.makeText(this, v.isEmpty() ? "已保存：不上传" : "已保存服务地址",
                    Toast.LENGTH_SHORT).show();
        }
    }

    /** 待上传数：data + queue 文件数，后台线程算（目录大时不卡设置页）。 */
    private void refreshXr40StatAsync() {
        if (xr40Stat == null) {
            return;
        }
        new Thread(new Runnable() {
            @Override
            public void run() {
                final int data = countXr40Files(Paths.dataDir());
                int queue = 0;
                java.io.File[] batches = Paths.queueDir().listFiles();
                if (batches != null) {
                    for (java.io.File batch : batches) {
                        if (batch.isDirectory()) {
                            queue += countXr40Files(batch);
                        } else {
                            queue++;
                        }
                    }
                }
                final int queueCount = queue;
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (isFinishing() || xr40Stat == null) {
                            return;
                        }
                        xr40PendingFiles = data + queueCount;
                        xr40Stat.setText("待上传：data " + data + " 个文件 · queue "
                                + queueCount + " 个文件（上传成功后自动删除）");
                        refreshSettingCardSummaries();
                    }
                });
            }
        }, "XRScriptCapture-xr40-stat").start();
    }

    private static int countXr40Files(java.io.File dir) {
        java.io.File[] fs = dir == null ? null : dir.listFiles(
                (d, n) -> (n.endsWith(".bin") || n.endsWith(".txt")) && !n.contains(".tmp"));
        return fs == null ? 0 : fs.length;
    }

    /** 应用更新区：已知最新版（上次查到的）+ 启动检查开关状态。
     * 预览稿：有新版时标题带红字“· 有新版”，最新版标红。 */
    private void refreshUpdateUi() {
        String latest = AppUpdateChecker.getLastKnownLatest(this);
        setVersionLine(latest);
        updateLaunchSwitch.setChecked(AppUpdateChecker.isCheckOnLaunchEnabled(this));
        boolean hasUpdate = latest != null && !latest.isEmpty()
                && AppUpdateChecker.compareVersions(latest, BuildConfig.VERSION_NAME) > 0;
        // v2.0.31：冷启动时本页还没查过更新，latestReleaseUrl/latestApkUrl 为空。
        // 从持久化详情重建，修“下载并安装”按钮恒隐藏；没直链时也能重建 release 页地址。
        if (hasUpdate && (latestReleaseUrl == null || latestReleaseUrl.isEmpty())) {
            latestReleaseUrl = AppUpdateChecker.getLastReleaseUrl(this);
        }
        if (hasUpdate && (latestApkUrl == null || latestApkUrl.isEmpty())) {
            latestApkUrl = AppUpdateChecker.getLastApkUrl(this);
        }
        if (updateHasNew != null) {
            updateHasNew.setVisibility(hasUpdate ? View.VISIBLE : View.GONE);
        }
        // v2.0.31：有新版时按钮显示；直链有无决定“下载并安装/查看更新”，不再依赖 releaseUrl。
        updateOpenBtn.setVisibility(hasUpdate ? View.VISIBLE : View.GONE);
        if (hasUpdate) {
            updateOpenBtn.setText(latestApkUrl != null && !latestApkUrl.isEmpty()
                    ? "下载并安装" : "查看更新");
        }
        String notes = AppUpdateChecker.getLastReleaseNotes(this);
        if (updateNotes != null && notes != null && !notes.isEmpty()
                && (updateNotes.getText() == null || updateNotes.getText().length() == 0)) {
            updateNotes.setText(notes);
        }
        refreshSettingCardSummaries();
    }

    /** v2.0.24：应用内下载更新 APK 后调系统安装（不再跳浏览器）。
     * 没 APK 直链时回落到打开 Release 页。下载/安装走 AppUpdateInstaller。 */
    private void downloadAndInstallUpdate() {
        if (latestApkUrl == null || latestApkUrl.isEmpty()) {
            openReleasePage();
            return;
        }
        if (updateDownloading) {
            return;
        }
        updateDownloading = true;
        AppUpdateInstaller.clearLastUiResult(this); // 清旧终态，避免盖住本轮进度
        updateOpenBtn.setEnabled(false);
        updateStatus.setText("下载中 0%");
        final String version = AppUpdateChecker.getLastKnownLatest(this);
        final AppUpdateInstaller.DownloadListener updateListener =
                new AppUpdateInstaller.DownloadListener() {
                    @Override
                    public void onStatus(String text) {
                        if (!isFinishing()) {
                            updateStatus.setText(text);
                        }
                    }

                    // v2.0.33：下载完弹对话框，用户点“安装”再装（点击时页面在前台，
                    // 走和手动安装同一条链路；不再由后台接收器去拉确认界面）。
                    @Override
                    public void onDownloaded(final java.io.File apkFile) {
                        if (isFinishing()) {
                            return;
                        }
                        updateStatus.setText("下载完成，点击“安装”开始更新");
                        new AlertDialog.Builder(SettingsActivity.this)
                                .setTitle("新版已下载")
                                .setMessage("v" + version + " 已下载完成，点击“安装”交给系统安装器。")
                                .setPositiveButton("安装", new android.content.DialogInterface.OnClickListener() {
                                    @Override
                                    public void onClick(android.content.DialogInterface d, int which) {
                                        // 传入独立的状态监听器，避免引用 updateListener 自身
                                        // （它在自己的初始化表达式里，javac 判定可能未初始化）
                                        AppUpdateInstaller.installOnUserClick(
                                                SettingsActivity.this, apkFile,
                                                new AppUpdateInstaller.Listener() {
                                                    @Override
                                                    public void onStatus(String text) {
                                                        if (!isFinishing()) {
                                                            updateStatus.setText(text);
                                                        }
                                                    }

                                                    @Override
                                                    public void onFinished(boolean ok) {
                                                        updateDownloading = false;
                                                        if (!isFinishing()) {
                                                            updateOpenBtn.setEnabled(true);
                                                        }
                                                    }
                                                });
                                    }
                                })
                                .setNegativeButton("稍后", new android.content.DialogInterface.OnClickListener() {
                                    @Override
                                    public void onClick(android.content.DialogInterface d, int which) {
                                        updateDownloading = false;
                                        if (updateOpenBtn != null) {
                                            updateOpenBtn.setEnabled(true);
                                        }
                                    }
                                })
                                .setCancelable(false)
                                .show();
                    }

                    @Override
                    public void onFinished(boolean ok) {
                        updateDownloading = false;
                        if (!isFinishing()) {
                            updateOpenBtn.setEnabled(true);
                        }
                    }
                };
        AppUpdateInstaller.downloadAndInstall(this, latestApkUrl, version, updateListener);
    }

    /** v2.0.31：注册安装终态广播——把 updateStatus 刷成终态，恢复按钮。 */
    private void registerInstallResultReceiver() {
        installResultReceiver = new android.content.BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent intent) {
                if (isFinishing() || intent == null) {
                    return;
                }
                boolean ok = intent.getBooleanExtra(AppUpdateInstaller.EXTRA_INSTALL_OK, false);
                String msg = intent.getStringExtra(AppUpdateInstaller.EXTRA_INSTALL_MSG);
                String text = (ok ? "安装成功" : "安装失败")
                        + (msg == null || msg.isEmpty() ? "" : "：" + msg);
                if (updateStatus != null) {
                    updateStatus.setText(text);
                }
                updateDownloading = false;
                if (updateOpenBtn != null) {
                    updateOpenBtn.setEnabled(true);
                }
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

    @Override
    protected void onDestroy() {
        if (installResultReceiver != null) {
            try {
                unregisterReceiver(installResultReceiver);
            } catch (Exception ignored) {
            }
            installResultReceiver = null;
        }
        super.onDestroy();
    }

    /** 打开 Release 页（没 APK 直链时的回落；也是原来的更新入口）。 */
    private void openReleasePage() {
        AppUpdateInstaller.openReleasePage(this, latestReleaseUrl);
    }

    /** 版本行：最新版标红（预览稿“当前版本 v2.0.17 · 最新版本 v2.0.18”）。 */
    private void setVersionLine(String latestVersion) {
        String prefix = "当前版本 v" + BuildConfig.VERSION_NAME + " · 最新版本 ";
        if (latestVersion == null || latestVersion.isEmpty()) {
            updateLatest.setText(prefix + "未检查");
            return;
        }
        String full = prefix + "v" + latestVersion;
        android.text.SpannableString span =
                new android.text.SpannableString(full);
        span.setSpan(new android.text.style.ForegroundColorSpan(0xFFD32F2F),
                prefix.length(), full.length(),
                android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        updateLatest.setText(span);
    }

    /** 设置页手动检查更新：三种结果都显示在状态行；有新版时显示说明和查看按钮。 */
    private void checkUpdateInSettings() {
        updateStatus.setText("正在检查…");
        AppUpdateChecker.checkUpdateWithResult(this, new AppUpdateChecker.UpdateCheckCallback() {
            @Override
            public void onResult(final AppUpdateChecker.Result result) {
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        switch (result.status) {
                            case FOUND:
                                updateStatus.setText("发现新版 v" + result.latestVersion);
                                latestReleaseUrl = result.releaseUrl;
                                latestApkUrl = result.apkDownloadUrl == null
                                        ? "" : result.apkDownloadUrl;
                                setVersionLine(result.latestVersion);
                                if (updateHasNew != null) {
                                    updateHasNew.setVisibility(View.VISIBLE);
                                }
                                String notes = result.releaseNotes == null
                                        ? "" : result.releaseNotes;
                                if (notes.length() > 2000) {
                                    notes = notes.substring(0, 2000) + "……";
                                }
                                updateNotes.setText(notes);
                                updateOpenBtn.setVisibility(View.VISIBLE);
                                break;
                            case UP_TO_DATE:
                                updateStatus.setText("已是最新版");
                                break;
                            case FAILED:
                            default:
                                updateStatus.setText("检查失败，请稍后再试");
                                break;
                        }
                        refreshUpdateUi();
                    }
                });
            }
        });
    }

    @Override
    protected void onResume() {
        super.onResume();
        // v2.0.31：回前台读最后一笔安装终态（错过广播时兜底），刷状态行。
        String last = AppUpdateInstaller.getLastUiResult(this);
        if (last != null && updateStatus != null) {
            updateStatus.setText(last);
        }
        // P0-3：目录占用只在这里算一次；P1-4：点条数放后台线程算（mtime 缓存）。
        // v2.0.18：目录占用也放后台算——24,704 个文件逐个 stat，在主线程
        // 同步算会卡死 5 秒以上，系统判 ANR（设置页看着像闪退）。算完再
        // 回主线程刷新显示，算的时候显示“计算中…”。
        refreshDirBytesAsync();
        refreshSchedUi();
        refreshUploadLast();
        refreshHookCountsAsync();
        refreshXr40StatAsync();
    }

    @Override
    protected void onPause() {
        // XR 4.0 服务地址：离开页面时保存（与原单独页一致）。
        saveXr40Server();
        super.onPause();
    }

    /** 目录占用放后台线程算（见 onResume 注释）；算完回主线程刷新显示。 */
    private void refreshDirBytesAsync() {
        new Thread(new Runnable() {
            @Override
            public void run() {
                final long bytes = dirTotalBytes(CaptureStore.DIR);
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (isFinishing()) {
                            return;
                        }
                        cachedDirBytes = bytes;
                        refreshSchedUi();
                    }
                });
            }
        }, "XRScriptCapture-dir-bytes").start();
    }

    // ---------- Hook 配置页：建卡片 ----------

    /** 按 HOOK_POINT_* 表建大类分组（预览稿：平铺分组，不是卡片；组头是
     * 大类名 + “n/m 开 ›”，点开/收起；默认全部展开）。 */
    private void buildHookCards() {
        LinearLayout container = findViewById(R.id.hook_cards);
        container.removeAllViews();
        int n = CaptureStore.HOOK_POINT_KEYS.length;
        pointSwitches = new Switch[n];
        pointDescViews = new TextView[n];
        categoryOfPoint = new int[n];
        categoryCardOfPoint = new int[n];
        // 大类顺序：按点在表里首次出现的顺序（与 spec §4.2 表的顺序一致）。
        java.util.ArrayList<Integer> catOrder = new java.util.ArrayList<Integer>();
        java.util.ArrayList<String> catNames = new java.util.ArrayList<String>();
        for (int i = 0; i < n; i++) {
            int cat = indexOfCategory(CaptureStore.HOOK_POINT_CATEGORIES[i]);
            categoryOfPoint[i] = cat;
            if (!catOrder.contains(cat)) {
                catOrder.add(cat);
                // 已知大类用中文名；未知大类直接用 key 作分组名，不丢信息。
                catNames.add(cat >= 0 && cat < CATEGORY_NAMES.length
                        ? CATEGORY_NAMES[cat]
                        : CaptureStore.HOOK_POINT_CATEGORIES[i]);
            }
        }
        for (int i = 0; i < n; i++) {
            categoryCardOfPoint[i] = catOrder.indexOf(categoryOfPoint[i]);
        }
        categoryCountViews = new TextView[catOrder.size()];
        categoryArrowViews = new TextView[catOrder.size()];
        categoryPointLists = new LinearLayout[catOrder.size()];
        categoryExpanded = new boolean[catOrder.size()];
        java.util.Arrays.fill(categoryExpanded, true);

        for (int c = 0; c < catOrder.size(); c++) {
            final int catIdx = c;
            int cat = catOrder.get(c);
            // 平铺分组：没有卡片背景/阴影，直接是一块区域。
            LinearLayout group = new LinearLayout(this);
            group.setOrientation(LinearLayout.VERTICAL);
            LinearLayout.LayoutParams groupLp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            groupLp.topMargin = dp(12);
            group.setLayoutParams(groupLp);

            // 组头：大类名（加粗）+ “n/m 开 ›”。
            LinearLayout header = new LinearLayout(this);
            header.setOrientation(LinearLayout.HORIZONTAL);
            header.setGravity(Gravity.CENTER_VERTICAL);
            header.setPadding(0, dp(4), 0, dp(4));
            TextView nameView = new TextView(this);
            nameView.setText(catNames.get(c));
            nameView.setTextSize(15);
            nameView.setTypeface(Typeface.DEFAULT_BOLD);
            LinearLayout.LayoutParams nameLp = new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            header.addView(nameView, nameLp);
            TextView countView = new TextView(this);
            countView.setTextSize(13);
            countView.setTextColor(0xFF757575);
            header.addView(countView);
            categoryCountViews[c] = countView;
            // 箭头与计数合在一起由 refreshCategoryExpanded 填“n/m 开 ›/⌄”。
            TextView arrowView = new TextView(this);
            arrowView.setText("");
            arrowView.setTextSize(13);
            arrowView.setTextColor(0xFF757575);
            header.addView(arrowView);
            categoryArrowViews[c] = arrowView;

            // 该大类的 hook 点行。
            final LinearLayout pointList = new LinearLayout(this);
            pointList.setOrientation(LinearLayout.VERTICAL);
            categoryPointLists[c] = pointList;
            boolean firstRow = true;
            for (int i = 0; i < n; i++) {
                if (categoryOfPoint[i] != cat) {
                    continue;
                }
                if (!firstRow) {
                    View divider = new View(this);
                    divider.setBackgroundColor(0xFFE0E0E0);
                    pointList.addView(divider, new LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT, 1));
                }
                firstRow = false;
                pointList.addView(buildPointRow(i));
            }

            header.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    categoryExpanded[catIdx] = !categoryExpanded[catIdx];
                    refreshCategoryExpanded(catIdx);
                }
            });
            group.addView(header);
            group.addView(pointList);
            container.addView(group);
        }
    }

    /** 一行 hook 点：左侧 SwitchMaterial 开关；中间两行——第一行 hook 名
     *（等宽字体）+ 分级徽章，第二行用途说明（灰字 12sp）+ 已抓条数。 */
    private View buildPointRow(final int idx) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(6), 0, dp(6));

        LinearLayout middle = new LinearLayout(this);
        middle.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams middleLp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        row.addView(middle, middleLp);

        // 预览稿：开关在右边，开时是绿色（不是默认的蓝/灰）。
        Switch sw = new Switch(this);
        sw.setChecked(idx < pointEnabled.length && pointEnabled[idx]);
        setSwitchGreen(sw);
        // 已证无效下线点（qj3/强制冷 miss）：行与历史计数保留，开关禁用强制关。
        if (CaptureStore.isRetiredHookPoint(CaptureStore.HOOK_POINT_KEYS[idx])) {
            sw.setChecked(false);
            sw.setEnabled(false);
        }
        sw.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                if (hookUiUpdating) {
                    return;
                }
                hookEditSeq++;
                pointEnabled[idx] = isChecked;
                saveHookPointSettings();
                refreshHookUi();
            }
        });
        pointSwitches[idx] = sw;
        LinearLayout.LayoutParams swLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        swLp.leftMargin = dp(12);
        row.addView(sw, swLp);

        // 第一行：hook 名（等宽）+ 分级徽章。
        LinearLayout line1 = new LinearLayout(this);
        line1.setOrientation(LinearLayout.HORIZONTAL);
        line1.setGravity(Gravity.CENTER_VERTICAL);
        TextView nameView = new TextView(this);
        nameView.setText(CaptureStore.HOOK_POINT_NAMES[idx]);
        nameView.setTextSize(13);
        nameView.setTypeface(Typeface.MONOSPACE);
        line1.addView(nameView);
        TextView badge = new TextView(this);
        int tier = CaptureStore.HOOK_POINT_TIERS[idx];
        badge.setText(tierName(tier));
        badge.setTextSize(10);
        badge.setPadding(dp(6), dp(2), dp(6), dp(2));
        LinearLayout.LayoutParams badgeLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        badgeLp.leftMargin = dp(8);
        if (tier == TIER_CORE) {
            badge.setBackgroundResource(R.drawable.badge_tier_core);
            badge.setTextColor(0xFF1565C0);
        } else if (tier == TIER_COMMON) {
            badge.setBackgroundResource(R.drawable.badge_tier_common);
            badge.setTextColor(resolveAccentColor());
        } else {
            badge.setBackgroundResource(R.drawable.badge_tier_backup);
            badge.setTextColor(0xFF757575);
        }
        line1.addView(badge, badgeLp);
        // v2.0.35：来源徽标（支付宝 / XRadiant），放分级徽章后面。
        TextView srcBadge = new TextView(this);
        String src = CaptureStore.HOOK_POINT_SOURCES[idx];
        srcBadge.setText(src);
        srcBadge.setTextSize(10);
        srcBadge.setPadding(dp(6), dp(2), dp(6), dp(2));
        LinearLayout.LayoutParams srcLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        srcLp.leftMargin = dp(8);
        if ("支付宝".equals(src)) {
            srcBadge.setBackgroundResource(R.drawable.badge_source_alipay_bg);
            srcBadge.setTextColor(0xFF00695C);
        } else {
            srcBadge.setBackgroundResource(R.drawable.badge_source_xr_bg);
            srcBadge.setTextColor(0xFF5E35B1);
        }
        line1.addView(srcBadge, srcLp);
        middle.addView(line1);

        // 第二行：用途说明（灰字 12sp）+ 已抓条数。
        TextView descView = new TextView(this);
        descView.setTextSize(12);
        descView.setTextColor(0xFF757575);
        descView.setPadding(0, dp(2), 0, 0);
        pointDescViews[idx] = descView;
        middle.addView(descView);
        return row;
    }

    private void refreshCategoryExpanded(int catIdx) {
        categoryPointLists[catIdx].setVisibility(
                categoryExpanded[catIdx] ? View.VISIBLE : View.GONE);
        // 预览稿：组头统一是“n/m 开 ›”（› 是可点开的提示，不随展开态变）。
        categoryArrowViews[catIdx].setText("›");
    }

    /** 预览稿：开关开时是绿色（不是默认蓝/灰）。 */
    private static void setSwitchGreen(Switch sw) {
        int[][] states = new int[][]{
                new int[]{android.R.attr.state_checked},
                new int[]{-android.R.attr.state_checked},
        };
        int[] thumbColors = new int[]{0xFF1A9E54, 0xFFFAFAFA};
        int[] trackColors = new int[]{0xFF66BB8A, 0xFFBDBDBD};
        sw.setThumbTintList(new android.content.res.ColorStateList(states, thumbColors));
        sw.setTrackTintList(new android.content.res.ColorStateList(states, trackColors));
    }

    /** Hook 开关 UI：开关状态 + 汇总行“已开启 X / HOOK_POINT_KEYS.length 个 hook 点” +
     * 各大类“n/m 开”计数 + 各点用途说明（含已抓条数）。 */
    private void refreshHookUi() {
        hookUiUpdating = true;
        try {
            int n = CaptureStore.HOOK_POINT_KEYS.length;
            int on = 0;
            for (int i = 0; i < n; i++) {
                if (i < pointSwitches.length && pointSwitches[i] != null) {
                    pointSwitches[i].setChecked(
                            i < pointEnabled.length && pointEnabled[i]);
                }
                if (i < pointDescViews.length && pointDescViews[i] != null) {
                    pointDescViews[i].setText(pointDescLine(i));
                }
                if (i < pointEnabled.length && pointEnabled[i]) {
                    on++;
                }
            }
            if (hookSummary != null) {
                hookSummary.setText("已开启 " + on + " / "
                        + n + " 个 hook 点 · 重启支付宝后生效");
            }
            updatePresetButtons();
            for (int c = 0; c < categoryCountViews.length; c++) {
                int total = 0;
                int enabled = 0;
                for (int i = 0; i < n; i++) {
                    if (categoryCardOfPoint[i] != c) {
                        continue;
                    }
                    total++;
                    if (i < pointEnabled.length && pointEnabled[i]) {
                        enabled++;
                    }
                }
                if (categoryCountViews[c] != null) {
                    categoryCountViews[c].setText(enabled + "/" + total + " 开");
                }
                refreshCategoryExpanded(c);
            }
            refreshSettingCardSummaries();
        } finally {
            hookUiUpdating = false;
        }
    }

    /** 预设分段药丸：当前开关状态与哪个预设一致，就把哪个标成浅蓝药丸底。
     * 除已下线点（qj3/强制冷 miss）外全开→全部开启；仅 sealed/xr40sealed 开→只抓脚本；全关→全部关闭。 */
    private void updatePresetButtons() {
        int n = CaptureStore.HOOK_POINT_KEYS.length;
        boolean allOn = true;
        boolean allOff = true;
        boolean scriptOnly = true;
        for (int i = 0; i < n; i++) {
            boolean on = i < pointEnabled.length && pointEnabled[i];
            if (on) {
                allOff = false;
            }
            // “全部开启”预设不含已下线点：它们关着不影响 allOn 判定，
            // 开着（不应发生，保存层强制关）则不算命中该预设。
            if (CaptureStore.isRetiredHookPoint(CaptureStore.HOOK_POINT_KEYS[i])) {
                if (on) allOn = false;
            } else if (!on) {
                allOn = false;
            }
            boolean inScript = false;
            for (String key : SCRIPT_ONLY_KEYS) {
                if (key.equals(CaptureStore.HOOK_POINT_KEYS[i])) {
                    inScript = true;
                    break;
                }
            }
            if (on != inScript) {
                scriptOnly = false;
            }
        }
        stylePresetButton(R.id.preset_all, allOn);
        stylePresetButton(R.id.preset_script, scriptOnly && !allOn && !allOff);
        stylePresetButton(R.id.preset_none, allOff);
    }

    private void stylePresetButton(int id, boolean selected) {
        TextView tv = findViewById(id);
        if (tv == null) {
            return;
        }
        if (selected) {
            tv.setBackgroundResource(R.drawable.chip_selected_bg);
            tv.setTextColor(0xFF212121);
            tv.setTypeface(null, android.graphics.Typeface.BOLD);
        } else {
            tv.setBackgroundResource(0);
            tv.setTextColor(0xFF616161);
            tv.setTypeface(null, android.graphics.Typeface.NORMAL);
        }
    }

    /** 用途说明行：用途说明 + 已抓条数（countHookPoints 口径）。 */
    private String pointDescLine(int idx) {
        String desc = CaptureStore.HOOK_POINT_DESCS[idx];
        int count = idx < pointCounts.length ? pointCounts[idx] : 0;
        return desc + " · 已抓 " + count + " 条";
    }

    /** 点开关改动实时保存到 hooks.json；保存失败弹 Toast 并回读旧值刷新，
     * 不让界面显示“已开”而文件里没生效（v2.0.46）。 */
    private void saveHookPointSettings() {
        if (!CaptureStore.saveHookPointSettings(pointEnabled)) {
            Toast.makeText(this, "保存失败，开关未生效", Toast.LENGTH_SHORT).show();
            pointEnabled = CaptureStore.readHookPointSettings();
            refreshHookUi();
        }
    }

    /** 一键预设：一次设好全部点开关并保存。 */
    private void applyHookPreset(boolean[] preset, String name) {
        hookEditSeq++;
        pointEnabled = preset.clone();
        if (!CaptureStore.saveHookPointSettings(pointEnabled)) {
            Toast.makeText(this, "预设保存失败，未生效", Toast.LENGTH_SHORT).show();
            pointEnabled = CaptureStore.readHookPointSettings();
            refreshHookUi();
            return;
        }
        refreshHookUi();
        Toast.makeText(this, "已应用预设“" + name + "”，重启支付宝后生效",
                Toast.LENGTH_SHORT).show();
    }

    /** P1-4：点条数放后台线程算；仅当 index.jsonl 的 mtime 变化时重算，
     * 否则用缓存。设置也在后台重读，但用户在此期间点了开关就不覆盖。 */
    private void refreshHookCountsAsync() {
        final int seqAtStart = hookEditSeq;
        new Thread(new Runnable() {
            @Override
            public void run() {
                final boolean[] settings = CaptureStore.readHookPointSettings();
                java.io.File index = new java.io.File(CaptureStore.DIR, "index.jsonl");
                long mtime = index.exists() ? index.lastModified() : -1;
                boolean needCount;
                synchronized (countLock) {
                    needCount = !pointCountsLoaded || mtime != lastIndexMtime;
                }
                if (needCount) {
                    int[] counts = CaptureStore.countHookPoints();
                    synchronized (countLock) {
                        pointCounts = counts;
                        lastIndexMtime = mtime;
                        pointCountsLoaded = true;
                    }
                }
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (isFinishing()) {
                            return;
                        }
                        if (seqAtStart == hookEditSeq) {
                            pointEnabled = settings;
                        }
                        refreshHookUi();
                    }
                });
            }
        }, "XRScriptCapture-hook-counts").start();
    }

    private int indexOfPointKey(String key) {
        String[] keys = CaptureStore.HOOK_POINT_KEYS;
        for (int i = 0; i < keys.length; i++) {
            if (keys[i].equals(key)) {
                return i;
            }
        }
        return -1;
    }

    private int indexOfCategory(String key) {
        for (int i = 0; i < CATEGORY_KEYS.length; i++) {
            if (CATEGORY_KEYS[i].equals(key)) {
                return i;
            }
        }
        return -1; // 未知大类：卡片名直接用 key（见 buildHookCards 的 catNames）
    }

    private static String tierName(int tier) {
        if (tier == TIER_CORE) {
            return "核心";
        }
        if (tier == TIER_COMMON) {
            return "常用";
        }
        return "备用";
    }

    /** App 主题的 accent 色（沿用现有 App 主题；取不到时用 Material 默认）。 */
    private int resolveAccentColor() {
        TypedValue tv = new TypedValue();
        if (getTheme().resolveAttribute(android.R.attr.colorAccent, tv, true)) {
            return tv.data;
        }
        return 0xFF6200EE;
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    // ---------- 自动上传配置（§6.5） ----------

    /** 仓库名/Token/代理地址失焦或按完成时保存；Token 只进 RepoUploader 的私有配置，
     * 不记日志、不在界面上明文显示（输入框本身是密码式掩码）。 */
    private void saveUploadInputs() {
        String repo = uploadRepoInput.getText().toString().trim();
        boolean ok = RepoUploader.setRepo(repo);
        ok = RepoUploader.setToken(uploadTokenInput.getText().toString()) && ok;
        ok = RepoUploader.setProxyAddress(proxyAddressInput.getText().toString()) && ok;
        if (!ok) {
            Toast.makeText(this, "保存失败，上传设置未生效", Toast.LENGTH_SHORT).show();
        }
    }

    /** “测试连接”：后台线程调 RepoUploader.testConnection，只显示结果。 */
    private void testUploadConnection() {
        // 先把屏幕上的仓库名/Token/代理地址存下来，测试按当前屏幕值走
        //（代理开关改动已实时保存；地址只在失焦/按完成时保存，点测试前先存一次）。
        saveUploadInputs();
        final String repo = uploadRepoInput.getText().toString().trim();
        final String token = uploadTokenInput.getText().toString();
        if (repo.isEmpty() || repo.indexOf('/') < 0 || token.isEmpty()) {
            uploadTestResult.setText("请先填写仓库名（owner/repo）与 Token");
            return;
        }
        uploadTestBtn.setEnabled(false);
        uploadTestResult.setText("测试中…");
        new Thread(new Runnable() {
            @Override
            public void run() {
                String result;
                try {
                    result = RepoUploader.testConnection(repo, token);
                } catch (Throwable t) {
                    result = "测试失败（异常）";
                }
                if (result == null || result.isEmpty()) {
                    result = "测试失败（无返回）";
                }
                final String show = result;
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (isFinishing()) {
                            return;
                        }
                        uploadTestResult.setText(show);
                        uploadTestBtn.setEnabled(true);
                    }
                });
            }
        }, "XRScriptCapture-upload-test").start();
    }

    /** “上次上传状态/时间”显示行；从未上传过显示“尚未上传”。 */
    private void refreshUploadLast() {
        if (uploadLast == null) {
            return;
        }
        String s = null;
        try {
            s = RepoUploader.getLastUploadStatus();
        } catch (Throwable ignored) {
        }
        if (s == null || s.trim().isEmpty()) {
            uploadLast.setText("上次上传：尚未上传");
        } else {
            uploadLast.setText("上次上传：" + s.trim());
        }
        refreshSettingCardSummaries();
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
            // P0-3：用 onResume 时算好的缓存值，不在这里重扫目录。
            // v2.0.18：cachedDirBytes < 0 表示后台还在算，显示“计算中…”。
            long used = cachedDirBytes;
            String usedText = used < 0 ? "计算中…" : formatSize(used);
            String capText = unlimited ? "不限制" : capacityMb + "MB";
            // 预览稿：用量进度条 + “已用 X / 上限 Y（Z%）”。
            int pct = 0;
            if (!unlimited && used >= 0 && capacityMb > 0) {
                pct = (int) Math.min(100,
                        used * 100L / (capacityMb * 1024L * 1024L));
            }
            if (capacityBar != null) {
                capacityBar.setProgress(unlimited ? 0 : pct);
            }
            capacityHint.setText("已用 " + usedText + " / 上限 " + capText
                    + (unlimited || used < 0 ? "" : "（" + pct + "%）"));
            refreshSettingCardSummaries();
        } finally {
            schedUiUpdating = false;
        }
    }

    /** 目录实际占用（只在 onCreate/onResume 时算一次，见 cachedDirBytes）。 */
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

    /** 改动立即写文件；支付宝进程里的 hook 最迟 10 秒后读到新值。 */
    private boolean writeSchedSettings() {
        boolean ok = CaptureStore.saveSettings(schedEnabled,
                CaptureStore.formatTimeMin(schedStartMin),
                CaptureStore.formatTimeMin(schedEndMin), capacityMb, unlimited);
        if (!ok) {
            Toast.makeText(this, "保存失败，设置未生效", Toast.LENGTH_SHORT).show();
        }
        return ok;
    }

    /** 改动立即写文件并提示窗口；支付宝进程里的 hook 最迟 10 秒后读到新值。 */
    private void saveSchedSettings() {
        if (!writeSchedSettings()) return;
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
            if (writeSchedSettings()) {
                Toast.makeText(this, "已保存：抓取容量上限 " + capacityMb + "MB",
                        Toast.LENGTH_SHORT).show();
            }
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
