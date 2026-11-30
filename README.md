# XR 脚本抓取 (xr-script-capture)

一个 LSPosed 模块 + 查看器 App（同一个 APK）：抓取 XRadiant 云下发的 JS 脚本并以明文保存，供在自己的 root 测试机上查看。

## 抓取原理

模块只作用于支付宝（`com.eg.android.AlipayGphone`，见 manifest 的 `xposedscope`）。

XR 的类运行在 `LspModuleClassLoader` 下，模块自身看不到它们，所以先 hook
`ClassLoader.loadClass`，等目标类加载进来后再挂方法钩子：

| 钩点 | 抓到什么 |
|---|---|
| `p01.b(String, byte[])` | 脚本字节进入缓存的最早一点 |
| `qj3.getModuleBytecode(String)` | 按模块名取字节码 |
| `rj3.E(rj3, String)` | 触发执行某个脚本（只记事件，无字节） |
| `QuickJSContext.compile / compileModule / evaluate / evaluateModule` | 源码字符串（若有） |
| `QuickJSContext.execute(byte[])` | 待执行的字节 |
| `h25.F(long)` / `f14.H(String)` | 解码辅助函数返回的字符串 |
| `ob.F(ob, g64, jv3, long, int)`（v1.6） | requestString 家族的返回值：op + 入参 + 原始响应 JSON（只抓白名单 op，见下） |
| `ii3.call(Object[])`（v1.7，v1.8 修正 id 为 8） | `BaseTaskRpcCall.xlightPlugin` 的入参（场景码/任务类型）与 boolean 返回值（只记 id=8 的调用） |
| WebView `loadUrl` / `setWebViewClient` → `shouldInterceptRequest`（v1.7） | 页面加载的 URL + HTTP 方法（只记 URL，不读内容；只记农场/广告相关 URL，见下） |

所有钩子体都包在 try/catch 里，出错也不会让支付宝崩溃；日志走 `XposedBridge.log`，标签 `[XRScriptCapture]`。

## 落盘格式

目录：`/sdcard/Android/media/com.eg.android.AlipayGphone/XRScriptCapture/`

- 文件名：`<脚本名>_<md5前8位>.js`（可读文本）或 `.bin`（疑似字节码）
- 同一 MD5 只存一次（内存 + `index.jsonl` 去重，重启后仍有效）
- `index.jsonl`：每行一条 JSON（time / hook / name / size / md5 / kind / file），kind 为 `js` / `bin` / `trigger` / `rpc` / `xlight` / `h5`

### xlightPlugin 调用记录（v1.7）

脚本执行农场广告任务时只调一次 Native 方法：`BaseTaskRpcCall.xlightPlugin(a, displayName, '{"iepTaskSceneCode": "<场景码>","iepTaskType": "<任务类型>"}')`，返回 boolean。hook 点是 XR 的 JS 函数分发器 `ii3.call(Object[])`（字段 `a` 是函数 id，`xlightPlugin = 8`；v1.7 误写成 7，case 7 实际是 programInvoke，v1.8 修正，见 `xlight-hook-diagnosis.md`），after 里只读入参和返回值。只写 index，不写文件：kind 为 `xlight`，name 为 `scene=<场景码> type=<任务类型> result=<true/false>`（超 200 字符截断）。每日上限 500 条（实际约 50 次/天）。

### WebView URL 记录（v1.7）

移植自 Sesame-m-mod 的 `H5CaptureHook`（0.1835）：hook 系统 WebView + 支付宝 Nebula 的 `APWebView` / `APWebViewClient`（Nebula 不继承系统 WebView；UC WebView 不覆盖）。`loadUrl`（页面导航兜底）与 `shouldInterceptRequest`（两个重载都按名挂）只记 URL + HTTP 方法，不读 body、不拦截、不改返回值。只写 index，不写文件：kind 为 `h5`，name 为 `<方法> <URL>`（超 300 字符截断）。

过滤（不含标记的 URL 直接丢弃）：`yuyan`、`multi-stage-task`、`spaceCodeFeeds`、`antorchard`、`antfarm`、`adtask`（不区分大小写）。同一 URL 60 秒内只记一次，每日上限 2000 条。

### ob.F op 点名册（v1.7，防翻车诊断）

在 `ob.F` 的 after-hook 里、白名单判断之外，另记一本轻量点名册：每次调用只取字段 `a`（op 名）做计数，不记参数、不记响应。内存里维护 op→count，落盘为同目录下的 `rpc_census_<日期>_<pid>.json`（`{"date","pid","updated","ops":{...}}`，只含 op 名与次数），每累计 100 次或每 60 秒刷一次（先到者为准，进程随时可能被杀）。目的：明早一看点名册就知道 `refinedOperation` 到底走没走 `ob.F`（字段映射万一错了，白名单筛不对，点名册里能立刻看出来）。字段 `a` 取不到或不是 String 时跳过计数，不抛异常。v1.8 起每进程一个文件：v1.7 是所有进程共用一个 `rpc_census_<日期>.json`、整文件覆盖写，后刷盘的进程会把先刷的盖掉（2026-11-30 的文件 62 个 op 里缺 `refinedOperation`、`interaction.*`，尽管三者都走过 `ob.F`）；看全量时把同日期的各 pid 文件加总。日期是 UTC（与 `index.jsonl` 的 timeStr 一致）。

### 定时抓取（v1.7）

App 主界面（列表上方）有一排「定时抓取」开关 + 开始/结束时间按钮（点开时间选择器，24 小时制）。开关默认关：全天抓取（v1.6 行为）；开时只在窗口内记录。设置存成抓取目录下的 `capture_settings.json`（`{"enabled":true,"start":"00:00","end":"02:00"}`），UI 写、hook 读；hook 侧缓存设置，每 60 秒检查文件 mtime，变了才重读，变更最迟 60 秒后生效。

窗口语义（设备本地时间）：开始 <= 结束时为 `[开始, 结束)`；开始 > 结束时为跨夜窗口（如 23:00–02:00）；开始 == 结束时窗口为空。窗口关住所有记录路径（脚本、rpc、xlight、h5、点名册都走同一个 `isWithinWindow()` 判定）。设置变化时在 `status.log` 留一行，App 诊断区可见。文件缺失/损坏或时间写坏时一律回到全天抓取，不静默停抓。「清空」不会删设置文件。

### 农场50条不限量（v1.9）

起因：v1.8 的上限把 2026-12-01 11:18 的农场轮次截断了——interaction.finish 实际走了 568 次只记了 200 条，facade 实际 205 次只记了 95 条，SFLBQFDC 那 50 条的 facade 响应（带 spaceCode）全丢了。App 主界面「定时抓取」下方多了一个「农场50条不限量」开关，设置存进同一个 `capture_settings.json`（`"farmUncapped":true`，默认 false；老文件没有这个字段时读作 false）。

门控：不限量只在定时窗口内生效——要求定时抓取开着且当前时间落在窗口内。定时抓取关时新开关置灰（值保留，再开即恢复），hook 侧 `isFarmUncapped()` 也显式要求定时开关开着：`isWithinWindow()` 在定时开关关闭时全天放行，只靠它拦不住。开关改动立即写文件，hook 侧最迟 60 秒后读到（与定时设置同一缓存机制）。

生效时放开的上限（只针对白名单里的农场 op：facade / interaction.finish / interaction.create / refinedOperation）：

- 单 op 每日 200 条
- 每日 RPC 总量 20MB
- 单条记录 256KB **和响应 200KB 截断——响应存全文**：playingBizId 在 facade 响应最末尾，200KB 截断会把它切掉；放开后整条响应原样存进记录文件。

不动的：入参 20KB、附加串 1KB 的截断照旧；xlight 每日 500 条、h5 每日 2000 条的上限不动；op 点名册不动；`isWithinWindow()` 对各记录路径的门控不动。

用法：先开定时抓取、把窗口设到盖住下一轮农场，再开「农场50条不限量」；抓完一轮就关掉。预期量级：一轮全量约 30–50MB（主要是 facade 的大响应，每条约 218–340KB）。

### RPC 返回值抓取（v1.6）

`ob.F` 是 XR 的共享 RPC 执行入口（requestString 家族与 Mtop 路径最终都走它），返回值就是原始响应 JSON。只抓白名单里的 op（写死在 `CaptureStore.RPC_OP_WHITELIST`，可扩展，无 UI 配置页）：

- `com.alipay.antorchard.refinedOperation`（农场多阶段任务）
- `com.alipay.adtask.biz.mobilegw.service.interaction.create` / `.finish`（广告互动）
- `com.alipay.adexchange.ad.facade.xlightPlugin`（v1.8：xlight 广告 facade，响应里的 `playingResult.playingBizId` 是 xlight 任务 id 的唯一来源）

每条记录一个 JSON 文本文件：`rpc_<op>_<时间戳>_<序号>.js`，内容为 `{"op","params","meta","response"}`（params 是脚本侧入参外包一层 `[{...}]` 的线上传输体；meta 是请求对象里的附加串；response 是原始响应 JSON）。index 里 kind 为 `rpc`、name 为 op，App 列表「全部」里可见，点开即全文。

量级防护（requestString 每轮可达成百上千次，全量抓会打爆存储）：

- 白名单外一律不记；单 op 每日最多 200 条；每日 RPC 总量上限 20MB
- 单条记录上限 256KB（响应 200KB、入参 20KB、附加串 1KB，超了截断并标注）
- 同一次调用即使响应相同也算独立事件（不做 MD5 去重）

v1.9「农场50条不限量」开着且落在定时窗口内时，上面三条对白名单农场 op 全部放开（响应存全文；入参/附加串截断不变），见「农场50条不限量（v1.9）」。

注意：只能抓到模块启用后 XR 实际执行过的脚本；之前跑过的不会回溯。XR 每次启动会重新下载脚本，覆盖面一两天内会慢慢补全。

## 安装步骤（测试机）

1. 安装本仓库 Actions 构建的 `app-debug.apk`。
2. 在 LSPosed 里启用「XR脚本抓取」，作用域只勾支付宝，重启支付宝。
3. 在 XR 里跑一轮任务（或等它自己定时跑）。
4. 打开「XR脚本抓取」App：点「刷新」看列表，点一条查看全文。
   - 首次打开需要授予「所有文件访问权限」（Android 13 读该目录必需），按提示去设置里开。
   - 顶部有一排后缀筛选：全部 / .js / .bin / .dis.txt / 触发。
   - 点一个 `.bin` 会弹出选择：**解码查看**（本机直接反汇编成可读代码，存成同名
     `.dis.txt`，下次点开直接看）或查看原始 hex。`.dis.txt` 是文本，点开直接看全文。
5. 不需要时点「清空」删除全部抓取。

## 反汇编（字节码 → 可读代码）

XR 下发的脚本以 QuickJS 字节码形式执行，`execute(byte[])` 抓到的 `.bin` 就是它。
有两条路可以把它变成可读代码：

**（1）手机上直接解码（v1.4 起，推荐）：**列表里点一个 `.bin` →「解码查看」，
反汇编器（`QbcDisassembler.java`，`tools/qbc_dis.py` 的纯 Java 移植，输出与
Python 版逐字节一致）就在手机上跑，几十毫秒出结果，存成同名 `.dis.txt`。

**（2）本机批量处理：**`tools/` 里有配套的 Python 工具：

```sh
python3 tools/pull-and-disassemble.py
```

它做三件事：从测试机把 `XRScriptCapture/` 拉回 `captures/`；把新出现的 `.bin`
反汇编成同名 `.dis.txt`；再把 `.dis.txt` 推回手机，App 里直接打开就能看。
已经反汇编过的不重复做。App 的列表会把目录扫描和索引合并显示，所以推回来的
`.dis.txt` 不用进索引也能在列表里看到。也可以只对单个文件跑：

```sh
python3 tools/qbc_dis.py xxx.bin xxx.dis.txt
```

格式说明（反汇编器硬编码了这些结论）：XR 用的 QuickJS 分支把 `BC_VERSION`
改成了 67；函数记录是 2024-01-13 版布局（7 个 count、vardef 带
scope_level、closure 标志 1 字节、debug 带行号不带源码）；BC 标签号是新版
（12 = 函数字节码，13 = 模块）；操作码表是 2024-01-13 版且开了 SHORT_OPCODES。
已验证：蚂蚁庄园 `AntFarm.js`（37KB，114 个函数，624 个原子）零错误解出，
所有跳转目标都落在指令边界上。`tools/qbc_parse.py` 是格式探查用的结构打印器。

## 构建

推送到 `main` 即触发 GitHub Actions（JDK 17 + Gradle 8.7），产物为 debug APK。
