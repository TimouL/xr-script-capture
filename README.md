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

所有钩子体都包在 try/catch 里，出错也不会让支付宝崩溃；日志走 `XposedBridge.log`，标签 `[XRScriptCapture]`。

## 落盘格式

目录：`/sdcard/Android/media/com.eg.android.AlipayGphone/XRScriptCapture/`

- 文件名：`<脚本名>_<md5前8位>.js`（可读文本）或 `.bin`（疑似字节码）
- 同一 MD5 只存一次（内存 + `index.jsonl` 去重，重启后仍有效）
- `index.jsonl`：每行一条 JSON（time / hook / name / size / md5 / kind / file），kind 为 `js` / `bin` / `trigger` / `rpc`

### RPC 返回值抓取（v1.6）

`ob.F` 是 XR 的共享 RPC 执行入口（requestString 家族与 Mtop 路径最终都走它），返回值就是原始响应 JSON。只抓白名单里的 op（写死在 `CaptureStore.RPC_OP_WHITELIST`，可扩展，无 UI 配置页）：

- `com.alipay.antorchard.refinedOperation`（农场多阶段任务）
- `com.alipay.adtask.biz.mobilegw.service.interaction.create` / `.finish`（广告互动）

每条记录一个 JSON 文本文件：`rpc_<op>_<时间戳>_<序号>.js`，内容为 `{"op","params","meta","response"}`（params 是脚本侧入参外包一层 `[{...}]` 的线上传输体；meta 是请求对象里的附加串；response 是原始响应 JSON）。index 里 kind 为 `rpc`、name 为 op，App 列表「全部」里可见，点开即全文。

量级防护（requestString 每轮可达成百上千次，全量抓会打爆存储）：

- 白名单外一律不记；单 op 每日最多 200 条；每日 RPC 总量上限 20MB
- 单条记录上限 256KB（响应 200KB、入参 20KB、附加串 1KB，超了截断并标注）
- 同一次调用即使响应相同也算独立事件（不做 MD5 去重）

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
