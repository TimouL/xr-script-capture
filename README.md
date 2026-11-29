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

所有钩子体都包在 try/catch 里，出错也不会让支付宝崩溃；日志走 `XposedBridge.log`，标签 `[XRScriptCapture]`。

## 落盘格式

目录：`/sdcard/Android/media/com.eg.android.AlipayGphone/XRScriptCapture/`

- 文件名：`<脚本名>_<md5前8位>.js`（可读文本）或 `.bin`（疑似字节码）
- 同一 MD5 只存一次（内存 + `index.jsonl` 去重，重启后仍有效）
- `index.jsonl`：每行一条 JSON（time / hook / name / size / md5 / kind / file），kind 为 `js` / `bin` / `trigger`

注意：只能抓到模块启用后 XR 实际执行过的脚本；之前跑过的不会回溯。XR 每次启动会重新下载脚本，覆盖面一两天内会慢慢补全。

## 安装步骤（测试机）

1. 安装本仓库 Actions 构建的 `app-debug.apk`。
2. 在 LSPosed 里启用「XR脚本抓取」，作用域只勾支付宝，重启支付宝。
3. 在 XR 里跑一轮任务（或等它自己定时跑）。
4. 打开「XR脚本抓取」App：点「刷新」看列表，点一条查看全文。
   - 首次打开需要授予「所有文件访问权限」（Android 13 读该目录必需），按提示去设置里开。
   - `.bin` 文件是字节码不是源码，查看页只显示前 4KB 的 hex。
5. 不需要时点「清空」删除全部抓取。

## 构建

推送到 `main` 即触发 GitHub Actions（JDK 17 + Gradle 8.7），产物为 debug APK。
