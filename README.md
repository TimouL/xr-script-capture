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
| `ob.F(ob, g64, jv3, long, int)`（v1.6，v2.0 全量） | requestString 家族的返回值：op + 入参 + 原始响应 JSON（v2.0 起全部 op 都抓，见下） |
| `ii3.call(Object[])`（v1.7，v1.8 修正 id 为 8） | `BaseTaskRpcCall.xlightPlugin` 的入参（场景码/任务类型）与 boolean 返回值（只记 id=8 的调用） |
| `MtopService.syncRequestFastJson(JSONObject)`（v2.0） | XR 的 Mtop 调用：api 名 + 入参 + 原始响应（只记 XR 的 4 个 Mtop API 家族，见下） |
| `xs1.c(String, String, String, Map, Map, c13, dm0)`（v2.0.4） | XR 的厂商 HTTP 请求：URL + 方法 + 请求体 + 查询参数 + 请求头（OkHttp，见下） |
| `es1.<init>(int, String, Map, List)`（v2.0.4） | XR 的厂商 HTTP 响应：状态码 + 响应体 + 响应头 + Set-Cookie（只在 xs1.c 里构造） |
| `nn4.f()`（v2.0.5） | 脚本解密入口的返回值：完整脚本字节码（模块路 h=25 与任务路 h=15 的公共漏斗，见下） |
| `vo.d(vo, vt0, wn4, ow4)`（v2.0.35，XR 4.0.0） | 密封解密的返回值：明文脚本原文（UTF-8 字节），记文本（XR脚本分类） |
| `nw4.r`（v2.0.35，XR 4.0.0） | 密封加载协程的返回值：解密后脚本原文 String，记文本（XR脚本分类） |
| `n44.getSealedModule(String)`（v2.0.35，XR 4.0.0；v2.0.37 补结果） | 密封模块加载（只记事件：模块名）；v2.0.37 补 after-hook：返回值 Kind（FOUND / NOT_IN_SNAPSHOT / SEALED_FAILURE）+ 载荷元数据（taskId、taskRevision、sessionId 前 8 位、ciphertext/iv 长度），只记元数据不记密文 |
| `QuickJSContext.executeSealed`（v2.0.35，XR 4.0.0） | 密封执行入口的 String 参数：像脚本的记文本（XR脚本分类）。v2.0.37 勘误：dex 实证 String 参数是模块名/会话类短字段、脚本在密封 byte[] 里，真正明文点是 vo.d / nw4.r |
| `q32.j/l`（v2.0.37，XR 4.0.0） | 密封预取（r86.w）实际走的 HTTP 入口，带 Type 的泛型版；URL、方法、Type/Map 参数记 HTTP 记录 |
| `r86.w`（v2.0.37，XR 4.0.0） | 密封预取的拉取协程，返回值 wc4（code / msg / symbolicCode）；挂起那次返回 COROUTINE_SUSPENDED 跳过，只记完成那次 |
| `QuickJSContext$3.getSealedModule(String)`（v2.0.38，XR 4.0.0） | n44 之外的另一个 BytecodeModuleLoader（dex 实证读 resolver.resolve()）；与 n44 同款处理：元数据记录 + 密文备份 + 强制冷 miss |
| `mw4.b`（v2.0.38，XR 4.0.0） | 密封会话密钥备份：返回值 a42，a42.a 是 wn4，wn4.e 是密封 AES 密钥原文（dex 实证）；只读不改，密钥非空时存 sealed/keys/，日志只记长度 |
| `sealedForceMiss` 开关（v2.0.38） | 不是钩点，是设置页里的行为开关（默认关）：开着时，getSealedModule 对没逼过的脚本版本返回 NOT_IN_SNAPSHOT，逼 XR 重新拉取解密，vo.d 就能抓到明文；每版只逼一次，且只在最近一次预取成功（r86.w code=200）时才逼；开关即时生效，不用重启支付宝 |
| `d52.g`（v2.0.39，XR 4.0.0；v2.0.40 补密文） | 密封响应信封 vt0：返回值 d() 是 responseNonce、e() 是 responseTimestamp，两项都进 vo.d 的 GCM AAD；after-hook 记这两项到 sealed/vt0.jsonl（带 observedAt）。v2.0.40 补：a()（密文 base64 串）与 c()（IV base64 串）也一起存——只存 nonce/时间戳没有密文，Java AAD 那条路离线解不了 |
| `mw4.b` AAD 上下文（v2.0.39，XR 4.0.0） | 同一个 mw4.b after-hook 扩展：除密钥外再存 wn4.a 与 ow4.a/b/c 到 sealed/contexts.jsonl（带 observedAt），离线解密拼 AAD 用；只存字符串，不存密钥 |
| `QuickJSContext.performSealedHandshake`（v2.0.40，XR 4.0.0；v2.0.41 修挂法） | KEM 会话密钥备份：公开 Java 方法，返回值 SealedKemHandshakeResult，getEncKey() 是 KEM 会话密钥（native executeSealed 解密封包用的钥匙，未必等于 mw4.b 的 wn4.e）；after-hook 只读不改，存 sealed/keys/kem-<session>.key，日志只记长度。注意：这个类早就有 CLS_QJS 常量，2.0.40 另起同串常量挂在后面的 else-if 分支，先匹配者胜，分支成死代码、真机一个 kem 钥匙都没抓到；2.0.41 起直接挂在 CLS_QJS 分支里（hookQuickJS 之后），sealed 点守门 |
| WebView `loadUrl` / `setWebViewClient` → `shouldInterceptRequest`（v1.7，v2.0 全量） | 页面加载的 URL + HTTP 方法（只记 URL，不读内容；v2.0 起全量记录，见下） |

v2.0.35（XR 4.0.0 适配）：XR 4.0.0 的混淆类名全变了——qj3→n44、rj3→o44、h25→pw0（方法 F→y）、ob→rd（方法 F→N）、ii3→y24（候选）、xs1→q32、es1→v22、ri3→i34（候选，方法名改从参数读）；p01.b / f14.H / nn4.f 在 4.0.0 里已消失，脚本改走密封路径（上面四行）。旧名保留，3.7.6 仍走旧路。密封抓到的是明文脚本，记 kind=`xrs`（与旧 .bin 同属“XR脚本”分类）。

v2.0.36（清空加速 + 顶栏）：过万条清空改全选目录改名、后台慢慢删，按分类 4 线程并行删并去掉删后全量重扫；清空时先记原状态，正在抓取就再确认一次、暂停（hook 重读间隔 10 秒→2 秒）、等停稳（目录稳定）再删，删完恢复原状态，右上角图标全程同步，三条气泡“正在暂停抓包服务 / 开始清空文件 / 已清空（抓包已恢复）”；主页标题改“XR工具”，版本号与激活状态间距 6dp→4dp，版本号平时也有浅灰底，激活状态灰底加深（之前与页面底同色）。

v2.0.37（密封预取诊断）：XR 4.0.0 密封预取报 `prefetch:transport_failed`，旧监控看不见断在哪——补三处：① q32.j/l（预取实际走的 HTTP 入口，之前只挂了 q32.c）；② n44.getSealedModule after-hook（返回值 Kind + 载荷元数据，缓存命中时唯一能看到载荷的点）；③ r86.w after-hook（预取结果 wc4 的 code/msg/symbolicCode）。三处都只读不改；不记密文本身。另勘误 executeSealed 的 String 参数不是脚本原文（dex 实证 n34.a 传的是短字段）。

v2.0.38（强制冷 miss + 密文密钥备份）：预取通了但快照总被预热、执行命中快照绕过 vo.d，明文还是 0 条——整批一次补齐：① 强制冷 miss（开关控制，默认关，设置页“强制冷 miss（密封）”）：开着时 getSealedModule 对没逼过的版本谎称 NOT_IN_SNAPSHOT，逼 XR 重新拉取解密走 vo.d；每版只逼一次，且只在最近一次预取成功时才逼；n44 与 QuickJSContext$3 两条路都挂，不留绕过口；② 密文备份（只读，开关外）：FOUND 时每版存一份密文到 sealed/ 目录（.cipher + .json，json 含 iv 的 base64）；③ 会话密钥备份（只读）：mw4.b 返回的 wn4.e（密封 AES 密钥原文）存 sealed/keys/，日志只记长度；④ 离线解密器 tools/DecryptSealed.java（JDK 17，无第三方库，AES/GCM，先试 tag 128 再试 96，解出 JS 文本才算成功）。注意：强制冷 miss 会改 XR 行为（每版多一次拉取），默认关；tag 长度与 IV 对应关系是 dex 合理推断、未实测，第一次真密文 + 真密钥到手后以解密结果为准。

v2.0.39（AAD 上下文补齐 + 解密器修通）：2.0.38 的强制冷 miss 逼是逼了（4 个版本都逼过），但明文还是 0——执行缺失走 native 内解密，不经过 Java 的 vo.d；同时离线解密 4 个全报 tag 不匹配。根因从 vo.d 的 dex 抠出来了：GCM 解密除了钥匙、IV、密文，还要喂 AAD（附加认证数据）——AAD = "XRADIANT-RESPONSE-V2\n" + wn4.a + "\n" + ow4.c + "\n" + responseNonce + "\n" + responseTimestamp + "\n" + ow4.a + "\n" + ow4.b（ep0.M 拼表 + mh0.B0 用 "\n" 连接；Cipher AES/GCM/NoPadding，tag 128，四个混淆常量由 pw0.y 解出，解密器本地往返测试已通过）。本版补齐 AAD 的 6 个输入：① mw4.b after-hook 扩展，除密钥外再存 wn4.a 与 ow4.a/b/c 到 sealed/contexts.jsonl；② 新 hook d52.g，存响应信封 vt0 的 nonce + 时间戳到 sealed/vt0.jsonl；③ 解密器按 AAD 公式拼串再解（同 session 优先、握手与信封按时间就近配对，全试兜底）。注意：2.0.38 时代的 4 个旧密文没存 AAD 输入，逆不出来是预期的；2.0.39 起新抓的密文带齐输入才能解。另：设置页 hook 点来源徽标 XRadiant 改 XR（字少占地方，空间不足会被挤压）。

v2.0.40（KEM 密钥 + native AAD 解密器）：2.0.39 的 Java AAD 是对的，但只解拉取响应（出 JS 源码）——已存的 4 个密文是快照里的密封包，走 native 解密，出的是 QuickJS 字节码。native 那套另有 AAD 与钥匙：AAD = "XRADIANT-SCRIPT-AAD-V1" + sessionId + hostId + taskId + taskRevision + bytecodeFormatId（依次拼接无分隔符，.so 里字面量实证；另试 SHA-256(拼接串) 当 AAD 的变体，因 .so 里 SHA-256 常量存在但未证实是否经它），钥匙是 KEM 会话密钥（不是 wn4.e）。本版：① 新 hook QuickJSContext.performSealedHandshake（公开 Java 方法，无需 native 代码），读 getEncKey() 存 sealed/keys/kem-<session>.key；② 解密器加 native AAD 模式（hostId 默认 ALIPAY，解不出再试空串；成功标准是明文首字节 0x43，写 .qbc，再用 QbcDisassembler 反汇编）；③ d52.g 再存 vt0 密文本身（ciphertext/iv 字段），解密器加 vt0 模式（`DecryptSealed vt0 <key> <contexts.jsonl> <vt0.jsonl> [outDir]`），Java AAD 那条路离线能解了——2.0.39 只存 nonce/时间戳没有密文，那条路当时还缺一块。注意：KEM 密钥大概率按会话换，旧密文（会话 c9fafb00…）未必能用新会话的 kem 钥匙解开；修正首先保证以后的新抓能解。解密器三路（native 原串 / native SHA-256 / vt0 Java AAD）本地往返测试都通过。

v2.0.41（修 2.0.40 的 KEM hook 死代码）：2.0.40 真机实证——d52.g 的 vt0 密文都存了（23 条全带 ciphertext），4 个新密文也备份了，wn4.e 钥匙也有，但 kem 钥匙一个没有，status.log 里连一行 performSealedHandshake 都没有（成功失败都没有）。根因是代码 bug：QuickJSContext 早就有 CLS_QJS 常量（117 行），2.0.40 另起同串常量 CLS_QJSCTX 挂在后面的 else-if 分支，maybeHookClass 先匹配者胜，KEM hook 的分支是死代码，hook 方法一次都没跑。本版把 KEM hook 直接挂进 CLS_QJS 分支（hookQuickJS 之后），删掉重复常量与死分支，pointForClass 恢复 2.0.39 的行为（QuickJSContext 类级不占 sealed 点，方法内按点守门；KEM hook 自己查 sealed 点开关）。验证：装上重启支付宝后 status.log 里应出现 `hooked QuickJSContext.performSealedHandshake`，sealed/keys/ 下出现 kem-*.key。

所有钩子体都包在 try/catch 里，出错也不会让支付宝崩溃；日志走 `XposedBridge.log`，标签 `[XRScriptCapture]`。

## 落盘格式

目录：`/sdcard/Android/media/com.eg.android.AlipayGphone/XRScriptCapture/`

- 文件名：`<脚本名>_<md5前8位>.js`（可读文本）或 `.bin`（疑似字节码）
- 同一 MD5 只存一次（内存 + `index.jsonl` 去重，重启后仍有效）
- `index.jsonl`：每行一条 JSON（time / hook / name / size / md5 / kind / file / tags），kind 为 `js` / `bin` / `xrs` / `trigger` / `rpc` / `xlight` / `h5` / `mtop`（`xrs` 是 4.0.0 密封明文脚本，与 `bin` 同属“XR脚本”分类）；tags 为标签数组 `[业务, 类型, 来源, (op/api 短名)]`

### xlightPlugin 调用记录（v1.7）

脚本执行农场广告任务时只调一次 Native 方法：`BaseTaskRpcCall.xlightPlugin(a, displayName, '{"iepTaskSceneCode": "<场景码>","iepTaskType": "<任务类型>"}')`，返回 boolean。hook 点是 XR 的 JS 函数分发器 `ii3.call(Object[])`（字段 `a` 是函数 id，`xlightPlugin = 8`；v1.7 误写成 7，case 7 实际是 programInvoke，v1.8 修正，见 `xlight-hook-diagnosis.md`），after 里只读入参和返回值。只写 index，不写文件：kind 为 `xlight`，name 为 `scene=<场景码> type=<任务类型> result=<true/false>`。v2.0 起去掉每日 500 条上限与 200 字符截断，靠节流与容量上限控制。

### WebView URL 记录（v1.7）

移植自 Sesame-m-mod 的 `H5CaptureHook`（0.1835）：hook 系统 WebView + 支付宝 Nebula 的 `APWebView` / `APWebViewClient`（Nebula 不继承系统 WebView；UC WebView 不覆盖）。`loadUrl`（页面导航兜底）与 `shouldInterceptRequest`（两个重载都按名挂）只记 URL + HTTP 方法，不读 body、不拦截、不改返回值。只写 index，不写文件：kind 为 `h5`，name 为 `<方法> <URL>`，全文不截断。

v2.0 起全量记录（之前的农场/广告 URL 标记过滤已去掉）。同一 URL 60 秒内只记一次，每日 2000 条上限已去掉，靠节流与容量上限控制。

### ob.F op 点名册（v1.7，防翻车诊断）

在 `ob.F` 的 after-hook 里、白名单判断之外，另记一本轻量点名册：每次调用只取字段 `a`（op 名）做计数，不记参数、不记响应。内存里维护 op→count，落盘为同目录下的 `rpc_census_<日期>_<pid>.json`（`{"date","pid","updated","ops":{...}}`，只含 op 名与次数），每累计 100 次或每 60 秒刷一次（先到者为准，进程随时可能被杀）。目的：明早一看点名册就知道 `refinedOperation` 到底走没走 `ob.F`（字段映射万一错了，白名单筛不对，点名册里能立刻看出来）。字段 `a` 取不到或不是 String 时跳过计数，不抛异常。v1.8 起每进程一个文件：v1.7 是所有进程共用一个 `rpc_census_<日期>.json`、整文件覆盖写，后刷盘的进程会把先刷的盖掉（2026-11-30 的文件 62 个 op 里缺 `refinedOperation`、`interaction.*`，尽管三者都走过 `ob.F`）；看全量时把同日期的各 pid 文件加总。日期是 UTC（与 `index.jsonl` 的 timeStr 一致）。

### 定时抓取（v1.7）

App 主界面（列表上方）有一排「定时抓取」开关 + 开始/结束时间按钮（点开时间选择器，24 小时制）。开关默认关：全天抓取（v1.6 行为）；开时只在窗口内记录。设置存成抓取目录下的 `capture_settings.json`（`{"enabled":true,"start":"00:00","end":"02:00","capacityMb":500,"unlimited":false}`），UI 写、hook 读；hook 侧缓存设置，每 60 秒检查文件 mtime，变了才重读，变更最迟 60 秒后生效。

窗口语义（设备本地时间）：开始 <= 结束时为 `[开始, 结束)`；开始 > 结束时为跨夜窗口（如 23:00–02:00）；开始 == 结束时窗口为空。窗口关住所有记录路径（脚本、rpc、xlight、h5、点名册都走同一个 `isWithinWindow()` 判定）。设置变化时在 `status.log` 留一行，App 诊断区可见。文件缺失/损坏或时间写坏时一律回到全天抓取，不静默停抓。「清空」不会删设置文件。

### 农场50条不限量（v1.9，v2.0 已去掉）

起因：v1.8 的上限把 2026-12-01 11:18 的农场轮次截断了——interaction.finish 实际走了 568 次只记了 200 条，facade 实际 205 次只记了 95 条，SFLBQFDC 那 50 条的 facade 响应（带 spaceCode）全丢了。App 主界面「定时抓取」下方多了一个「农场50条不限量」开关，设置存进同一个 `capture_settings.json`（`"farmUncapped":true`，默认 false；老文件没有这个字段时读作 false）。

门控：不限量只在定时窗口内生效——要求定时抓取开着且当前时间落在窗口内。定时抓取关时新开关置灰（值保留，再开即恢复），hook 侧 `isFarmUncapped()` 也显式要求定时开关开着：`isWithinWindow()` 在定时开关关闭时全天放行，只靠它拦不住。开关改动立即写文件，hook 侧最迟 60 秒后读到（与定时设置同一缓存机制）。

生效时放开的上限（只针对白名单里的农场 op：facade / interaction.finish / interaction.create / refinedOperation）：

- 单 op 每日 200 条
- 每日 RPC 总量 20MB
- 单条记录 256KB **和响应 200KB 截断——响应存全文**：playingBizId 在 facade 响应最末尾，200KB 截断会把它切掉；放开后整条响应原样存进记录文件。

不动的：入参 20KB、附加串 1KB 的截断照旧；xlight 每日 500 条、h5 每日 2000 条的上限不动；op 点名册不动；`isWithinWindow()` 对各记录路径的门控不动。

用法：先开定时抓取、把窗口设到盖住下一轮农场，再开「农场50条不限量」；抓完一轮就关掉。预期量级：一轮全量约 30–50MB（主要是 facade 的大响应，每条约 218–340KB）。

**v2.0 已去掉这个开关**（量级改由容量上限统一控制，见下），`farmUncapped` 字段与 `isFarmUncapped()` 逻辑已删除；ob.F、ii3 这些 hook 本身不动，农场照常抓。

### v2.0（2026-12-02）：完整抓取

目标：XR 干什么就完整抓什么，不丢、不截，抓回来能当 mod 的完整参考样本。

- **Mtop hook**：XR 的 handleTask 上报（`mtop.tmall.farm.orchard.task.notifyAlipayTaskFinish`、`mtop.aplatform.taobaolife.get`）走 Mtop，完全不经过 ob.F（点名册里 mtop 是 0 条）。新 hook 点是支付宝 `MtopService.syncRequestFastJson(JSONObject)`（与 Sesame-m-mod 的 MtopCaller 同一个方法；JS 侧 `Mtop.requestData` 是同步调用，返回值立刻取 `.success`）。只记 XR 的 4 个 Mtop API 家族（`mtop.tmall.farm.*`、`mtop.aplatform.taobaolife.*`、`mtop.alisports.*`、`mtop.latour2.*`，反汇编实证的 17 个 mtop.* 接口分属其中），支付宝自身的 Mtop 流量不记。kind 为 `mtop`，name 为 api 名，文件里存完整请求与响应（全文，不截断）。MtopService 在支付宝初始化后才可解析，解析不到时由重试循环定期重试。
- **RPC 全量**：ob.F 的白名单（4 个 op）删掉，全部 op 都抓；响应/入参/附加串存全文，单 op 每日 200 条、每日 20MB、单条 256KB 的上限全部去掉。量级只由容量上限控制。op 点名册（`rpc_census_<日期>_<pid>.json`）保留。
- **标签**：`index.jsonl` 每条加 `tags` 字段（JSON 数组）。三层：业务（农场/森林/庄园/海洋/芝麻/游戏中心/金豆/会员/运动/广告/跳转/其他，从脚本名、op 前缀、URL、api 推断，见 `CaptureStore.businessTag`）、类型（就是 kind）、来源（hook 名）；RPC 与 Mtop 再加 op/api 短名。老 index 没有 tags 的，App 读取时按同一规则现场推断。
- **动态快捷筛选**：写死的 5 个过滤按钮（全部/.js/.bin/.dis.txt/触发）删掉，改成根据当前已抓内容动态生成 chips（横向可滚动的一行）：有哪种标签就出现哪个，旁边带数量；点 chip 切换选中，支持多选组合（AND，如「农场 + RPC」）；没有的标签不出现。
- **容量设置**：设置区加「抓取容量上限（MB）」输入框（默认 500）+「不限制抓取容量」开关，勾上忽略上限。容量是整个目录的总上限（不是每天的），按目录实际占用算；超了就停写新内容，诊断里提示一句，清空后恢复。设置文件格式改为 `{"enabled":bool,"start":"HH:mm","end":"HH:mm","capacityMb":数字,"unlimited":bool}`，老文件缺新字段时读作默认值。
- **顶部统计修准**：之前「脚本」数把 h25.F/f14.H 解出的字符串碎片也算进去了，index 有记录但文件已删的还在计数，「最近」只算脚本。v2.0 按磁盘实际文件和有效 index 交叉校验，分项显示：脚本 X · 字节码 Y · 解码串 D · RPC Z · Mtop M · 触发 W · H5 V · xlight L · 反汇编 D2 · 总计 N 条 · 占用 M MB · 最近 HH:mm；筛选时再显示「当前筛选：N 条」。
- **去掉截断**：RPC 响应 200KB、入参 20KB、附加串 1KB、单条 256KB、每天 20MB、单 op 每天 200 条、xlight 每天 500 条、H5 每天 2000 条、H5 名称 300 字符、xlight 名称 200 字符的截断/上限全部去掉；查看器 512KB 显示截断也去掉，内容全文显示。
- **界面看到所有内容**：rpc 点开直接看完整 JSON（op + 入参 + 响应）；xlight/h5/trigger 点开看详情，不再是「没有文件」的提示；所有 kind 都能进列表、能被标签筛出来。点名册与设置文件不再进列表（它们不是抓取内容）。
- **H5 全量**：URL 标记过滤去掉，全量记录；同一 URL 60 秒节流保留。

### v2.0.8（2026-12-04）：小程序 hook 移植 + hook 点清理 + 卡崩修复 + 开关细化 + UI 翻新 + 新 bin 自动上传

- **小程序 hook 移植（gr MiniProgramCaptureHook，7 通道 30 类）**：补小程序/H5 带体流量（OkHttp HTTP/WS、Ariver WS JSAPI、JSAPI 网络与子进程 RPC、原生 H5 传输层、HttpURLConnection、页内 JS 注入），记录落 `CaptureStore` 结构化（kind=`minihttp`，每条一个 JSON 文件 + index 行，响应体上限 64KB）。只读不改业务；`observeTraffic`（shryou uid 学习，mod 的需求）已删；开关走新点级（m_ok/m_ws/m_api/m_h5/m_huc/m_js）。补不上 XR vendor 流量（XR 用重打包混淆的 OkHttp 副本，不走标准 okhttp3）与 `queryAppInfoGroup` 响应——vendor 缺口仍靠自己的 xs1/es1。
- **hook 点清理**：全量实测证实 execute 类 hook 对 nn4 几乎无补充（41 个 bin 里 37 个与 nn4 逐字节相同；h25/f14 的 2,102 条 js 里 96% 是解码字符串噪声）。h25.F/f14.H、QuickJS.execute、p01.b 默认关（留作兜底，防 XR 改名 nn4）；跨重启去重失效已修（capture() 等 indexLoaded 置位，2 秒超时兜底）；HookEntry 里“execute 常只抓碎片”的注释已按实测改写。
- **卡崩修复**：根因是每次打开时主线程全量重读索引 + 全量扫目录（主应用索引 15 小时内 1,515→10,015 行，手机 ANR 证实）。reload() 移出主线程（后台加载 + 先显示后填充）；索引解析降级为字段抽取 + 只读最新 2,000 条；每轮只扫一次目录、占用字节数缓存；SimpleDateFormat 只建一次；索引轮转（>5,000 行或 5MB 归档为 index-YYYYMMDD-HHmmss.jsonl）；ScriptViewActivity 后台读文件 + 首屏截断（200KB/2,000 行）；设置页计数移出主线程；deleteAll 放后台。换 RecyclerView 不治卡崩，本版不做。
- **开关细化**：7 个大类勾选改为分层——大类下面展开 19 个具体 hook 点，按重要性排序（核心 6 默认开、常用 9 默认开、备用 4 默认关），每点一行用途说明；预设：全部开启 / 只抓脚本（只开 nn4.f + qj3）/ 全部关闭。老 hooks.json 只有 7 个大类键时，点级判定 = 大类值 AND tier 默认值，主应用现有“只抓脚本”配置升级后仍只开 nn4.f + qj3。
- **UI 翻新**：只翻新 hook 配置页（主界面不动）：大类圆角卡片、分层展开、每行开关 + 名字 + 分级徽章（核心/常用/备用三色）+ 用途说明、顶部 3 个预设、汇总行实时变。MaterialCardView / SwitchMaterial（material:1.12.0）。
- **新 bin 自动上传**：抓到新 bin（MD5 从未在仓库 scripts/bin/ 出现过）就自动传到 TimouL/xr-reverse-research（PUT /contents，文件名 `<ScriptName>-<XR版本>-<md5短>.bin`，如 AntFarm-3.7.6-4f56eb5a.bin）；.dis.txt 由仓库 Action 自动生成（监听 scripts/bin/*.bin 的 push，跑 tools/qbc_dis.py）。设置页三项配置：开关（默认关）、仓库名（默认 TimouL/xr-reverse-research）、Token（掩码输入）；上传失败只记日志重试，绝不影响抓取。

### v2.0.7（2026-12-03）：全面重构主界面

- **原因**：v2.0.6 主界面把所有东西堆在一个长页面上（统计、按钮、四行筛选 chips、定时、容量、Hook 勾选、诊断、列表），四行 chips 横向溢出被截断（海洋/RPC/ALCHEI 只剩一半），整体又凌乱又复杂、观感差。
- **新结构（用户看过 HTML 样机后批准）**：主界面只留顶栏（标题 + 重启支付宝 ↻ + 设置 ⚙）、状态卡（总计/占用/最近/状态四格，点一下展开完整诊断）、筛选栏（一行摘要，点开底部面板）、列表 + 底栏（刷新/清空/翻页）。筛选（业务/类型/来源/接口四组，行内 OR、行间 AND，面板里暂存、点“应用筛选”才生效）和设置（Hook 勾选 + 预设 + 各类别条数、定时抓取、容量上限）分别收到底部面板和单独的设置页里。
- **保留**：Hook 勾选 + hooks.json、预设、条数、诊断内容、重启支付宝（顶栏图标）、分页（100 条/页）与列表点击行为全都不变；抓取本身（HookEntry、CaptureStore）一字未动。

### v2.0.6（2026-12-03）：Hook 勾选 + 分组筛选 + 预设 + 诊断折叠 + 重启按钮 + 分页

- **Hook 勾选**：主界面“抓取类型”区，7 类（RPC、Mtop、脚本、厂商 HTTP、xlight、H5、触发）各一勾选，默认全勾（全量仍是默认）。配置存抓取目录 `hooks.json`，HookEntry 装 hook 时读，关掉的类别不装；改动需重启支付宝才生效。
- **一键预设**：全量 / 只抓脚本 / 只抓网络（RPC+Mtop+厂商 HTTP）/ 只抓广告（xlight）。
- **各类别已抓条数**：勾选框标签带条数（如 `RPC（1234）`），按 kind 归类，刷新时重算。
- **分组筛选**：chips 按维度分四行（业务/类型/来源/接口），每行标维度名；行内 OR、行间 AND。
- **诊断折叠**：默认只显示一行“诊断：正常/不正常（原因）”，点标题展开完整诊断。
- **重启支付宝**：右上角按钮，root 下 force-stop 再拉起主号支付宝，让新勾选立即生效；无 root 时提示手动重启。只重启主号，分身后续再说。
- **分页**：每页 100 条，底部上一页/下一页 + “第 X / Y 页”；页数按过滤后条数算，切筛选回第 1 页。5000 条 harness 实测：全量渲染 25.10 ms/次 → 分页 0.82 ms/次（约 30.8 倍）。

### v2.0.5（2026-12-03）：nn4.f() 主钩，抓完整脚本字节码

- **缺口**：v2.0.4 的钩子只抓到 4 个完整共享模块，38 个任务脚本从未以完整模块被抓到。qj3/p01 只覆盖模块加载器那条路，任务脚本根本不走它；QuickJS.execute 钩子只抓执行时传入的那一份字节码，经常是碎片——午夜 00:54 的炼金块 `execute_286ab896.bin` 只有 3 个函数，`_eval_` 声明 8 个闭包、只给了 2 个函数体。
- **哪一层（深挖报告 task-script-loading-report.md，XR 3.7.6 dex + x5 反汇编 + rh1/nn4 全链实证）**：脚本加载分两条路，最终都汇到 `nn4.f()`——模块路（qj3 → ti3 → p01 缓存 → x5 h=25 → pj3 查 nn4 → app/v2/task/list type="module" → nn4.f() 解密）；任务路（rh1 的 `{type:'Foundation'}` 查询 → 逐个 nn4 按 type 含 'script' 分发执行 h=15 → nn4.f() 解密 → QuickJS.execute）。x5 29 个分支全抠完，与脚本相关的只有 5 个（h=15 执行、h=23 evaluate 源码、h=25 拉模块、h=24 中断排空/关闭、h=26 为任务定义创建执行器）；没有 type='script' 的服务端拉取。`nn4.f()`（`public final byte[] f()`）解密 resultExample（AES-GCM，IV 取自 data-vivi），返回值就是完整脚本字节码。任务路不走 ti3、每次执行都调 nn4.f()，没有缓存问题。
- **挂哪个点（只读不改）**：`nn4.f()` 的 after-hook，取返回值 byte[]；本体名字取 `r()`=name，取不到再试 `t()`=reqMethod。记录复用 `CaptureStore.capture`（与 qj3/p01 同格式：.bin + index kind="bin"，hook="nn4.f"）。**抓取全量不动**，不加白名单、不采样、不关 hook；hook 安装与 ob/ii3/xs1 同一路（类加载卡点 + 重试），不调 `LauncherApplicationAgent.getInstance()`，不会触发 v2.0.3 那种死锁。现有钩子全部保留作补充。

### v2.0.4（2026-12-02）：厂商 HTTP 也抓进来

- **缺口**：原来只记 XR 脚本 + Alipay RPC + Mtop，不记发给第三方厂商的 HTTP 请求。2026-12-02 新账号抓取 index（1613 条）里 gamesapi2/aslk2018 是 0 条，尽管 XR 森林 12:25 那轮确实调了厂商登录 + 10 次上报——只有 XR 的代码（配方），没有它实际发出去的包。
- **哪一层（XR 3.7.6 dex + GameTask.js 反汇编，双重实证）**：JS 的 `Http.get/post/postForm/exchange` → `Lri3.call`（id 6=postForm、7=post、8=get、9=exchange）→ `Lhj3` 任务 → `Lrj3.O` → `Lxs1.c`（XR 的 HTTP funnel，OkHttp）。`Lc13` 是混淆后的 OkHttpClient（Builder 字段与 OkHttpClient 一一对应），`Ldm3` 是 RealCall（含 Sec-WebSocket-* 字串），`Ltq3` 是 Request。OkHttp 不以 okhttp3 包名出现在 dex 里（类名全被 R8 混淆成单字母），但结构与字串是 OkHttp 无疑。不是 HttpURLConnection（dex 里 0 命中），不是 Ktor（0 命中），也不是 JS 引擎内建网络栈（Http 全局由 XR 的 Java 代码经 QuickJS wrapper 注入）。
- **挂哪两个点（只读不改）**：① `xs1.c` 的 before-hook 取请求，参数顺序（`Lhj3.s` 调用点 + `Ls6.i` 建 Request 的字段映射，双重实证）：arg0=URL、arg1=方法（GET/POST）、arg2=请求体、arg3=查询参数 Map、arg4=请求头 Map。② `es1.<init>` 的 before-hook 取响应（状态码、响应体、响应头 Map、Set-Cookie List）；`es1` 只在 `xs1.c` 里构造。`xs1.c` 是 suspend 函数，after-hook 里经常只能拿到 COROUTINE_SUSPENDED 拿不到响应，所以响应必须在 `es1` 构造点取。请求与响应用一条待定请求配对（XR 的 JS 引擎单线程，厂商调用是顺序的）；新请求到来时上一条还没等到响应，先按 status=-1（无响应）记一条，不丢记录。记录全文存（与 RPC/Mtop 一致，不做脱敏、不截断），index 里 kind 为 `http`、name 为 `<方法> <URL>`，文件 `http_<host>_<时间>_<序号>.js`。**抓取全量不动**，不加白名单、不采样、不关 hook；hook 安装与 ob/ii3 同一路（类加载卡点 + 重试），不调 `LauncherApplicationAgent.getInstance()`，不会触发 v2.0.3 那种死锁。

### v2.0.3（2026-12-02）：Mtop hook 改后台装，修死锁白屏

- **问题**：v2.0.2 只把写盘挪到了后台线程，但白屏的真凶不是写盘——是 `handleLoadPackage` 在主线程同步调 `tryHookMtop()`，它反射调 `LauncherApplicationAgent.getInstance()`，内部等框架初始化的 CountDownLatch，而框架初始化要等主线程走完 `handleBindApplication`，**死锁**。MIUI 慢应用告警 5 次采样主线程全停在 `CountDownLatch.await()`，进程 42 秒后被系统杀掉，一次 `Displayed` 都没有。v1.9 没有 Mtop hook 所以从不白屏。
- **修法**：`handleLoadPackage` 里删掉同步的 `tryHookMtop()` 调用，Mtop hook 只由 `scheduleRetry` 的后台线程装（每 10s/30s/60s/120s 重试，框架起来后自然装上）；`tryHookMtop` 里的 `getInstance()` + 取服务全程走带 10 秒超时的 daemon worker 线程，超时就放弃这次尝试、不拖住重试线程。异步写盘器保留；**抓取全量不动**，不加白名单、不采样、不关 hook。

### v2.0.2（2026-12-02）：后台写盘，修白屏（抓取全量不动）

- **问题**：v2.0 拿掉 RPC 白名单/上限 + 新加 Mtop hook 后，每一次 RPC/Mtop 调用都在调用线程上同步写盘（`writeFile` + `appendIndex`，全局锁）。支付宝启动时几百次 RPC/Mtop 很多在主线程上，累计写盘把主线程堵死 → 分身支付宝启动白屏（手机上装的 v2.0.1，关掉抓取模块才恢复）。
- **修法（只改写盘方式，不改抓的内容）**：`CaptureStore` 加后台单线程写盘器。所有 capture 入口（脚本/字节码/解码串/RPC/Mtop/xlight/H5/触发/点名册）只在调用线程做内存里的事（拼记录、算 md5、生成文件名、更新 dirBytes、拼 index 行文本），写文件 + 写 index 丢进队列立刻返回；后台线程按顺序写盘。队列有界（2000 条），满了调用线程按 200ms 切片等待再入队，**绝不丢记录**。**全量抓取一根汗毛没少**：RPC 全量、Mtop 全量（4 个 XR 家族前缀）、脚本/字节码/解码串/xlight/H5/触发全照 v2.0/v2.0.1 的量抓，不加白名单、不采样、不关 hook。

### v2.0.1（2026-12-02）：时间按系统时区显示

- **问题**：index 里记的时间是 UTC（写 index 的进程在支付宝内，默认时区是 UTC），App 直接把这个 UTC 时间显示出来，没转成本地时间——「最近 12-01 17:08」实际是今天凌晨 01:08，00:33 的 SFLBQFDC 抓取显示成「12-01 16:33」，看着像凌晨没抓到（东西其实全在）。
- **修法（自动跟随系统时区，不写死任何时区）**：显示侧读 index 里的 `time`（epoch 毫秒，本来就是对的），用 `TimeZone.getDefault()`（设备当前系统时区）格式化——「最近」、列表时间、详情时间都改成这个；排序也改按 epoch。写 index 侧（CaptureStore）读系统属性 `persist.sys.timezone` 拿当前系统时区来写 `timeStr`，读不到才退回默认时区。**代码里没有任何写死的时区**（没有 Asia/Shanghai、没有 GMT+8），换个时区的手机照样对。

### RPC 返回值抓取（v1.6，v2.0 全量）

`ob.F` 是 XR 的共享 RPC 执行入口（requestString 家族最终都走它），返回值就是原始响应 JSON。v2.0 起**不再设白名单**，全部 op 都抓：

- `com.alipay.antorchard.refinedOperation`（农场多阶段任务）
- `com.alipay.adtask.biz.mobilegw.service.interaction.create` / `.finish`（广告互动）
- `com.alipay.adexchange.ad.facade.xlightPlugin`（v1.8：xlight 广告 facade，响应里的 `playingResult.playingBizId` 是 xlight 任务 id 的唯一来源）
- 以及 XR 调用的其他全部 op（`finishTask`、`receiveTaskAward`、`doFarmTask`、`queryCallAppSchema`、`orchardListTask`、`orchardIndex`、`promoprod.play.trigger` 等——点名册实证 XR 一天调 291 个不同 op）

每条记录一个 JSON 文本文件：`rpc_<op>_<时间戳>_<序号>.js`，内容为 `{"op","params","meta","response"}`（params 是脚本侧入参外包一层 `[{...}]` 的线上传输体；meta 是请求对象里的附加串；response 是原始响应 JSON），**全文存，不截断**。index 里 kind 为 `rpc`、name 为 op，App 列表里可见，点开即全文。

量级控制（v2.0）：白名单、单 op 每日 200 条、每日 RPC 总量 20MB、单条 256KB、响应 200KB、入参 20KB、附加串 1KB 的截断/上限全部去掉，只由容量上限控制。

- 同一次调用即使响应相同也算独立事件（不做 MD5 去重）

注意：只能抓到模块启用后 XR 实际执行过的脚本；之前跑过的不会回溯。XR 每次启动会重新下载脚本，覆盖面一两天内会慢慢补全。

## 安装步骤（测试机）

1. 安装本仓库 Actions 构建的 `app-debug.apk`。
2. 在 LSPosed 里启用「XR脚本抓取」，作用域只勾支付宝，重启支付宝。
3. 在 XR 里跑一轮任务（或等它自己定时跑）。
4. 打开「XR脚本抓取」App：点「刷新」看列表，点一条查看全文。
   - 首次打开需要授予「所有文件访问权限」（Android 13 读该目录必需），按提示去设置里开。
   - 顶部是动态生成的标签 chips（业务 / 类型 / 来源 / 接口），点 chip 筛选，支持多选组合；顶部统计分项显示各类数量、占用与最近时间。
   - 点一个 `.bin` 会弹出选择：**解码查看**（本机直接反汇编成可读代码，存成同名
     `.dis.txt`，下次点开直接看）或查看原始 hex。`.dis.txt` 是文本，点开直接看全文。
   - rpc/mtop 点开即完整 JSON；xlight/h5/trigger 点开看详情。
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

**不要用本地手工 aapt2 链出包（2026-12-09 教训）。** 本机 Gradle daemon
起不来（内存不足），曾改走 javac + aapt2 + d8 手工链，结果连出三处缺口，
都在实机上才暴露：

1. 库的 `R` 类没生成：aapt2 链接只编了应用自己的资源，cardview /
   material / appcompat 的 `R` 类没进包。`CardView` 一构造就
   `NoClassDefFoundError: androidx.cardview.R$attr`，点设置直接闪退。
2. assets 没打进包：`assets/quickjs-opcode.h` 和 `assets/xposed_init`
   都不在 APK 里。`.bin` 解码一开始就失败（读不到操作码表）；更严重的是
   `xposed_init` 缺失会让模块在支付宝重启后无法加载。
3. Material + AppCompat 资源合并不了：两个库都有同名 `SearchView`
   styleable，`--auto-add-overlay` 合并冲突；不用 overlay 也冲突。
   库资源的包隔离只有 AGP 处理得了，手工 aapt2 链拼不出来。

所以出包只走 CI。本地只做 `javac` 编译检查（Java 语法/API 对不对），
布局和资源合并由 CI 的 Gradle 验证。换 Material 组件时注意：布局里
改了控件类型，Java 里对应的字段类型要一起改（例如横幅从 `LinearLayout`
改成 `MaterialCardView` 后，字段仍写 `LinearLayout` 会在启动时
`ClassCastException` 闪退）。
