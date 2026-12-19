package com.tim.xrscriptcapture;

import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import dalvik.system.BaseDexClassLoader;
import dalvik.system.DexFile;
import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.IXposedHookZygoteInit;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * LSPosed module entry: captures XRadiant cloud-delivered JS scripts.
 *
 * Scope: com.eg.android.AlipayGphone only (see xposedscope in the manifest).
 * XR's classes live under a child classloader, invisible to this module's own
 * loader and to the app loader, so we watch the class-loading choke points
 * and install the real hooks the moment each target class is defined. Every
 * hook body is guarded so a failure can never crash the host app.
 *
 * v1.1 history: hooking only ClassLoader.loadClass (installed in
 * handleLoadPackage, then in initZygote) captured nothing — the six target
 * classes were never seen by loadClass nor by findClass(appLoader), even
 * while XR ran task rounds. Either XR loads its engine before our hook is
 * installed, or its loader bypasses ClassLoader.loadClass. v1.2 therefore
 * watches every choke point (loadClass, findClass, loadClassBinaryName,
 * forName, defineClass) and, whenever any of them fires with a foreign
 * loader, tries to resolve the targets through that loader (loader
 * discovery). Short obfuscated class names are logged so the loading
 * pattern is visible in the LSPosed log.
 *
 * v1.3: the host check no longer caches a "no" verdict (a false value
 * computed too early would silence every hook), the first loadClass fires
 * are logged as proof the hooks execute, already-loaded classes are also
 * looked up through every thread's context classloader, and every log line
 * is mirrored to status.log for the app's diagnostics view.
 *
 * v1.4: the choke-point "saw ..." lines now fire only for the six target
 * classes (before, every short obfuscated name flooded status.log with
 * hundreds of lines). The bytecode disassembler moved into the app itself
 * (QbcDisassembler), so a .bin can be decoded on-device from the list.
 *
 * v1.6: seventh target "ob" — XR's shared RPC executor
 * ob.F(ob, g64, jv3, long, int): String. requestString / requestStringAll
 * all funnel through it; the jv3 request object carries
 * op (field a), the [{params}] wire body (field b) and an extra string
 * (field c); the return value is the raw response JSON. Only whitelisted
 * ops are recorded (CaptureStore.RPC_OP_WHITELIST), with per-op daily
 * caps, so the hook itself stays cheap: field a is read first and
 * non-whitelisted calls return before touching anything else.
 * （v1.6–v1.9 的行为；v2.0 已去掉白名单与上限，见下。）
 * （注：v1.6 注释原先写 "Mtop paths also funnel through it"，实证是错的——
 * 点名册里 mtop 是 0 条，Mtop 不走 ob.F；v2.0 起 Mtop 由独立 hook 抓。）
 *
 * v2.0: the whitelist is gone (ob.F now captures every op; volume is
 * controlled by the directory capacity setting instead), and a new Mtop
 * hook was added — XR's handleTask reporting (notifyAlipayTaskFinish,
 * taobaolife.get) goes through Mtop, never through ob.F (the census
 * shows 0 mtop ops). The Mtop entry is MtopService.syncRequestFastJson
 * (same method the Sesame-m-mod MtopCaller uses), filtered to XR's four
 * Mtop API families; see tryHookMtop. H5 URL marker filtering is gone
 * too (all URLs recorded, 60 s per-URL throttle kept).
 *
 * v2.0.4: a vendor HTTP hook was added — XR's JS Http.get/post/postForm/
 * exchange calls go through xs1.c (OkHttp, obfuscated) and the response
 * is wrapped in es1 (constructed only in xs1.c); see hookXs1/hookEs1.
 * The capture tool previously recorded scripts + RPC + Mtop but NOT the
 * raw HTTP requests to third-party vendors (gamesapi2/aslk2018 was 0
 * entries in the 1613-entry fresh-account index even though XR's forest
 * run did a vendor login + 10 submits). The hook captures every vendor
 * request/response it sees (no whitelist, no sampling); see
 * CaptureStore.noteHttpRequest/captureHttpResponse.
 *
 * v2.0.46: 3.7.6 专用脚本点（nn4/p01/qexec/qce/h25/f14 旧名）下线；
 * 脚本走 sealed + xr40sealed 四件套，pw0.y 为解码字符串点。
 * 完善项9: qj3（getModuleBytecode，qj3/n44 两路）与 sealedForceMiss
 * （强制冷 miss）已证无效，下线——不再注册/不再改返回值，名册键与历史
 * 计数保留、开关强制关（CaptureStore.isRetiredHookPoint）；n44 只挂
 * getSealedModule（sealed）。pw0/mtop/ii3（xlight）/m_ok（OkHttp）
 * 未证实，默认关（名册默认值），手动开仍注册。
 *
 * v2.0.6: hook categories can be toggled (hooks.json in the capture dir,
 * written by the app's UI, read here at install time). maybeHookClass
 * skips installing a class whose category is disabled, tryHookMtop
 * skips Mtop when disabled, and the retry summary no longer lists
 * disabled categories as "still not loaded". Default is all enabled
 * (full capture unchanged); a change takes effect on the next Alipay
 * restart, since hooks install at class-load time.
 *
 * v2.0.8: gr 小程序 hook 移植（MiniProgramCaptureHook，30 个目标类，6 个新点
 * m_ok/m_ws/m_api/m_h5/m_huc/m_js）；开关改为点级（pointForClass +
 * CaptureStore.isHookPointEnabled），categoryForClass 保留只用于重试汇总
 * 排除已关类别；QuickJS 只挂 executeSealed 与密封握手（sealed 守门）。
 */
public class HookEntry implements IXposedHookLoadPackage, IXposedHookZygoteInit {

    private static final String TAG = "[XRScriptCapture]";
    private static final String HOST_PKG = "com.eg.android.AlipayGphone";

    /** 已下线（完善项9）：只保留类名供点级守门标黑/日志，不再注册 hook。 */
    private static final String CLS_QJ3 = "qj3";
    private static final String CLS_RJ3 = "rj3";
    private static final String CLS_QJS = "com.whl.quickjs.wrapper.QuickJSContext";
    /** XR 共享 RPC 执行入口 ob.F（v1.6，见 hookOb）。 */
    private static final String CLS_OB = "ob";
    /** XR 的 JS 函数分发器 ii3.call（v1.7，见 hookIi3）：字段 a 是函数 id，
     * xlightPlugin：3.7.6 ii3 id=8，4.0 y24 id=13（dex 定版，8 是闲鱼续期；见
     * xlight-hook-diagnosis.md，v1.8 修正）。 */
    private static final String CLS_II3 = "ii3";
    /** 支付宝 Mtop 服务（v2.0，见 tryHookMtop）：XR 的 handleTask 上报走
     * Mtop，完全不经过 ob.F。入口是 MtopService.syncRequestFastJson，
     * 与 mod 的 MtopCaller 同一个方法。 */
    private static final String CLS_MTOP_SERVICE =
            "com.alipay.android.phone.mobilesdk.mtop.MtopService";
    /** XR 厂商 HTTP 执行入口 xs1.c（v2.0.4，见 hookXs1）：JS 的
     * Http.get/post/postForm/exchange 最终都调它（OkHttp，Lc13 是混淆后
     * 的 OkHttpClient，Ldm3 是 RealCall）。参数顺序（反汇编实证）：
     * arg0=URL，arg1=方法（GET/POST），arg2=请求体，arg3=查询参数 Map，
     * arg4=请求头 Map，arg5=OkHttpClient，arg6=续体。 */
    private static final String CLS_XS1 = "xs1";
    /** XR 厂商 HTTP 响应包装 es1（v2.0.4，见 hookEs1）：只在 xs1.c 里
     * 构造，构造参数就是响应本身：(状态码, 响应体, 响应头 Map, Set-Cookie
     * List)。 */
    private static final String CLS_ES1 = "es1";
    /** XR JS→原生 HTTP 桥 ri3.call（v2.0.9，见 hookRi3）：JS 的
     * Http.get/post/postForm/exchange 的原生入口，a 字段是方法区分码
     * （3=GET_ASSIST_LIST，4=postJson，5=put，6=postForm，7=post，
     * 8=get，9=exchange）。xs1.c 是它的下游；microfun/hnyc 在分身
     * 0 厂商包，xs1.c 已装却不触发，补 ri3.call 才能定性是 JS 没调
     * Http 还是下游没走 xs1.c。方法签名 call(Object[])。 */
    private static final String CLS_RI3 = "ri3";
    /** xs1.c 参数里 OkHttpClient 与续体的混淆类名（与 hookOb 解析 g64/jv3
     * 同一做法，从 XR 自己的 classloader 里按名解析）。 */
    private static final String CLS_C13 = "c13";
    private static final String CLS_DM0 = "dm0";
    /** XR 4.0.0 混淆新名（v2.0.35）：v2.0.46 起只保留 4.0 点与双版本仍有
     * 记录的点（qj3/rj3/ob/ii3/xs1/es1/ri3 旧名类仍挂，映射同一开关）。 */
    private static final String CLS_N44 = "n44";   // 4.0.0 的 qj3
    private static final String CLS_O44 = "o44";   // 4.0.0 的 rj3
    private static final String CLS_PW0 = "pw0";   // 解码字符串 pw0.y
    private static final String CLS_RD = "rd";     // 4.0.0 的 ob（方法 F→N）
    private static final String CLS_Y24 = "y24";   // 4.0.0 的 ii3（候选）
    private static final String CLS_Q32 = "q32";   // 4.0.0 的 xs1
    private static final String CLS_V22 = "v22";   // 4.0.0 的 es1
    private static final String CLS_I34 = "i34";   // 4.0.0 的 ri3（候选）
    /** XR 4.0.0 密封脚本（v2.0.35）：vo.d 是 AES-GCM 解密，nw4.r 是密封加载
     * 协程（解密后转 UTF-8 String），n44.getSealedModule 是密封模块加载。 */
    private static final String CLS_VO = "vo";
    private static final String CLS_NW4 = "nw4";
    /** v2.0.37：r86.w 是密封预取的拉取协程（nw4.r → r86.w → q32.j/l）。 */
    private static final String CLS_R86 = "r86";
    /** v2.0.38：QuickJSContext$3 是 n44 之外的另一个 BytecodeModuleLoader
     *（dex 实证：getSealedModule 读 resolver.resolve()）；两个类的
     * getSealedModule 都要挂（元数据+密文备份；强制冷 miss 已下线）。
     * mw4.b 返回 a42，a42.a 是 wn4，wn4.e 是密封 AES 密钥原文（dex 实证）。 */
    private static final String CLS_QJS3 = "com.whl.quickjs.wrapper.QuickJSContext$3";
    private static final String CLS_MW4 = "mw4";
    /** v2.0.39：d52.g(wc4) 返回 vt0（密封响应信封），d() 是 responseNonce、
     * e() 是 responseTimestamp，两项都进 vo.d 的 GCM AAD。 */
    private static final String CLS_D52 = "d52";
    /** v2.0.40 教训（2.0.41 修）：不要给 QuickJSContext 另起常量——CLS_QJS
     *（117 行）早就是这个类。另起 CLS_QJSCTX 与它同串，maybeHookClass 里
     * CLS_QJS 分支先匹配，KEM hook 的分支成死代码（2.0.40 真机实证：d52.g
     * 密文都存了，kem 钥匙一个没有，status.log 里连一行 performSealedHandshake
     * 都没有）。KEM hook 直接挂在 CLS_QJS 分支里，见 854 行。 */
    /** 系统 WebView（既是现有 H5 类，也是 gr 小程序类的 m_js 通道，见 maybeHookClass）。 */
    private static final String CLS_ANDROID_WEBVIEW = "android.webkit.WebView";
    private static final String CLS_FASTJSON_OBJECT = "com.alibaba.fastjson.JSONObject";
    private static final String CLS_LAA =
            "com.alipay.mobile.framework.LauncherApplicationAgent";

    private static final String[] TARGETS = {
            CLS_QJ3, CLS_RJ3, CLS_QJS, CLS_OB, CLS_II3,
            CLS_XS1, CLS_ES1, CLS_RI3, CLS_MTOP_SERVICE,
            // v2.0.35：XR 4.0.0 混淆新名（与 3.7.6 旧名并存，双版本兼容）。
            CLS_N44, CLS_O44, CLS_PW0, CLS_RD, CLS_Y24,
            CLS_Q32, CLS_V22, CLS_I34, CLS_VO, CLS_NW4, CLS_R86,
            CLS_QJS3, CLS_MW4, CLS_D52,
            // v2.0.8：gr 小程序 hook 的 30 个目标类（见 MiniProgramCaptureHook）
            "okhttp3.internal.connection.RealCall",
            "okhttp3.OkHttpClient",
            "com.alibaba.ariver.commonability.network.websocket.WebSocketBridgeExtension",
            "com.alibaba.ariver.commonability.network.websocket.WebSocketBridgeCallback",
            "com.alibaba.ariver.commonability.network.jsapi.NetworkBridgeExtension",
            "com.alibaba.ariver.jsapi.network.NetworkBridgeExtension",
            "com.alibaba.ariver.commonability.network.rpc.RpcBridgeExtension",
            "com.alibaba.ariver.commonability.network.rpc.TinyRpcBridgeExtension",
            "com.alibaba.ariver.commonability.network.rpc.TinyAppxRpcBridgeExtension",
            "com.alibaba.ariver.engine.common.bridge.internal.DefaultBridgeCallback",
            "com.alibaba.xriver.android.proxy.CRVNetworkProxy",
            "com.alibaba.xriver.android.proxy.CRVRequestProxy",
            "com.alipay.mobile.nebulacore.plugin.H5HttpPlugin",
            "com.alipay.mobile.common.transport.h5.H5NetworkManager",
            "com.alipay.mobile.common.transport.h5.H5HttpUrlResponse",
            "com.alipay.mobile.nebula.networksupervisor.H5NetworkSupervisor",
            "com.alipay.mobile.common.transport.http.HttpManager",
            "com.alipay.mobile.common.transport.http.HttpUrlRequest",
            "com.alipay.mobile.common.transport.http.HttpWorker",
            "com.alibaba.ariver.kernel.common.network.http.RVHttpRequest$Builder",
            "com.alibaba.ariver.kernel.common.network.http.RVHttpRequest",
            "com.alibaba.ariver.engine.common.bridge.dispatch.BridgeDispatcher",
            "com.alibaba.ariver.engine.api.bridge.model.NativeCallContext",
            "com.alibaba.ariver.engine.api.bridge.model.NativeCallContext$Builder",
            "com.alipay.mobile.nebulax.engine.api.network.AlipayNetwork",
            "com.alipay.mobile.nebulax.engine.api.network.AlipayRequest",
            "com.android.okhttp.internal.huc.HttpURLConnectionImpl",
            "android.webkit.WebView",
            "com.uc.webview.export.WebView"
    };

    // 2026-12-20 ANR 修：类加载卡点在任意线程上并发触发，noteLoader /
    // hookAlreadyLoaded 在 maybeHookClass 锁外读这两个集，原 HashSet /
    // IdentityHashMap 并发 add 不安全（可能死循环/丢元素）。改并发集；
    // ClassLoader 没重写 equals/hashCode，ConcurrentHashMap 的键比较与
    // 身份比较等价。hooked 的 add 仍只在 maybeHookClass 锁内做，语义不变。
    private static final Set<String> hooked =
            Collections.newSetFromMap(new java.util.concurrent.ConcurrentHashMap<String, Boolean>());
    private static final Set<ClassLoader> triedLoaders =
            Collections.newSetFromMap(new java.util.concurrent.ConcurrentHashMap<ClassLoader, Boolean>());
    private static volatile boolean hooksInstalled = false;
    /** Set in handleLoadPackage (which always runs in the app process with
     * the correct package). Never cache a "not host" verdict: a false value
     * computed too early (e.g. inherited from an earlier context) would
     * silence every hook forever. */
    private static volatile boolean hostAttached = false;
    private static volatile Boolean hostCache = null;
    /** Proves the choke-point hooks actually execute (first 3 fires logged). */
    private static final java.util.concurrent.atomic.AtomicInteger loadClassFires =
            new java.util.concurrent.atomic.AtomicInteger(0);
    /** Mtop hook 是否已装上（v2.0）；装不上时由 scheduleRetry 定期重试。 */
    private static volatile boolean mtopHooked = false;
    /** MiniProgramCaptureHook 是否已 install 过（v2.0.8，首次发现 gr 类时装）。 */
    private static volatile boolean miniInstalled = false;
    /** Mtop 类别被关掉时的提示只记一次（v2.0.6）。 */
    private static volatile boolean mtopDisabledLogged = false;

    /** Re-entry guard: our own loader-discovery calls must not re-trigger us. */
    private static final ThreadLocal<Boolean> inDiscovery = new ThreadLocal<Boolean>();

    @Override
    public void initZygote(IXposedHookZygoteInit.StartupParam startupParam) {
        installChokePointHooks();
    }

    @Override
    public void handleLoadPackage(final XC_LoadPackage.LoadPackageParam lpparam) {
        if (!HOST_PKG.equals(lpparam.packageName)) {
            return;
        }
        log("attached to " + lpparam.packageName + " (pid " + android.os.Process.myPid()
                + ") cmdline=" + readCmdline() + " host=" + isHostProcess());
        hostAttached = true;
        // 写盘线程的正当启动点之一：主进程包加载（status() 只入队不拉线程，
        // 否则 initZygote 的 log() 就会让 :push/:tools 等子进程全跑一遍
        // writerInit）。子进程等第一次真抓包时再由 enqueueTask 拉起。
        CaptureStore.startWriterForMainProcess();
        installChokePointHooks();
        hookAlreadyLoaded(lpparam.classLoader);
        // 注意：这里绝不能调 tryHookMtop()——它要取 LauncherApplicationAgent.getInstance()，
        // 内部等框架初始化的 CountDownLatch，而框架初始化要等主线程走完
        // handleBindApplication，死锁会把主线程卡死（白屏，v2.0.2 已证实）。
        // Mtop hook 只由 scheduleRetry 的后台线程装。
        scheduleRetry(lpparam.classLoader);
        startHeartbeat();
        // XR 4.0 四件套抓取（新增并入，原 hook 全保留）
        try { com.tim.xrscriptcapture.xr40.HookEntry4.installFrom(lpparam); } catch (Throwable t) { log("xr40 install: " + t); }
    }

    /** 心跳线程（v2.0.35）：每 60 秒刷新一次 hook_status.json 的 updated
     * 时间戳，证明 hook 还活着。UI 侧据此判新鲜度。daemon 线程，进程退出
     * 即停；写盘失败不抛（touchHookStatus 内部已吞异常）。 */
    private static void startHeartbeat() {
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                while (true) {
                    try {
                        Thread.sleep(60000);
                    } catch (InterruptedException e) {
                        return;
                    }
                    try {
                        CaptureStore.touchHookStatus();
                    } catch (Throwable ignored) {
                    }
                }
            }
        }, "XRScriptCapture-heartbeat");
        t.setDaemon(true);
        t.start();
    }

    /** True when this process is Alipay (main or any sub-process). */
    private static boolean isHostProcess() {
        if (hostAttached) {
            return true;
        }
        if (hostCache != null) {
            return hostCache;
        }
        boolean host = readCmdline().startsWith(HOST_PKG);
        if (host) {
            hostCache = Boolean.TRUE; // only a "yes" is cached
        }
        return host;
    }

    /** True only for the main Alipay process (cmdline exactly the package name). */
    private static boolean isMainProcess() {
        return HOST_PKG.equals(readCmdline());
    }

    private static String readCmdline() {
        try {
            java.io.FileInputStream fis = new java.io.FileInputStream("/proc/self/cmdline");
            byte[] buf = new byte[256];
            int n = fis.read(buf);
            fis.close();
            if (n > 0) {
                return new String(buf, 0, n, "UTF-8").trim();
            }
        } catch (Throwable ignored) {
        }
        return "";
    }

    private static boolean isTarget(String name) {
        for (String t : TARGETS) {
            if (t.equals(name)) {
                return true;
            }
        }
        return false;
    }

    private static void noteLoader(ClassLoader loader) {
        if (loader == null || !isHostProcess()) {
            return;
        }
        if (!triedLoaders.add(loader)) {
            return; // already tried this loader
        }
        log("discovered loader " + loader.getClass().getName() + "@"
                + Integer.toHexString(System.identityHashCode(loader)));
        if (Boolean.TRUE.equals(inDiscovery.get())) {
            return;
        }
        inDiscovery.set(Boolean.TRUE);
        try {
            for (String name : TARGETS) {
                if (hooked.contains(name)) {
                    continue;
                }
                try {
                    Class<?> clazz = Class.forName(name, false, loader);
                    log("resolved " + name + " via discovered loader");
                    maybeHookClass(clazz);
                } catch (Throwable ignored) {
                }
            }
            tryResolveWebView(loader);
        } finally {
            inDiscovery.set(Boolean.FALSE);
        }
    }

    /** WebView 类与 Nebula client 不在 TARGETS 里：同样按名解析，缺失跳过
     *（如 com.alipay.mywebview.sdk.WebView 不在 base.apk 里）。 */
    private static void tryResolveWebView(ClassLoader loader) {
        // v2.0.17：遍历整个 WEBVIEW_CLASSES（原来只写死前三项，加 UC WebView
        // 后会漏掉第四项）。
        java.util.List<String> names = new java.util.ArrayList<String>();
        for (String c : WEBVIEW_CLASSES) {
            names.add(c);
        }
        names.add(NEBULA_WEBVIEW_CLIENT_CLASS);
        for (String name : names) {
            if (hooked.contains(name)) {
                continue;
            }
            try {
                Class<?> clazz = Class.forName(name, false, loader);
                maybeHookClass(clazz);
            } catch (Throwable ignored) {
            }
        }
    }

    /** Install all class-loading choke-point hooks once per process. */
    private static synchronized void installChokePointHooks() {
        if (hooksInstalled) {
            return;
        }
        hooksInstalled = true;

        // 1. ClassLoader.loadClass(String, boolean)
        try {
            XposedHelpers.findAndHookMethod(ClassLoader.class, "loadClass",
                    String.class, boolean.class, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            try {
                                if (!isHostProcess()
                                        || Boolean.TRUE.equals(inDiscovery.get())) {
                                    return;
                                }
                                int n = loadClassFires.incrementAndGet();
                                Class<?> clazz = (Class<?>) param.getResult();
                                if (clazz != null) {
                                    if (n <= 3) {
                                        log("loadClass fired #" + n + ": " + clazz.getName());
                                    }
                                    if (isTarget(clazz.getName())) {
                                        log("saw loadClass " + clazz.getName() + " via "
                                                + param.thisObject.getClass().getName());
                                    }
                                    noteLoader((ClassLoader) param.thisObject);
                                    maybeHookClass(clazz);
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    });
            log("hook installed: ClassLoader.loadClass");
        } catch (Throwable t) {
            log("hook ClassLoader.loadClass failed: " + t);
        }

        // 2. BaseDexClassLoader.findClass(String) — every dex class definition
        // passes through here even when loadClass is overridden.
        try {
            XposedHelpers.findAndHookMethod(BaseDexClassLoader.class, "findClass",
                    String.class, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            try {
                                if (!isHostProcess()
                                        || Boolean.TRUE.equals(inDiscovery.get())) {
                                    return;
                                }
                                Class<?> clazz = (Class<?>) param.getResult();
                                if (clazz != null) {
                                    if (isTarget(clazz.getName())) {
                                        log("saw findClass " + clazz.getName() + " via "
                                                + param.thisObject.getClass().getName());
                                    }
                                    noteLoader((ClassLoader) param.thisObject);
                                    maybeHookClass(clazz);
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    });
            log("hook installed: BaseDexClassLoader.findClass");
        } catch (Throwable t) {
            log("hook BaseDexClassLoader.findClass failed: " + t);
        }

        // 3. DexFile.loadClassBinaryName — direct dex loads bypass loadClass.
        try {
            XposedHelpers.findAndHookMethod(DexFile.class, "loadClassBinaryName",
                    String.class, ClassLoader.class, List.class, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            try {
                                if (!isHostProcess()
                                        || Boolean.TRUE.equals(inDiscovery.get())) {
                                    return;
                                }
                                Class<?> clazz = (Class<?>) param.getResult();
                                if (clazz != null) {
                                    if (isTarget(clazz.getName())) {
                                        log("saw loadClassBinaryName " + clazz.getName());
                                    }
                                    noteLoader((ClassLoader) param.args[1]);
                                    maybeHookClass(clazz);
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    });
            log("hook installed: DexFile.loadClassBinaryName");
        } catch (Throwable t) {
            log("hook DexFile.loadClassBinaryName failed: " + t);
        }

        // 4. Class.forName(String, boolean, ClassLoader) — explicit lookups.
        try {
            XposedHelpers.findAndHookMethod(Class.class, "forName",
                    String.class, boolean.class, ClassLoader.class, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            try {
                                if (!isHostProcess()
                                        || Boolean.TRUE.equals(inDiscovery.get())) {
                                    return;
                                }
                                String name = (String) param.args[0];
                                Class<?> clazz = (Class<?>) param.getResult();
                                if (isTarget(name) && clazz != null) {
                                    noteLoader((ClassLoader) param.args[2]);
                                    maybeHookClass(clazz);
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    });
            log("hook installed: Class.forName/3");
        } catch (Throwable t) {
            log("hook Class.forName/3 failed: " + t);
        }

        // 5. ClassLoader.defineClass — the actual definition point.
        try {
            XposedHelpers.findAndHookMethod(ClassLoader.class, "defineClass",
                    String.class, byte[].class, int.class, int.class, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            try {
                                if (!isHostProcess()
                                        || Boolean.TRUE.equals(inDiscovery.get())) {
                                    return;
                                }
                                Class<?> clazz = (Class<?>) param.getResult();
                                if (clazz != null) {
                                    if (isTarget(clazz.getName())) {
                                        log("saw defineClass " + clazz.getName() + " via "
                                                + param.thisObject.getClass().getName());
                                    }
                                    noteLoader((ClassLoader) param.thisObject);
                                    maybeHookClass(clazz);
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    });
            log("hook installed: ClassLoader.defineClass");
        } catch (Throwable t) {
            log("hook ClassLoader.defineClass failed: " + t);
        }
    }

    /** Try to hook target classes that are already loaded (e.g. XR was first). */
    private static void hookAlreadyLoaded(ClassLoader cl) {
        java.util.Set<ClassLoader> loaders = new HashSet<>();
        if (cl != null) {
            loaders.add(cl);
        }
        try {
            loaders.add(Thread.currentThread().getContextClassLoader());
            loaders.add(ClassLoader.getSystemClassLoader());
            for (Thread t : Thread.getAllStackTraces().keySet()) {
                try {
                    loaders.add(t.getContextClassLoader());
                } catch (Throwable ignored) {
                }
            }
        } catch (Throwable ignored) {
        }
        for (ClassLoader loader : loaders) {
            if (loader == null) {
                continue;
            }
            for (String name : TARGETS) {
                if (hooked.contains(name)) {
                    continue;
                }
                try {
                    Class<?> clazz = XposedHelpers.findClass(name, loader);
                    log("proactively found already-loaded " + name + " via "
                            + loader.getClass().getName());
                    maybeHookClass(clazz);
                } catch (Throwable ignored) {
                    // Not loaded (yet) under this loader; the choke-point hooks
                    // will catch it when it loads.
                }
            }
            tryResolveWebView(loader);
        }
    }

    /** Re-try the proactive lookup a few times: XR may load its engine lazily. */
    private static void scheduleRetry(final ClassLoader cl) {
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    long[] delays = {10000, 30000, 60000, 120000};
                    for (long d : delays) {
                        Thread.sleep(d);
                        hookAlreadyLoaded(cl);
                        tryHookMtop(cl);
                        // v2.0.46：xr40 四件套 hook 随同一重试节奏补装
                        com.tim.xrscriptcapture.xr40.HookEntry4.retryInstall(cl);
                    }
                    StringBuilder missing = new StringBuilder();
                    for (String name : TARGETS) {
                        if (!hooked.contains(name)) {
                            // v2.0.6：用户在 hooks.json 里关掉的类别不算“缺失”。
                            String cat = categoryForClass(name);
                            if (cat != null && !CaptureStore.isHookEnabled(cat)) {
                                continue;
                            }
                            // v2.0.8：点级开关同理，点关掉的不算“缺失”。
                            String point = pointForClass(name);
                            if (point != null && !CaptureStore.isHookPointEnabled(point)
                                    && !CLS_N44.equals(name) && !CLS_Q32.equals(name)) {
                                continue;
                            }
                            if (isClassDisabled(name)) {
                                continue;
                            }
                            if (missing.length() > 0) {
                                missing.append(',');
                            }
                            missing.append(name);
                        }
                    }
                    if (missing.length() > 0) {
                        log("still not loaded after retries: " + missing);
                        // 诊断（v2.0.14）：红灯只给“装过但失败”的点（当前黄灯）。
                        // 从没加载过的点（灰灯）保持灰灯“未加载”，不标红——XR 类是
                        // 懒加载，120 秒内没走到那条路很正常，不是断开。
                        for (String name : TARGETS) {
                            if (!hooked.contains(name)) {
                                String cat = categoryForClass(name);
                                if (cat != null && !CaptureStore.isHookEnabled(cat)) {
                                    continue;
                                }
                                String point = pointForClass(name);
                                if (point != null && !CaptureStore.isHookPointEnabled(point)
                                        && !CLS_N44.equals(name) && !CLS_Q32.equals(name)) {
                                    continue;
                                }
                                if (isClassDisabled(name)) {
                                    continue;
                                }
                                if (point != null
                                        && CaptureStore.getHookPointState(point)
                                                == CaptureStore.HOOK_STATE_YELLOW) {
                                    CaptureStore.setHookPointState(point,
                                            CaptureStore.HOOK_STATE_RED,
                                            "not loaded after retries");
                                }
                            }
                        }
                    } else {
                        log("all target classes hooked");
                    }
                    if (!mtopHooked
                            && CaptureStore.getHookPointState("mtop")
                                    == CaptureStore.HOOK_STATE_YELLOW) {
                        log("Mtop hook still not installed after retries "
                                + "(MtopService not resolvable in this process)");
                        CaptureStore.setHookPointState("mtop", CaptureStore.HOOK_STATE_RED,
                                "not installed after retries");
                    }
                    // mtop 没装上时继续每 60 秒重试，直到装上。框架 ready 的时间不定，
                    // 之前 4 次（220 秒）就放弃，导致主进程里也一直灰灯；现在不设上限，
                    // 装上即停（60 秒睡一次，后台线程，开销可忽略）。
                    // mtop 未证实、默认关（完善项9）：点关时不为它无限重试。
                    while ((!mtopHooked && CaptureStore.isHookPointEnabled("mtop"))
                            || !com.tim.xrscriptcapture.xr40.HookEntry4.isInstalled()) {
                        Thread.sleep(60000);
                        tryHookMtop(cl);
                        com.tim.xrscriptcapture.xr40.HookEntry4.retryInstall(cl);
                    }
                } catch (Throwable ignored) {
                }
            }
        }, "XRScriptCapture-retry").start();
    }

    /** 目标类属于哪个 Hook 类别（v2.0.6，hooks.json 开关用）；未分类返回 null。
     * 脚本 = qj3/n44/QuickJS/pw0/密封类；
     * 触发 = rj3.E；RPC = ob.F；xlight = ii3.call；厂商 HTTP = xs1/es1；
     * H5 = 三种 WebView + Nebula client。 */
    private static String categoryForClass(String name) {
        if (CLS_QJ3.equals(name) || CLS_QJS.equals(name)
                || CLS_N44.equals(name) || CLS_PW0.equals(name)
                || CLS_VO.equals(name) || CLS_NW4.equals(name) || CLS_R86.equals(name)
                || CLS_QJS3.equals(name) || CLS_MW4.equals(name) || CLS_D52.equals(name)) {
            return CaptureStore.HOOK_SCRIPT;
        }
        if (CLS_RJ3.equals(name) || CLS_O44.equals(name)) {
            return CaptureStore.HOOK_TRIGGER;
        }
        if (CLS_OB.equals(name) || CLS_RD.equals(name)) {
            return CaptureStore.HOOK_RPC;
        }
        if (CLS_II3.equals(name) || CLS_Y24.equals(name)) {
            return CaptureStore.HOOK_XLIGHT;
        }
        if (CLS_XS1.equals(name) || CLS_ES1.equals(name) || CLS_RI3.equals(name)
                || CLS_Q32.equals(name) || CLS_V22.equals(name) || CLS_I34.equals(name)) {
            return CaptureStore.HOOK_HTTP;
        }
        if (isWebViewClass(name) || NEBULA_WEBVIEW_CLIENT_CLASS.equals(name)) {
            return CaptureStore.HOOK_H5;
        }
        return null;
    }

    /** 多点共用一个类的禁用判定。n44 只剩 sealed（qj3 已下线）、
     * q32=xs1+sealed、QuickJSContext=sealed+xr40sealed；都关才整类禁用。 */
    private static boolean isClassDisabled(String name) {
        if (CLS_N44.equals(name)) {
            return !CaptureStore.isHookPointEnabled("sealed");
        }
        if (CLS_Q32.equals(name)) {
            return !CaptureStore.isHookPointEnabled("xs1")
                    && !CaptureStore.isHookPointEnabled("sealed");
        }
        if (CLS_QJS.equals(name)) {
            return !CaptureStore.isHookPointEnabled("sealed")
                    && !CaptureStore.isHookPointEnabled("xr40sealed");
        }
        return false;
    }

    /** 类名 → hooks.json 点 key（maybeHookClass 点级守门用）；多点共用类
     * 返回主点，另一部分在 maybeHookClass 内单独守门；未知类返回 null。 */
    private static String pointForClass(String name) {
        // n44/qj3 主点 qj3（已下线，强制关，只用于标黑/排除缺失判定）；
        // n44.getSealedModule 归 sealed，maybeHookClass 内单独守门。
        // q32 主点 xs1（c）；j/l 预取归 sealed。
        if (CLS_N44.equals(name) || CLS_QJ3.equals(name)) {
            return "qj3";
        }
        if (CLS_O44.equals(name) || CLS_RJ3.equals(name)) {
            return "rj3";
        }
        if (CLS_PW0.equals(name)) {
            return "pw0";
        }
        if (CLS_RD.equals(name) || CLS_OB.equals(name)) {
            return "ob";
        }
        if (CLS_Y24.equals(name) || CLS_II3.equals(name)) {
            return "ii3";
        }
        if (CLS_Q32.equals(name) || CLS_XS1.equals(name)) {
            return "xs1";
        }
        if (CLS_V22.equals(name) || CLS_ES1.equals(name)) {
            return "es1";
        }
        if (CLS_I34.equals(name) || CLS_RI3.equals(name)) {
            return "ri3";
        }
        if (CLS_VO.equals(name) || CLS_NW4.equals(name) || CLS_R86.equals(name)
                || CLS_QJS3.equals(name) || CLS_MW4.equals(name) || CLS_D52.equals(name)) {
            return "sealed";
        }
        if (CLS_MTOP_SERVICE.equals(name)) {
            return "mtop";
        }
        if (isWebViewClass(name) || NEBULA_WEBVIEW_CLIENT_CLASS.equals(name)) {
            return "h5";
        }
        // QuickJSContext 类级无单点（sealed + xr40sealed 分开守门）。
        // gr 30 类按通道（映射单一来源在 MiniProgramCaptureHook.pointKeyForClass）。
        return MiniProgramCaptureHook.pointKeyForClass(name);
    }

    /** gr 小程序分支：首次发现调 install（挂全部已加载的 gr 类），之后按类调
     * onClassLoaded。point 为 null 时不守门；点关时只记一行跳过。 */
    private static void hookMiniClass(Class<?> clazz, String point) {
        if (point != null && !CaptureStore.isHookPointEnabled(point)) {
            log("hook skipped (disabled in hooks.json): " + clazz.getName() + " [" + point + "]");
            return;
        }
        if (!miniInstalled) {
            miniInstalled = true;
            MiniProgramCaptureHook.install(clazz.getClassLoader());
            log("MiniProgramCaptureHook installed");
        } else {
            MiniProgramCaptureHook.onClassLoaded(clazz);
        }
    }

    /**
     * maybeHookClass 的锁外预过滤（2026-12-20 ANR 修，根因一）。
     *
     * 旧版 5 个类加载卡点（loadClass / findClass / loadClassBinaryName /
     * forName / defineClass）加载完任何类都进 maybeHookClass 的全局锁，
     * 持锁线程在锁里同步写 status.log 卡在 openat，全进程类加载全堵在
     * 后面（Sesame 初始化、支付宝自己的线程一起堵）。现在非目标类在
     * 锁外直接返回，连锁都不碰。
     *
     * 等价性（过滤条件 = 旧版「进锁后会做事」的条件，逐分支对过
     * maybeHookClassLocked 全文与全部调用点）：
     * - isWebViewClass：第一个分支（h5 + m_js 双通道），含 TARGETS 之外
     *   的 APWebView / mywebview（tryResolveWebView 按名解析进来）。
     * - MiniProgramCaptureHook.isTargetClass：第二个分支（gr 目标集，
     *   精确类名 HashSet，无前缀/特征匹配）。
     * - pointForClass(name) != null：覆盖其余全部有副作用的类。显式
     *   hook 分支里 n44/q32（多点共用，point=qj3/xs1，n44.getSealedModule
     *   在锁内单独按 sealed 守门）、rj3/o44、pw0、ob/rd、ii3/y24、
     *   xs1、es1/v22、ri3/i34、vo/nw4/r86/QuickJSContext$3/mw4/d52、
     *   MtopService、APWebViewClient 都有点 key；没有显式分支但有点
     *   key 的 qj3（已下线，黑灯 + 跳过日志）与 okhttp3.RealCall
     *   （OkHttp3 假名，在 pointKeyForClass 里
     *   归 m_ok、却不在 gr 目标集里，旧版会落 else 摘掉 hooked 再标
     *   黄/黑灯）也靠这一条放行，诊断副作用原样保留。
     * - CLS_QJS 单独列：QuickJSContext 是唯一有点外显式分支的类
     *   （sealed + xr40sealed 分开守门，pointForClass 对它返回 null，
     *   KEM 握手与 HookEntry4.onQuickJsClass 都挂在这个分支里）。
     * 反过来，四条全不中的类旧版进锁后只会 hooked.add → 落 else →
     * hooked.remove，诊断段因 point==null 跳过，不写日志、不标灯、
     * 不装 hook——与锁外直接返回可观察行为完全一致。
     *
     * 没有按前缀/特征动态发现类的路径：TARGETS、WEBVIEW_CLASSES、
     * gr TARGET_CLASSES、pointForClass 全是精确类名，所以这里直接复用
     * 原判定函数本身（不另抄一份名单，以后加目标类只改原处、过滤自动
     * 跟上）。代价是每个非目标类要跑几十次字符串 equals（长度不同
     * 即刻失败），比排一把可能卡在磁盘上的锁便宜几个数量级。
     */
    private static boolean isMaybeHookTarget(String name) {
        return isWebViewClass(name)
                || MiniProgramCaptureHook.isTargetClass(name)
                || CLS_QJS.equals(name)
                || pointForClass(name) != null;
    }

    private static void maybeHookClass(Class<?> clazz) {
        if (clazz == null) {
            return;
        }
        String name = clazz.getName();
        if (!isMaybeHookTarget(name)) {
            return; // 非目标类：不进锁（等价性见 isMaybeHookTarget）
        }
        maybeHookClassLocked(clazz, name);
    }

    private static synchronized void maybeHookClassLocked(Class<?> clazz, String name) {
        if (!hooked.add(name)) {
            return; // already installed (or attempted) for this class
        }
        try {
            // v2.0.8：Hook 开关改为点级（hooks.json）。关掉的点不装；改动只在下次
            // 重启支付宝后生效（已装上的 hook 不会被中途拆掉）。
            if (isWebViewClass(name)) {
                // 系统 WebView 是双通道类：现有 H5（loadUrl/shouldInterceptRequest，
                // 点 h5）与 gr 页内 JS 注入（点 m_js）分别守门、分别装。
                if (CaptureStore.isHookPointEnabled("h5")) {
                    hookWebViewClass(clazz);
                    h5HookedClasses.add(name);
                    CaptureStore.setHookPointState("h5", CaptureStore.HOOK_STATE_GREEN,
                            "hooked " + h5HookedClasses);
                } else {
                    log("hook skipped (disabled in hooks.json): " + name + " [h5]");
                    CaptureStore.setHookPointState("h5", CaptureStore.HOOK_STATE_BLACK,
                            "disabled in hooks.json");
                }
                // m_js 扩到全部 WebView 类（AP/UC/mywebview 此前结构性死路）
                hookMiniClass(clazz, "m_js");
                return;
            }
            if (MiniProgramCaptureHook.isTargetClass(name)) {
                hookMiniClass(clazz, pointForClass(name));
                return;
            }
            String point = pointForClass(name);
            // v2.0.46：多点共用类（n44/q32/QuickJSContext）两部分都关才整类跳过；
            // 只关一部分时另一部分照装（n44.getSealedModule 归 sealed 不归 qj3，
            // q32.j/l 归 sealed 不归 xs1）。
            boolean multiPoint = CLS_N44.equals(name) || CLS_Q32.equals(name)
                    || CLS_QJS.equals(name);
            if (multiPoint && isClassDisabled(name)) {
                log("hook skipped (disabled in hooks.json): " + name);
                if (point != null) {
                    CaptureStore.setHookPointState(point, CaptureStore.HOOK_STATE_BLACK,
                            "disabled in hooks.json");
                }
                return;
            }
            if (!multiPoint && point != null && !CaptureStore.isHookPointEnabled(point)) {
                log("hook skipped (disabled in hooks.json): " + name + " [" + point + "]");
                // 诊断：点关了就是黑灯（未启用），排最后、不闪烁。
                CaptureStore.setHookPointState(point, CaptureStore.HOOK_STATE_BLACK,
                        "disabled in hooks.json");
                return;
            }
            if (CLS_N44.equals(name)) {
                // qj3.getModuleBytecode 已证无效下线（完善项9），不再注册；
                // n44 只挂 getSealedModule（sealed 点守门）。
                if (CaptureStore.isHookPointEnabled("sealed")) {
                    hookSealedModule(clazz);
                    CaptureStore.setHookPointState("sealed", CaptureStore.HOOK_STATE_GREEN,
                            "hooked n44.getSealedModule");
                } else {
                    log("hook skipped (disabled in hooks.json): n44.getSealedModule [sealed]");
                }
            } else if (CLS_QJS3.equals(name)) {
                // v2.0.38：另一个 BytecodeModuleLoader，同款密封加载逻辑。
                hookSealedModule3(clazz);
            } else if (CLS_RJ3.equals(name)) {
                hookRj3(clazz);
            } else if (CLS_O44.equals(name)) {
                hookRj3(clazz);
            } else if (CLS_QJS.equals(name)) {
                hookQuickJS(clazz);
                // KEM 握手 hook 也挂在这里（同一类，先匹配者胜，勿另起分支）。
                hookPerformSealedHandshake(clazz);
                // v2.0.46：xr40 四件套接类加载卡点，类一出现就补装（不再只靠
                // Application.onCreate 那一次尝试）。
                com.tim.xrscriptcapture.xr40.HookEntry4.onQuickJsClass(clazz);
            } else if (CLS_PW0.equals(name)) {
                hookPw0(clazz);
            } else if (CLS_OB.equals(name)) {
                hookOb(clazz);
            } else if (CLS_RD.equals(name)) {
                hookRd(clazz);
            } else if (CLS_II3.equals(name)) {
                hookIi3(clazz);
            } else if (CLS_Y24.equals(name)) {
                hookIi3(clazz);
            } else if (CLS_XS1.equals(name)) {
                hookXs1(clazz);
            } else if (CLS_Q32.equals(name)) {
                hookXs1(clazz);
            } else if (CLS_ES1.equals(name)) {
                hookEs1(clazz);
            } else if (CLS_V22.equals(name)) {
                hookEs1(clazz);
            } else if (CLS_RI3.equals(name)) {
                hookRi3(clazz);
            } else if (CLS_I34.equals(name)) {
                hookI34(clazz);
            } else if (CLS_VO.equals(name)) {
                hookVo(clazz);
            } else if (CLS_NW4.equals(name)) {
                hookNw4(clazz);
            } else if (CLS_R86.equals(name)) {
                hookR86(clazz);
            } else if (CLS_MW4.equals(name)) {
                // v2.0.38：mw4.b 会话密钥备份。
                hookMw4(clazz);
            } else if (CLS_D52.equals(name)) {
                // v2.0.39：d52.g 密封响应信封（nonce + 时间戳，供离线解密拼 AAD）。
                hookD52(clazz);
            } else if (CLS_MTOP_SERVICE.equals(name)) {
                hookMtopClass(clazz);
            } else if (NEBULA_WEBVIEW_CLIENT_CLASS.equals(name)) {
                hookClientClass(clazz);
            } else {
                hooked.remove(name); // not a target; allow a later re-check
            }
            // 诊断：装上了就是绿灯；没装上（hook 方法内部失败已摘掉）就是黄灯（重试中）。
            if (point != null && CaptureStore.isHookPointEnabled(point)) {
                if (hooked.contains(name)) {
                    CaptureStore.setHookPointState(point, CaptureStore.HOOK_STATE_GREEN,
                            "hooked " + name);
                } else {
                    CaptureStore.setHookPointState(point, CaptureStore.HOOK_STATE_YELLOW,
                            "install failed, retrying");
                }
            }
        } catch (Throwable t) {
            log("hook install failed for " + name + ": " + t);
        }
    }

    // ---- XR 4.0.0 密封脚本 hook（v2.0.35） ----
    //
    // vo.d(vo, vt0, wn4, ow4): byte[] — AES-GCM 密封解密（nw4.r 的唯一调用者）。
    // 解密产物是脚本原文的 UTF-8 字节（nw4.r 里直接 new String(bytes, UTF_8)），
    // 不是旧的 QuickJS 字节码。after-hook 里把字节按 UTF-8 转文本，像脚本的
    // 记 CaptureStore.captureXrScript（kind="xrs"，与旧 .bin 同属“XR脚本”分类）。
    private static void hookVo(final Class<?> clazz) {
        ClassLoader loader = clazz.getClassLoader();
        Class<?> vt0Class;
        Class<?> wn4Class;
        Class<?> ow4Class;
        try {
            vt0Class = Class.forName("vt0", false, loader);
            wn4Class = Class.forName("wn4", false, loader);
            ow4Class = Class.forName("ow4", false, loader);
        } catch (Throwable t) {
            log("hook vo.d failed: cannot resolve vt0/wn4/ow4: " + t);
            hooked.remove(CLS_VO);
            return;
        }
        try {
            XposedHelpers.findAndHookMethod(clazz, "d", clazz, vt0Class, wn4Class, ow4Class,
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            try {
                                byte[] data = (byte[]) param.getResult();
                                if (data == null || data.length == 0) {
                                    return;
                                }
                                String src = new String(data,
                                        java.nio.charset.StandardCharsets.UTF_8);
                                if (!looksLikeScript(src)) {
                                    return;
                                }
                                CaptureStore.captureXrScript("vo.d", "sealed", src);
                            } catch (Throwable ignored) {
                            }
                        }
                    });
            log("hooked vo.d (sealed script decrypt capture)");
        } catch (Throwable t) {
            log("hook vo.d failed: " + t);
            hooked.remove(CLS_VO);
        }
    }

    // nw4.r：密封加载协程，解密后把脚本原文包进 cd4（字段 h 是 String）返回。
    // 按名挂（r 的签名是协程形态，不按签名精确匹配，见 hookXs1 的 v2.0.12
    // 教训）。after-hook 里取 cd4.h，String 即脚本原文，像脚本的记
    // captureXrScript；h 不是 String（报错分支包的是 bd4）时跳过。
    private static void hookNw4(final Class<?> clazz) {
        int n = hookAllMethodsByName(clazz, "r", new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                try {
                    Object result = param.getResult();
                    if (result == null) {
                        return;
                    }
                    Object h = null;
                    try {
                        h = findField(result.getClass(), "h").get(result);
                    } catch (Throwable ignored) {
                    }
                    if (!(h instanceof String)) {
                        return;
                    }
                    String src = (String) h;
                    if (!looksLikeScript(src)) {
                        return;
                    }
                    CaptureStore.captureXrScript("nw4.r", "sealed", src);
                } catch (Throwable ignored) {
                }
            }
        });
        if (n > 0) {
            log("hooked nw4.r (sealed script source capture)");
        } else {
            log("hook nw4.r failed: no method named r");
            hooked.remove(CLS_NW4);
        }
    }

    // n44.getSealedModule(String): SealedModuleLoadResult — 密封模块加载。
    // before-hook 只记事件（模块名）。v2.0.37 补 after-hook：读返回值
    // 的 kind（FOUND / NOT_IN_SNAPSHOT / SEALED_FAILURE）与 payload
    // 元数据（taskId、taskRevision、sessionId、ciphertext/iv 长度），记
    // noteSealedModuleResult。字段形态已由 4.0.0 dex 实证
    // （SealedModuleLoadResult：kind/payload/reason；
    // SealedModulePayload：bytecodeFormatId/ciphertext/hostId/iv/
    // schemaVersion/sessionId/taskId/taskRevision）。缓存命中时这是唯一
    // 能看到载荷的点（vo.d 不跑）；预取失败时 kind 与 reason 告诉你断
    // 在哪。只记元数据，不记密文本身。归 sealed 点守门（v2.0.46 起不再归 qj3）。
    private static void hookSealedModule(Class<?> clazz) {
        try {
            XposedHelpers.findAndHookMethod(clazz, "getSealedModule", String.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            try {
                                String name = (String) param.args[0];
                                CaptureStore.logTrigger("n44.getSealedModule",
                                        name == null ? "" : name);
                            } catch (Throwable ignored) {
                            }
                        }

                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            try {
                                String module = param.args != null
                                        && param.args.length > 0
                                        && param.args[0] instanceof String
                                        ? (String) param.args[0] : null;
                                Object override = handleSealedModuleResult(
                                        "n44.getSealedModule", module, param.getResult());
                                probeManifestNames(param.thisObject);
                                if (override != null) {
                                    param.setResult(override);
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    });
            log("hooked n44.getSealedModule");
        } catch (Throwable t) {
            log("hook n44.getSealedModule failed: " + t);
        }
    }

    // QuickJSContext$3.getSealedModule（v2.0.38）：n44 之外的另一个
    // BytecodeModuleLoader，dex 实证读 resolver.resolve()；与 n44 同款
    // 处理（元数据记录 + 密文备份），只挂不改其余行为。
    private static void hookSealedModule3(Class<?> clazz) {
        try {
            XposedHelpers.findAndHookMethod(clazz, "getSealedModule", String.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            try {
                                String name = (String) param.args[0];
                                CaptureStore.logTrigger("qjs3.getSealedModule",
                                        name == null ? "" : name);
                            } catch (Throwable ignored) {
                            }
                        }

                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            try {
                                String module = param.args != null
                                        && param.args.length > 0
                                        && param.args[0] instanceof String
                                        ? (String) param.args[0] : null;
                                Object override = handleSealedModuleResult(
                                        "qjs3.getSealedModule", module, param.getResult());
                                if (override != null) {
                                    param.setResult(override);
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    });
            log("hooked qjs3.getSealedModule");
        } catch (Throwable t) {
            log("hook qjs3.getSealedModule failed: " + t);
            hooked.remove(CLS_QJS3);
        }
    }

    // ---- 清单只读探针（v2.0.72） ----
    // 目的只有一个：SportRecord.js 在不在当前会话清单里。12-11 的
    // manifest 244 里 AntSports 依赖表写着它、模块清单却没它那一行；
    // 补配置强制跑之前先看当前清单，免得宿主自己都拿不到还真报名。
    //
    // 链路（XR 4.0.0 dex 实证）：n44.a=o44，o44.u=rz3 闭包。
    // rz3.h=10 时 j 直接是 kk4 快照；h=8 时 j=yk4，快照在它的静态
    // 缓存 d 里（after-hook 时宿主自然调用已经把缓存填好，探针自己
    // 不触发任何加载）。kk4：b=manifestVersion、c=任务表（按 id，
    // 值 el4：e=scriptDependencies、f=scriptUnresolvedDependencies）、
    // d=模块表（按规范化模块名）、e=取数时刻。
    //
    // 只记名字：版本号、模块表键名、依赖名。零网络请求，不取密文、
    // 不解密、不执行模块、不调宿主任何方法（Map/List 只读迭代除外）。
    // 类名不写死——只认字段形状，XR 升级改了混淆名探针还能活；
    // 形状对不上记一行 miss 就安静失效，绝不带崩宿主。同清单进程内
    // 只记一次，免得每轮刷屏。
    private static final Set<String> manifestProbeSeen =
            Collections.newSetFromMap(new java.util.concurrent.ConcurrentHashMap<String, Boolean>());

    private static Object fieldOrNull(Object o, String name) {
        try {
            return findField(o.getClass(), name).get(o);
        } catch (Throwable t) {
            return null;
        }
    }

    /** kk4 形状：b/e 是 long、c/d 是 Map、模块表至少一个 .js 键。 */
    private static boolean looksLikeSnapshot(Object o) {
        if (o == null) return false;
        if (!(fieldOrNull(o, "b") instanceof Number)) return false;
        if (!(fieldOrNull(o, "e") instanceof Number)) return false;
        Object c = fieldOrNull(o, "c");
        Object d = fieldOrNull(o, "d");
        if (!(c instanceof java.util.Map) || !(d instanceof java.util.Map)) return false;
        for (Object k : ((java.util.Map<?, ?>) d).keySet()) {
            if (k instanceof String && ((String) k).endsWith(".js")) return true;
        }
        return false;
    }

    /** 依赖列表元素只取文件名形状的字符串（元素是 String 或带名字
     *  字段的小对象都认），其余一概不记。 */
    private static void collectDepNames(Object list, java.util.TreeSet<String> out) {
        if (!(list instanceof Iterable)) return;
        for (Object item : (Iterable<?>) list) {
            if (item instanceof String) {
                String s = (String) item;
                if (s.matches("[\\w.\\-]{1,80}")) out.add(s);
            } else if (item != null) {
                try {
                    for (java.lang.reflect.Field f : item.getClass().getDeclaredFields()) {
                        if (f.getType() != String.class) continue;
                        f.setAccessible(true);
                        Object v = f.get(item);
                        if (v instanceof String && ((String) v).endsWith(".js")
                                && ((String) v).length() <= 80) {
                            out.add((String) v);
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static void probeManifestNames(Object loader) {
        try {
            Object o44 = fieldOrNull(loader, "a");
            Object rz3 = o44 == null ? null : fieldOrNull(o44, "u");
            Object j = rz3 == null ? null : fieldOrNull(rz3, "j");
            Object snap = null;
            if (looksLikeSnapshot(j)) {
                snap = j;                       // h=10：快照直接在闭包里
            } else if (j != null) {
                // h=8：j=yk4，静态缓存 d 的值是 kk4。只读缓存，不调它的
                // 取数方法（那条路可能联网）。
                try {
                    java.lang.reflect.Field fd = findField(j.getClass(), "d");
                    if (java.lang.reflect.Modifier.isStatic(fd.getModifiers())) {
                        Object cache = fd.get(null);
                        if (cache instanceof java.util.Map) {
                            for (Object v : ((java.util.Map<?, ?>) cache).values()) {
                                if (looksLikeSnapshot(v)) { snap = v; break; }
                            }
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
            if (snap == null) {
                if (manifestProbeSeen.add("miss")) {
                    CaptureStore.status("manifest-probe: no snapshot shape found"
                            + " (closure=" + (rz3 == null ? "null"
                            : rz3.getClass().getName() + " h=" + fieldOrNull(rz3, "h"))
                            + ", j=" + (j == null ? "null" : j.getClass().getName()) + ")");
                }
                return;
            }
            long manifest = ((Number) fieldOrNull(snap, "b")).longValue();
            java.util.Map<?, ?> tasks = (java.util.Map<?, ?>) fieldOrNull(snap, "c");
            java.util.Map<?, ?> modules = (java.util.Map<?, ?>) fieldOrNull(snap, "d");
            java.util.TreeSet<String> moduleNames = new java.util.TreeSet<>();
            for (Object k : modules.keySet()) {
                if (k instanceof String) moduleNames.add((String) k);
            }
            // 任务表按 id 索引、值里没脚本名，所以 AntSports 靠它引用的
            // SportRecord.js 反认；同时记全部依赖名并集，看清单全貌。
            java.util.TreeSet<String> allDeps = new java.util.TreeSet<>();
            StringBuilder sport = new StringBuilder();
            for (java.util.Map.Entry<?, ?> en : tasks.entrySet()) {
                java.util.TreeSet<String> deps = new java.util.TreeSet<>();
                java.util.TreeSet<String> unresolved = new java.util.TreeSet<>();
                collectDepNames(fieldOrNull(en.getValue(), "e"), deps);
                collectDepNames(fieldOrNull(en.getValue(), "f"), unresolved);
                allDeps.addAll(deps);
                allDeps.addAll(unresolved);
                if (deps.contains("SportRecord.js") || unresolved.contains("SportRecord.js")
                        || deps.toString().contains("SportRecord")
                        || unresolved.toString().contains("SportRecord")) {
                    sport.append(" taskId=").append(en.getKey())
                            .append(" deps=").append(deps)
                            .append(" unresolved=").append(unresolved).append(';');
                }
            }
            String line = "manifest-probe: manifestVersion=" + manifest
                    + " modules(" + moduleNames.size() + ")=" + moduleNames
                    + " tasks=" + tasks.size()
                    + " sportRecordInModules=" + moduleNames.contains("SportRecord.js")
                    + " antSportsLike=[" + (sport.length() == 0 ? "none" : sport) + "]"
                    + " allDepNames=" + allDeps;
            if (manifestProbeSeen.add(line)) {
                CaptureStore.status(line);
            }
        } catch (Throwable ignored) {
            // 探针失败安静失效，宿主照常跑。
        }
    }

    /** getSealedModule after-hook 的共用处理（v2.0.38，n44 与 $3 共用）：
     * 读 Kind / 载荷元数据并记一行；FOUND 时存密文备份。强制冷 miss
     * 已证无效下线（完善项9），不再改返回值，一律返回 null 保持原结果。 */
    private static Object handleSealedModuleResult(String hookLabel, String module,
                                                   Object result) {
        try {
            if (result == null) {
                CaptureStore.noteSealedModuleResult(hookLabel, module,
                        "null", null, null, null, null, -1, -1);
                return null;
            }
            String kind = null;
            Object payload = null;
            String reason = null;
            try {
                Object k = findField(result.getClass(), "kind").get(result);
                kind = k == null ? null : String.valueOf(k);
            } catch (Throwable ignored) {
            }
            try {
                payload = findField(result.getClass(), "payload").get(result);
            } catch (Throwable ignored) {
            }
            try {
                Object r = findField(result.getClass(), "reason").get(result);
                reason = r instanceof String ? (String) r : null;
            } catch (Throwable ignored) {
            }
            String taskId = null;
            String taskRev = null;
            String sessionId = null;
            String hostId = null;
            int schemaVersion = -1;
            String formatId = null;
            byte[] cipher = null;
            byte[] iv = null;
            if (payload != null) {
                try {
                    Object t = findField(payload.getClass(), "taskId").get(payload);
                    taskId = t instanceof String ? (String) t : null;
                } catch (Throwable ignored) {
                }
                try {
                    Object t = findField(payload.getClass(), "taskRevision").get(payload);
                    taskRev = t instanceof String ? (String) t : null;
                } catch (Throwable ignored) {
                }
                try {
                    Object t = findField(payload.getClass(), "sessionId").get(payload);
                    sessionId = t instanceof String ? (String) t : null;
                } catch (Throwable ignored) {
                }
                try {
                    Object t = findField(payload.getClass(), "bytecodeFormatId").get(payload);
                    formatId = t instanceof String ? (String) t : null;
                } catch (Throwable ignored) {
                }
                // v2.0.70：hostId 是 AAD 五串第二串（旧版没读，
                // 共享模块拼不出 AAD 被滤在面板外）；schemaVersion
                // 一并存 sidecar。payload 构造顺序 dex 实证。
                try {
                    Object t = findField(payload.getClass(), "hostId").get(payload);
                    hostId = t instanceof String ? (String) t : null;
                } catch (Throwable ignored) {
                }
                try {
                    Object t = findField(payload.getClass(), "schemaVersion").get(payload);
                    schemaVersion = t instanceof Number ? ((Number) t).intValue() : -1;
                } catch (Throwable ignored) {
                }
                try {
                    Object c = findField(payload.getClass(), "ciphertext").get(payload);
                    cipher = c instanceof byte[] ? (byte[]) c : null;
                } catch (Throwable ignored) {
                }
                try {
                    Object v = findField(payload.getClass(), "iv").get(payload);
                    iv = v instanceof byte[] ? (byte[]) v : null;
                } catch (Throwable ignored) {
                }
            }
            CaptureStore.noteSealedModuleResult(hookLabel, module, kind,
                    reason, taskId, taskRev, sessionId,
                    cipher == null ? -1 : cipher.length,
                    iv == null ? -1 : iv.length);
            if (!"FOUND".equals(kind) || payload == null) {
                return null;
            }
            // 只读备份：每版存一次密文（只受 sealed 点守门）。
            CaptureStore.saveSealedCipher(module, taskId, taskRev, sessionId,
                    hostId, schemaVersion, cipher, iv, formatId);
            return null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    // mw4.b（v2.0.38）：密封会话密钥备份。mw4.b 返回 a42，a42.a 是 wn4，
    // wn4.e 是密封 AES 密钥原文（dex 实证）。只读不改：密钥非空时存一份
    // 到 sealed/keys/，日志里只记长度，绝不记密钥内容。mw4 可能有多个
    // 叫 b 的方法，after-hook 按结果类名 a42 过滤，其余重载直接放过。
    private static void hookMw4(final Class<?> clazz) {
        int n = hookAllMethodsByName(clazz, "b", new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                try {
                    Object result = param.getResult();
                    if (result == null
                            || !"a42".equals(result.getClass().getName())) {
                        return;
                    }
                    Object wn4 = null;
                    try {
                        wn4 = findField(result.getClass(), "a").get(result);
                    } catch (Throwable ignored) {
                    }
                    if (wn4 == null) {
                        return;
                    }
                    byte[] key = null;
                    String session = null;
                    try {
                        Object e = findField(wn4.getClass(), "e").get(wn4);
                        key = e instanceof byte[] ? (byte[]) e : null;
                    } catch (Throwable ignored) {
                    }
                    try {
                        Object b = findField(wn4.getClass(), "b").get(wn4);
                        session = b instanceof String ? (String) b : null;
                    } catch (Throwable ignored) {
                    }
                    if (key != null && key.length > 0) {
                        CaptureStore.saveSealedKey(session, key);
                    }
                    // v2.0.39：AAD 上下文（wn4.a + ow4.a/b/c）也存一份，
                    // 离线解密拼 AAD 用；密钥本身仍走 saveSealedKey。
                    try {
                        String wn4a = null;
                        Object a = findField(wn4.getClass(), "a").get(wn4);
                        wn4a = a instanceof String ? (String) a : null;
                        Object ow4 = findField(result.getClass(), "c").get(result);
                        String ow4a = null, ow4b = null, ow4c = null;
                        if (ow4 != null) {
                            Object oa = findField(ow4.getClass(), "a").get(ow4);
                            ow4a = oa instanceof String ? (String) oa : null;
                            Object ob = findField(ow4.getClass(), "b").get(ow4);
                            ow4b = ob instanceof String ? (String) ob : null;
                            Object oc = findField(ow4.getClass(), "c").get(ow4);
                            ow4c = oc instanceof String ? (String) oc : null;
                        }
                        CaptureStore.saveSealedContext(session, wn4a, ow4a, ow4b, ow4c);
                    } catch (Throwable ignored) {
                    }
                } catch (Throwable ignored) {
                }
            }
        });
        if (n > 0) {
            log("hooked mw4.b (sealed session key capture)");
        } else {
            log("hook mw4.b failed: no method named b");
            hooked.remove(CLS_MW4);
        }
    }

    /** v2.0.39：d52.g(wc4) 返回密封响应信封 vt0，after-hook 读 d()（responseNonce）
     * 与 e()（responseTimestamp），记到 sealed/vt0.jsonl，供离线解密拼 AAD。
     * v2.0.40 补：a()（密文 base64 串）与 c()（IV base64 串）也一起存——
     * vt0 本身就是拉取响应，vo.d 解它出 JS 源码；只存 nonce/时间戳没有密文，
     * Java AAD 那条路离线解不了。d52.g 只在预取成功（wc4 code=200）时返回 vt0，
     * 失败时抛异常、没有返回值，所以这里只处理正常返回。 */
    private static void hookD52(final Class<?> clazz) {
        int n = hookAllMethodsByName(clazz, "g", new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                try {
                    Object result = param.getResult();
                    if (result == null
                            || !"vt0".equals(result.getClass().getName())) {
                        return;
                    }
                    String nonce = null;
                    long timestamp = 0;
                    String ciphertext = null;
                    String iv = null;
                    try {
                        Object d = XposedHelpers.callMethod(result, "d");
                        nonce = d instanceof String ? (String) d : null;
                    } catch (Throwable ignored) {
                    }
                    try {
                        Object e = XposedHelpers.callMethod(result, "e");
                        timestamp = e instanceof Long ? (Long) e : 0;
                    } catch (Throwable ignored) {
                    }
                    try {
                        Object a = XposedHelpers.callMethod(result, "a");
                        ciphertext = a instanceof String ? (String) a : null;
                    } catch (Throwable ignored) {
                    }
                    try {
                        Object c = XposedHelpers.callMethod(result, "c");
                        iv = c instanceof String ? (String) c : null;
                    } catch (Throwable ignored) {
                    }
                    if (nonce != null && timestamp != 0) {
                        CaptureStore.noteSealedVt0(nonce, timestamp, ciphertext, iv);
                    }
                } catch (Throwable ignored) {
                }
            }
        });
        if (n > 0) {
            log("hooked d52.g (sealed vt0 nonce/timestamp/ciphertext capture)");
        } else {
            log("hook d52.g failed: no method named g");
            hooked.remove(CLS_D52);
        }
    }

    /** v2.0.40：QuickJSContext.performSealedHandshake(String, byte[], byte[], byte[],
     * long, long) 是公开 Java 方法，返回 SealedKemHandshakeResult；after-hook 读
     * getEncKey()（KEM 会话密钥，native executeSealed 解密封包用的钥匙，未必等于
     * mw4.b 的 wn4.e），存 sealed/keys/kem-<session>.key。第一个 String 参数当
     * session 名（若不是 String 则记 unknown，解密器按时间/全试配对）；密钥只落盘，
     * 不进 index、不进日志（日志只记长度）。
     * v2.0.42：同签名的 native 方法 kemHandshakeNative 也挂同一个 after-hook
     *（performSealedHandshake 内部就调它；Xposed 能 hook native 方法）。用户定：
     * 候选点有多个时先全挂上再排除。两次触发存的是同一把钥匙，saveSealedKemKey
     * 按 session 去重，重复触发无害。 */
    private static void hookPerformSealedHandshake(final Class<?> clazz) {
        // sealed 点守门（与 hookQuickJS 内 executeSealed 同款做法）；类级 hooked
        // 状态归 CLS_QJS 分支管，这里失败只记日志，不动 hooked 集合。
        if (!CaptureStore.isHookPointEnabled("sealed")) {
            log("hook skipped (disabled in hooks.json): QuickJSContext.performSealedHandshake [sealed]");
            return;
        }
        XC_MethodHook kemHook = new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                try {
                    Object result = param.getResult();
                    if (result == null
                            || !"com.whl.quickjs.wrapper.SealedKemHandshakeResult"
                                    .equals(result.getClass().getName())) {
                        return;
                    }
                    byte[] encKey = null;
                    try {
                        Object k = XposedHelpers.callMethod(result, "getEncKey");
                        encKey = k instanceof byte[] ? (byte[]) k : null;
                    } catch (Throwable ignored) {
                    }
                    if (encKey == null || encKey.length == 0) {
                        return;
                    }
                    String session = null;
                    try {
                        Object a0 = param.args != null && param.args.length > 0
                                ? param.args[0] : null;
                        session = a0 instanceof String ? (String) a0 : null;
                    } catch (Throwable ignored) {
                    }
                    CaptureStore.saveSealedKemKey(session, encKey);
                } catch (Throwable ignored) {
                }
            }
        };
        int n = hookAllMethodsByName(clazz, "performSealedHandshake", kemHook);
        int m = hookAllMethodsByName(clazz, "kemHandshakeNative", kemHook);
        if (n > 0) {
            log("hooked QuickJSContext.performSealedHandshake (sealed KEM encKey capture)");
        } else {
            log("hook performSealedHandshake failed: no such method");
        }
        if (m > 0) {
            log("hooked QuickJSContext.kemHandshakeNative (sealed KEM encKey capture, backup)");
        } else {
            log("hook kemHandshakeNative failed: no such method");
        }
    }

    // r86.w（v2.0.37）：密封预取的拉取协程（nw4.r → r86.w → q32.j/l），
    // 完成时返回 wc4（code / data / msg / symbolicCode）。after-hook
    // 只在完成那次调用记结果：挂起那次返回 COROUTINE_SUSPENDED，没有
    // code/msg 字段，跳过（与 hookNw4 同款挂起函数处理）；失败时看
    // code/msg/symbolicCode，比现在两眼一抹黑强。只读不改。归 sealed 点。
    private static void hookR86(final Class<?> clazz) {
        int n = hookAllMethodsByName(clazz, "w", new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                try {
                    Object result = param.getResult();
                    if (result == null) {
                        return;
                    }
                    int code = -1;
                    boolean hasCode = false;
                    try {
                        Object c = findField(result.getClass(), "code").get(result);
                        if (c instanceof Integer) {
                            code = (Integer) c;
                            hasCode = true;
                        }
                    } catch (Throwable ignored) {
                    }
                    if (!hasCode) {
                        return; // 挂起返回值或非 wc4，无字段可读
                    }
                    String msg = null;
                    String sym = null;
                    try {
                        Object m = findField(result.getClass(), "msg").get(result);
                        msg = m instanceof String ? (String) m : null;
                    } catch (Throwable ignored) {
                    }
                    try {
                        Object s = findField(result.getClass(),
                                "symbolicCode").get(result);
                        sym = s instanceof String ? (String) s : null;
                    } catch (Throwable ignored) {
                    }
                    String module = null;
                    if (param.args != null && param.args.length > 0
                            && param.args[0] instanceof String) {
                        module = (String) param.args[0];
                    }
                    CaptureStore.noteSealedFetch(module, code, msg, sym);
                } catch (Throwable ignored) {
                }
            }
        });
        if (n > 0) {
            log("hooked r86.w (sealed prefetch result capture)");
        } else {
            log("hook r86.w failed: no method named w");
            hooked.remove(CLS_R86);
        }
    }

    // QuickJSContext.executeSealed（v2.0.35，XR 4.0.0 密封执行入口）：
    // 2 个重载，参数含 5–6 个 String 与 2 个 byte[]。v2.0.37 勘误：
    // dex 实证 n34.a 传的是模块名/会话类短字段，脚本在密封 byte[] 里、
    // native 内解密，String 参数里没有脚本原文——这段 before-hook
    // 只是兜底扫一遍（够长且含 JS 标记才记），指望它抓原文是指望错了，
    // 真正的明文点是 vo.d / nw4.r。短的第一个 String 作名字。MD5 去重
    // 会把与 vo.d / nw4.r 同一份脚本的重复记掉。
    private static void hookExecuteSealed(Class<?> clazz) {
        int n = hookAllMethodsByName(clazz, "executeSealed", new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                try {
                    String name = "sealed";
                    for (Object arg : param.args) {
                        if (arg instanceof String) {
                            String s = (String) arg;
                            if (s.length() > 0 && s.length() < 80) {
                                name = s;
                                break;
                            }
                        }
                    }
                    for (Object arg : param.args) {
                        if (arg instanceof String) {
                            String s = (String) arg;
                            if (looksLikeScript(s)) {
                                CaptureStore.captureXrScript("QuickJS.executeSealed", name, s);
                            }
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
        });
        if (n > 0) {
            log("hooked QuickJS.executeSealed (" + n + " overloads)");
        } else {
            log("hook QuickJS.executeSealed failed: no method named executeSealed");
        }
    }

    /** 粗判一段文本是不是 JS 源码（vo.d / nw4.r / executeSealed 的入库门槛）：
     * 长度够、且含 JS 常见标记；解密失败或非脚本内容直接跳过，不记乱码。 */
    private static boolean looksLikeScript(String s) {
        if (s == null || s.length() < 100) {
            return false;
        }
        return s.contains("function") || s.contains("=>") || s.contains("require(")
                || s.contains("import ") || s.contains("export ")
                || s.contains("var ") || s.contains("const ") || s.contains("let ");
    }

    // rj3.E(rj3, String): trigger that runs a script by name. No bytes here,
    // just record the event so the index shows which scripts were triggered.
    private static void hookRj3(final Class<?> clazz) {
        XposedHelpers.findAndHookMethod(clazz, "E", clazz, String.class,
                new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        try {
                            String name = (String) param.args[1];
                            CaptureStore.logTrigger("rj3.E", name);
                        } catch (Throwable ignored) {
                        }
                    }
                });
        log("hooked rj3.E");
    }

    // QuickJSContext.executeSealed（密封执行入口）：只归 sealed 点守门
    //（v2.0.46 下线 qexec/qce，旧 execute/compile/evaluate 不再挂）。
    private static void hookQuickJS(Class<?> clazz) {
        if (CaptureStore.isHookPointEnabled("sealed")) {
            hookExecuteSealed(clazz);
            log("hooked QuickJSContext.executeSealed [sealed]");
        } else {
            log("hook skipped (disabled in hooks.json): QuickJS.executeSealed [sealed]");
        }
    }

    // pw0.y(long): XR 4.0 解码字符串，after-hook 记返回值（pw0 点，未证实、默认关；点关时 maybeHookClass 不注册）。
    private static void hookPw0(Class<?> clazz) {
        XposedHelpers.findAndHookMethod(clazz, "y", long.class,
                new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        try {
                            String out = (String) param.getResult();
                            if (out != null && out.length() > 20) {
                                CaptureStore.captureTextIndexOnly("pw0.y", "pw0.y#" + param.args[0], out);
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                });
        log("hooked pw0.y");
        CaptureStore.setHookPointState("pw0", CaptureStore.HOOK_STATE_GREEN, "hooked pw0.y");
    }

    // ob.F(ob, g64, jv3, long, int): String — XR 的共享 RPC 执行入口。
    // requestString / requestStringAll / requestStringNew / requestStringAllList
    // 四个 JS 全局函数（Lji3.call 的 case 0–3，另有 Mtop 等原生路径）最终都
    // 调它。jv3 请求对象（ctor (String, String, String) → 字段 a/b/c）：
    //   a = op（如 com.alipay.antorchard.refinedOperation）
    //   b = 入参体：脚本侧 params 字符串外包一层 [{...}]（Lta1.r/k 拼的）
    //   c = 附加串（未被网络层使用，随记录一并保存）
    // 返回值是原始响应 JSON 字符串。hook 在 after 里只读参数和返回值，
    // 绝不改任何东西；先读 a 做白名单判断，白名单外直接返回，字段 b/c
    // 与返回值只在白名单内才读。
    private static void hookOb(final Class<?> clazz) {
        ClassLoader loader = clazz.getClassLoader();
        Class<?> g64Class;
        Class<?> jv3Class;
        try {
            g64Class = Class.forName("g64", false, loader);
            jv3Class = Class.forName("jv3", false, loader);
        } catch (Throwable t) {
            log("hook ob.F failed: cannot resolve g64/jv3: " + t);
            hooked.remove(CLS_OB); // 允许重试循环稍后再试
            return;
        }
        final java.lang.reflect.Field fieldA;
        final java.lang.reflect.Field fieldB;
        final java.lang.reflect.Field fieldC;
        try {
            fieldA = jv3Class.getField("a");
            fieldB = jv3Class.getField("b");
            fieldC = jv3Class.getField("c");
        } catch (Throwable t) {
            log("hook ob.F failed: cannot resolve jv3 fields: " + t);
            hooked.remove(CLS_OB);
            return;
        }
        try {
            XposedHelpers.findAndHookMethod(clazz, "F", clazz, g64Class, jv3Class,
                    long.class, int.class, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            try {
                                Object req = param.args[2];
                                if (req == null) {
                                    return;
                                }
                                String op = (String) fieldA.get(req);
                                // 点名册（v1.7）：白名单判断之外，先记 op 名——字段映射
                                // 万一错了，这里能立刻看到 refinedOperation 到底走没走 ob.F。
                                CaptureStore.noteRpcOp(op);
                                // v2.0：不再设白名单，全部 op 都抓（量级由容量上限控制）。
                                String params = (String) fieldB.get(req);
                                String meta = (String) fieldC.get(req);
                                String resp = (String) param.getResult();
                                if (resp == null || resp.isEmpty()) {
                                    return;
                                }
                                CaptureStore.captureRpc("ob.F", op, params, meta, resp);
                            } catch (Throwable ignored) {
                            }
                        }
                    });
            log("hooked ob.F (requestString RPC capture)");
        } catch (Throwable t) {
            log("hook ob.F failed: " + t);
            hooked.remove(CLS_OB);
        }
    }

    // rd.N(rd, ht4, tg4, long, int): String — XR 4.0.0 的 ob.F（v2.0.35）。
    // 与 hookOb 同款：tg4 请求对象字段 a/b/c 与 jv3 同名同类型，返回值是原始
    // 响应 JSON。3.7.6 走 ob.F，4.0.0 走 rd.N，两路并存。
    private static void hookRd(final Class<?> clazz) {
        ClassLoader loader = clazz.getClassLoader();
        Class<?> ht4Class;
        Class<?> tg4Class;
        try {
            ht4Class = Class.forName("ht4", false, loader);
            tg4Class = Class.forName("tg4", false, loader);
        } catch (Throwable t) {
            log("hook rd.N failed: cannot resolve ht4/tg4: " + t);
            hooked.remove(CLS_RD);
            return;
        }
        final java.lang.reflect.Field fieldA;
        final java.lang.reflect.Field fieldB;
        final java.lang.reflect.Field fieldC;
        try {
            fieldA = tg4Class.getField("a");
            fieldB = tg4Class.getField("b");
            fieldC = tg4Class.getField("c");
        } catch (Throwable t) {
            log("hook rd.N failed: cannot resolve tg4 fields: " + t);
            hooked.remove(CLS_RD);
            return;
        }
        try {
            XposedHelpers.findAndHookMethod(clazz, "N", clazz, ht4Class, tg4Class,
                    long.class, int.class, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            try {
                                Object req = param.args[2];
                                if (req == null) {
                                    return;
                                }
                                String op = (String) fieldA.get(req);
                                CaptureStore.noteRpcOp(op);
                                String params = (String) fieldB.get(req);
                                String meta = (String) fieldC.get(req);
                                String resp = (String) param.getResult();
                                if (resp == null || resp.isEmpty()) {
                                    return;
                                }
                                CaptureStore.captureRpc("rd.N", op, params, meta, resp);
                            } catch (Throwable ignored) {
                            }
                        }
                    });
            log("hooked rd.N (requestString RPC capture)");
        } catch (Throwable t) {
            log("hook rd.N failed: " + t);
            hooked.remove(CLS_RD);
        }
    }

    // ii3/y24.call(Object[]): Object — XR 的 JS 函数分发器；字段 a 是函数 id，
    // xlightPlugin：3.7.6 ii3=8，4.0 y24=13（c34 注册+switch case13+b()→hx.M
    // 拼 com.alipay.adexchange.ad.facade.xlightPlugin，三处闭环；4.0 的 8 是
    // renewIdlefishSession）。旧注释：packed-switch key 8 的 case 里拼了
    // com.alipay.adexchange.ad.facade.xlightPlugin 的调用参数；v1.7 误写成 7，
    // 诊断见 xlight-hook-diagnosis.md，v1.8 修正）。
    // JS 侧调用 BaseTaskRpcCall.xlightPlugin(a, displayName,
    // '{"iepTaskSceneCode": "...","iepTaskType": "..."}')，返回 Boolean。
    // hook 在 after 里只读参数和返回值，绝不改任何东西；id 不匹配直接返回。
    // 判别值按类名分：y24=13，ii3=8。
    private static void hookIi3(final Class<?> clazz) {
        final java.lang.reflect.Field fieldA;
        try {
            fieldA = findField(clazz, "a");
        } catch (Throwable t) {
            log("hook ii3.call failed: cannot resolve field a: " + t);
            hooked.remove(clazz.getName()); // 允许重试循环稍后再试
            return;
        }
        try {
            XposedHelpers.findAndHookMethod(clazz, "call", Object[].class, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    try {
                        int wantId = CLS_Y24.equals(clazz.getName()) ? 13 : 8;
                        if (fieldA.getInt(param.thisObject) != wantId) {
                            return; // 只关心 xlightPlugin
                        }
                        Object[] args = (Object[]) param.args[0];
                        if (args == null || args.length < 3) {
                            return;
                        }
                        String json = args[2] instanceof String ? (String) args[2] : null;
                        String scene = extractJsonString(json, "iepTaskSceneCode");
                        String type = extractJsonString(json, "iepTaskType");
                        String argScene = args[0] instanceof String ? (String) args[0] : "";
                        String display = args.length > 1 && args[1] instanceof String
                                ? (String) args[1] : "";
                        CaptureStore.captureXlight(scene, type,
                                String.valueOf(param.getResult()), argScene, display);
                    } catch (Throwable ignored) {
                    }
                }
            });
            log("hooked " + clazz.getName() + ".call (xlightPlugin)");
        } catch (Throwable t) {
            log("hook ii3.call failed: " + t);
            hooked.remove(clazz.getName());
        }
    }

    // ---- 厂商 HTTP hook（v2.0.4） ----
    //
    // 为什么需要它：抓取工具原来只记 XR 脚本 + Alipay RPC + Mtop，不记
    // 发给第三方厂商的 HTTP 请求。2026-12-02 新账号抓取 index（1613 条）
    // 里 gamesapi2/aslk2018 是 0 条，尽管 XR 森林 12:25 那轮确实调了
    // 厂商登录 + 10 次上报——只有 XR 的代码（配方），没有它实际发出去的包。
    //
    // 哪一层（XR 3.7.6 dex + GameTask.js 反汇编，双重实证）：
    //   JS 的 Http.get/post/postForm/exchange → Lri3.call（id 6/7/8/9）
    //   → Lhj3 任务 → Lrj3.O → Lxs1.c（XR 的 HTTP  funnel，OkHttp）。
    //   Lc13 = 混淆后的 OkHttpClient（Builder 字段：ProxySelector、
    //   SocketFactory、SSLSocketFactory、X509TrustManager、超时、
    //   拦截器列表，与 OkHttpClient 一一对应）；Ldm3 = RealCall
    //   （含 Sec-WebSocket-* 字串）；Ltq3 = Request。OkHttp 不在 dex 里
    //   以 okhttp3 包名出现（类名全被 R8 混淆成单字母），但结构与字串
    //   是 OkHttp 无疑。不是 HttpURLConnection（dex 里 0 命中），不是
    //   Ktor（0 命中），也不是 JS 引擎内建网络栈（Http 全局由 XR 的
    //   Java 代码经 QuickJS wrapper 注入，方法体是 Lri3 → Lhj3 → Lxs1.c）。
    //
    // 挂哪两个点（只读不改）：
    //   ① xs1.c(String, String, String, Map, Map, c13, dm0) 的 before-hook：
    //      参数顺序（Lhj3.s 调用点 + Ls6.i 建 Request 的字段映射，双重
    //      实证）：arg0=URL，arg1=方法（GET/POST），arg2=请求体，arg3=查询
    //      参数 Map，arg4=请求头 Map。只读参数，不改返回值。
    //   ② es1.<init>(int, String, Map, List) 的 before-hook：es1 只在
    //      xs1.c 里构造，构造参数就是响应本身（状态码、响应体、响应头
    //      Map、Set-Cookie List）。xs1.c 是 suspend 函数，after-hook 里
    //      经常只能拿到 COROUTINE_SUSPENDED 拿不到响应，所以响应必须在
    //      es1 构造点取。请求与响应用 CaptureStore 的待定槽配对（XR 的
    //      JS 引擎单线程，厂商调用是顺序的）。
    //
    // 安装时机：与 ob/ii3 同一路——类加载卡点（loadClass/findClass/
    // loadClassBinaryName/forName/defineClass）+ hookAlreadyLoaded +
    // scheduleRetry 后台重试。安装本身只是 findAndHookMethod（改方法入
    // 口，不调业务代码、不取 LauncherApplicationAgent.getInstance()），
    // 不会触发 v2.0.3 那种 CountDownLatch 死锁；Mtop 的后台线程安装
    // 方式不变（tryHookMtop 仍只在 scheduleRetry 里调）。
    private static void hookXs1(final Class<?> clazz) {
        // v2.0.12: xs1 只有一个叫 c 的方法（jadx 第 111 行），用 hookAllMethodsByName
        // 按名挂，不解析 c13/dm0 参数类。c13 是 XR 混淆后的 OkHttpClient，dm0 是
        // Kotlin 协程 Continuation（挂起函数的回调/状态机），都不是 RealCall
        //（RealCall 是 dm3）。旧写法 Class.forName(c13/dm0) 在 XR 类还没进类加载器
        // 视野时抛 ClassNotFoundException，钩子装不上；按名挂则不依赖参数类加载。
        // v2.0.46 守门拆分：c 归 xs1 点，j/l（密封预取）归 sealed 点，
        // 与点名册说明对齐；只开 sealed 也能抓到 q32.j/l。
        boolean xs1On = CaptureStore.isHookPointEnabled("xs1");
        boolean sealedOn = CaptureStore.isHookPointEnabled("sealed");
        final String cLabel = clazz.getName() + ".c";
        int n = !xs1On ? -1 : hookAllMethodsByName(clazz, "c", new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                try {
                    String url = (String) param.args[0];
                    String method = (String) param.args[1];
                    String body = (String) param.args[2];
                    java.util.Map<?, ?> query =
                            (java.util.Map<?, ?>) param.args[3];
                    java.util.Map<?, ?> headers =
                            (java.util.Map<?, ?>) param.args[4];
                    CaptureStore.noteHttpRequest(url, method, body,
                            query, headers, cLabel);
                } catch (Throwable ignored) {
                }
            }
        });
        if (n > 0) {
            log("hooked " + cLabel + " (vendor HTTP request capture) [xs1]");
        } else if (n == 0) {
            log("hook " + cLabel + " failed: no method named c");
            hooked.remove(clazz.getName()); // 允许重试循环稍后再试
        } else {
            log("hook skipped (disabled in hooks.json): " + cLabel + " [xs1]");
        }
        // v2.0.37：q32.j/l 是密封预取（r86.w）实际走的入口——带 Type 的
        // 泛型版，参数（URL、方法、Type、Map、续体），c 只覆盖无 Type 的
        // 调用。按名挂；3.7.6 的 xs1 没有 j/l 方法，返回 0、无害。
        // 注意：j/l 是挂起函数，before-hook 在启动与每次续体时都会触发，
        // 同一请求可能记两次（pending 槽后写的盖先写的，内容相同）；
        // 响应不走 v22 构造器（走协程返回值 wc4，见 hookR86），pending
        // 槽会在下一条请求到来时按“无响应”刷掉，不丢记录。
        final XC_MethodHook prefetchHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                try {
                    if (param.args == null || param.args.length < 2) {
                        return;
                    }
                    String url = param.args[0] instanceof String
                            ? (String) param.args[0] : null;
                    String method = param.args[1] instanceof String
                            ? (String) param.args[1] : null;
                    if (url == null || url.isEmpty()) {
                        return;
                    }
                    StringBuilder body = new StringBuilder();
                    if (param.args.length > 2 && param.args[2] != null) {
                        body.append("type=").append(String.valueOf(param.args[2]));
                    }
                    if (param.args.length > 3 && param.args[3] != null) {
                        if (body.length() > 0) {
                            body.append(" | ");
                        }
                        body.append("map=").append(String.valueOf(param.args[3]));
                    }
                    String b = body.toString();
                    if (b.length() > 2000) {
                        b = b.substring(0, 2000) + "…(truncated)";
                    }
                    CaptureStore.noteHttpRequest(url, method, b, null, null, "q32.j/l");
                } catch (Throwable ignored) {
                }
            }
        };
        int nj = sealedOn ? hookAllMethodsByName(clazz, "j", prefetchHook) : 0;
        int nl = sealedOn ? hookAllMethodsByName(clazz, "l", prefetchHook) : 0;
        if (nj + nl > 0) {
            log("hooked q32.j/l (sealed prefetch HTTP request capture) [sealed]");
            CaptureStore.setHookPointState("sealed", CaptureStore.HOOK_STATE_GREEN,
                    "hooked q32.j/l");
        } else if (!sealedOn) {
            log("hook skipped (disabled in hooks.json): q32.j/l [sealed]");
        }
    }

    private static void hookEs1(final Class<?> clazz) {
        // v2.0.12: es1 只有一个构造器（jadx 第 15 行，(int, String, Map, List)），
        // 用 hookAllConstructors 按构造器挂，不按签名精确匹配，避免
        // NoSuchMethodError（旧写法 findAndHookConstructor 精确签名对不上）。
        try {
            XposedBridge.hookAllConstructors(clazz, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    try {
                        int status = (Integer) param.args[0];
                        String body = (String) param.args[1];
                        java.util.Map<?, ?> headers =
                                (java.util.Map<?, ?>) param.args[2];
                        java.util.List<?> setCookie =
                                (java.util.List<?>) param.args[3];
                        CaptureStore.captureHttpResponse(status, body,
                                headers, setCookie);
                    } catch (Throwable ignored) {
                    }
                }
            });
            log("hooked es1.<init> (vendor HTTP response capture)");
        } catch (Throwable t) {
            log("hook es1.<init> failed: " + t);
            hooked.remove(CLS_ES1);
        }
    }

    /** ri3.call(Object[])（v2.0.9，v2.0.16 加响应）：JS 的 Http.get/post/postForm/
     * exchange 的原生入口。a 字段是方法区分码（反汇编实证：
     * 3=GET_ASSIST_LIST，4=postJson，5=put，6=postForm，7=post，8=get，
     * 9=exchange）。before 记请求（JS 层调用意图：区分码 + 原始参数）；
     * after 记响应——ri3.call 经 rj3.O → ow3.L 同步跑完任务取结果返回，
     * 返回值就是响应体字符串（sb 任务里 xs1.e() 取 c13 + eq1.F() 执行，
     * 响应经 Q() 取出）。响应文件与请求文件同方法名、只差 _resp 后缀、
     * 序号+1，时间基本相同，可一一对上。xs1.c 不在厂商上报路径上（走
     * xs1.e()+eq1.F()），故响应不挂 xs1，挂 ri3.call 返回值。
     * 参数不强行解析（sb/bj3 构造器内部才拆 objArr），原样字符串化后截断，
     * URL/请求体/响应体肉眼可见即可。 */
    private static void hookRi3(final Class<?> clazz) {
        try {
            XposedHelpers.findAndHookMethod(clazz, "call", Object[].class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            try {
                                int disc = ri3Disc(param);
                                if (disc < 3 || disc > 9) {
                                    CaptureStore.noteSkipped("ri3:" + disc);
                                    return;
                                }
                                String methodName = ri3MethodName(disc);
                                Object[] args = (Object[]) param.args[0];
                                StringBuilder sb = new StringBuilder();
                                if (args != null) {
                                    for (int i = 0; i < args.length; i++) {
                                        if (i > 0) sb.append(" | ");
                                        String s;
                                        try {
                                            s = String.valueOf(args[i]);
                                        } catch (Throwable t) {
                                            s = "<unprintable>";
                                        }
                                        if (s != null && s.length() > 2000) {
                                            s = s.substring(0, 2000) + "…(truncated)";
                                        }
                                        sb.append("arg").append(i).append("=")
                                                .append(s);
                                    }
                                }
                                CaptureStore.noteRi3Call(disc, methodName,
                                        sb.toString());
                            } catch (Throwable ignored) {
                            }
                        }

                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            try {
                                int disc = ri3Disc(param);
                                if (disc < 3 || disc > 9) {
                                    return;
                                }
                                String methodName = ri3MethodName(disc);
                                String resp;
                                try {
                                    Object r = param.getResult();
                                    resp = r == null ? "<null>" : String.valueOf(r);
                                } catch (Throwable t) {
                                    resp = "<unprintable: " + t + ">";
                                }
                                if (resp != null && resp.length() > 4000) {
                                    resp = resp.substring(0, 4000) + "…(truncated)";
                                }
                                CaptureStore.noteRi3Response(disc, methodName, resp);
                            } catch (Throwable ignored) {
                            }
                        }
                    });
            log("hooked ri3.call (JS vendor HTTP bridge capture)");
        } catch (Throwable t) {
            log("hook ri3.call failed: " + t);
            hooked.remove(CLS_RI3);
        }
    }

    // i34.call(Object[])（XR 4.0.0 通用 JSCallFunction 分发器，disc=字段 a）：
    // dex 定版 HTTP disc：0 postMultipartBase64 / 9 postForm / 10 post /
    // 11 get / 12 exchange（arg0=方法,arg1=URL）/ 13 getBytesBase64；
    // 1 printStackTrace / 2 sleep / 3 separateLines / 4 startActivity /
    // 5 addTask / 6-8 HttpSettings 非厂商 HTTP，只计数不落盘（v2.0.69 降噪，
    // 此前全量记、噪声过半且 arg0 误作方法名）。
    private static void hookI34(final Class<?> clazz) {
        try {
            XposedHelpers.findAndHookMethod(clazz, "call", Object[].class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            try {
                                Object[] args = (Object[]) param.args[0];
                                int disc = ri3Disc(param);
                                if (!i34IsHttp(disc)) {
                                    CaptureStore.noteSkipped("i34:" + disc);
                                    return;
                                }
                                String methodName = i34MethodName(disc, args);
                                StringBuilder sb = new StringBuilder();
                                sb.append("case=").append(disc);
                                if (args != null) {
                                    for (int i = 0; i < args.length; i++) {
                                        if (i > 0) sb.append(" | ");
                                        String s;
                                        try {
                                            s = String.valueOf(args[i]);
                                        } catch (Throwable t) {
                                            s = "<unprintable>";
                                        }
                                        if (s != null && s.length() > 2000) {
                                            s = s.substring(0, 2000) + "…(truncated)";
                                        }
                                        sb.append("arg").append(i).append("=")
                                                .append(s);
                                    }
                                }
                                CaptureStore.noteRi3Call(disc, methodName, sb.toString());
                            } catch (Throwable ignored) {
                            }
                        }

                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            try {
                                Object[] args = (Object[]) param.args[0];
                                int disc = ri3Disc(param);
                                if (!i34IsHttp(disc)) {
                                    return;
                                }
                                String methodName = i34MethodName(disc, args);
                                String resp;
                                try {
                                    Object r = param.getResult();
                                    resp = r == null ? "<null>" : String.valueOf(r);
                                } catch (Throwable t) {
                                    resp = "<unprintable: " + t + ">";
                                }
                                if (resp != null && resp.length() > 4000) {
                                    resp = resp.substring(0, 4000) + "…(truncated)";
                                }
                                CaptureStore.noteRi3Response(disc, methodName, resp);
                            } catch (Throwable ignored) {
                            }
                        }
                    });
            log("hooked i34.call (JS vendor HTTP bridge capture, 4.0.0 candidate)");
        } catch (Throwable t) {
            log("hook i34.call failed: " + t);
            hooked.remove(CLS_I34);
        }
    }

    private static boolean i34IsHttp(int disc) {
        return disc == 0 || (disc >= 9 && disc <= 13);
    }

    /** i34 HTTP 方法名按 disc 定版；exchange 的 arg0 才是 HTTP 方法。 */
    private static String i34MethodName(int disc, Object[] args) {
        switch (disc) {
            case 0: return "postMultipartBase64";
            case 9: return "postForm";
            case 10: return "post";
            case 11: return "get";
            case 13: return "getBytesBase64";
            case 12:
                String m = (args != null && args.length > 0 && args[0] instanceof String)
                        ? (String) args[0] : "?";
                return "exchange:" + m;
            default: return "id_" + disc;
        }
    }

    /** ri3.call 的方法区分码（this.a 字段）。 */
    private static int ri3Disc(XC_MethodHook.MethodHookParam param) {
        try {
            java.lang.reflect.Field f =
                    findField(param.thisObject.getClass(), "a");
            Object v = f.get(param.thisObject);
            if (v instanceof Number) {
                return ((Number) v).intValue();
            }
        } catch (Throwable ignored) {
        }
        return -1;
    }

    /** ri3 方法区分码 → 方法名（v2.0.9 的映射，before/after 共用）。 */
    private static String ri3MethodName(int disc) {
        switch (disc) {
            case 3: return "GET_ASSIST_LIST";
            case 4: return "postJson";
            case 5: return "put";
            case 6: return "postForm";
            case 7: return "post";
            case 8: return "get";
            case 9: return "exchange";
            default: return "id_" + disc;
        }
    }

    /** getField 不到时退到 getDeclaredField + setAccessible（混淆字段未必 public）。 */
    private static java.lang.reflect.Field findField(Class<?> clazz, String name)
            throws Exception {
        try {
            return clazz.getField(name);
        } catch (NoSuchFieldException e) {
            java.lang.reflect.Field f = clazz.getDeclaredField(name);
            f.setAccessible(true);
            return f;
        }
    }

    // ---- Mtop hook（v2.0） ----
    //
    // 为什么需要它：XR 的 handleTask 上报（mtop.tmall.farm.orchard.task.
    // notifyAlipayTaskFinish、mtop.aplatform.taobaolife.get）走 Mtop，
    // 完全不经过 ob.F——点名册里 mtop 是 0 条。JS 侧 Mtop.requestData 是
    // 同步调用（返回值立刻取 .success，见 AlipayThirdJumpTask.js 反汇编），
    // 所以 XR 的包装必然调某个 Mtop 同步入口。mod 的 MtopCaller 已证实
    // MtopService.syncRequestFastJson(JSONObject) 在 Xposed 模块里可用，
    // 且返回 Pair（first/second）；这里 hook 同一个方法。
    //
    // 精度：MtopService 是支付宝全站共用的入口，支付宝自身也大量调它。
    // 只记 XR 的 4 个 Mtop API 家族（CaptureStore.MTOP_API_PREFIXES，
    // 反汇编实证的 17 个 mtop.* 接口分属其中），其余一律放过——hook 体
    // 先读 apiName 再判断，不碰参数与返回值。
    // 只读不改：after-hook，只读入参 JSONObject 与返回值，绝不改任何东西。
    // 时机：MtopService 在支付宝初始化后才可解析；解析不到时不报错，
    // 只由 scheduleRetry 的后台线程定期重试。handleLoadPackage 绝不能调这里：
    // getInstance() 内部等框架初始化的 CountDownLatch，主线程调它就是死锁
    // （白屏，v2.0.2 已证实）。即使在后台线程，getInstance() 也可能永久
    // park，所以解析全程走带 10 秒超时的 worker 线程，超时就放弃这次尝试。
    /** 沿父类链找一个单参方法（按名匹配，不按精确签名）。MtopService 的方法常
     * 声明在接口或父类上，实现类不重写，精确签名查找不到。 */
    private static java.lang.reflect.Method findSingleArgMethod(Class<?> clazz, String name) {
        Class<?> current = clazz;
        while (current != null) {
            for (java.lang.reflect.Method m : current.getDeclaredMethods()) {
                if (m.getName().equals(name) && m.getParameterTypes().length == 1) {
                    return m;
                }
            }
            current = current.getSuperclass();
        }
        for (java.lang.reflect.Method m : clazz.getMethods()) {
            if (m.getName().equals(name) && m.getParameterTypes().length == 1) {
                return m;
            }
        }
        return null;
    }

    /** Mtop 解析专用锁（2026-12-20 审计）：tryHookMtop 原是 static
     * synchronized，与 maybeHookClassLocked/installChokePointHooks 共用
     * HookEntry.class——resolver.join(10000) 等框架初始化时能把类加载
     * 锁占满 10 秒，全进程目标类加载都堵在后面。更糟的是 resolver 线程
     * 自己 Class.forName 触发卡点时也要这把类锁，等于自己等自己、
     * 10 秒超时必中。tryHookMtop 与类加载路径没有共享状态要护
     * （hooked 是并发集，它也不碰；mtopHooked/mtopDisabledLogged 只有
     * 这条重试路写），专用锁只防两次重试并发解析。 */
    private static final Object MTOP_LOCK = new Object();

    private static void tryHookMtop(final ClassLoader loader) {
        synchronized (MTOP_LOCK) {
            tryHookMtopLocked(loader);
        }
    }

    private static void tryHookMtopLocked(final ClassLoader loader) {
        if (mtopHooked || loader == null || !isHostProcess()) {
            return;
        }
        // MtopService 只在主进程里有；子进程（:push/:tools/…）里 getInstance()
        // 要么卡死要么返回空，白试。之前不分进程都试，重试几次就放弃，导致一直灰灯。
        if (!isMainProcess()) {
            return;
        }
        // Mtop 大类或点级关掉时不装（只记一次，避免重试循环刷屏）。
        // 完善项9：mtop 未证实、点级默认关；此前只看大类，点级默认关
        // 挡不住注册，必须大类与点级都开才装。
        if (!CaptureStore.isHookEnabled(CaptureStore.HOOK_MTOP)
                || !CaptureStore.isHookPointEnabled("mtop")) {
            if (!mtopDisabledLogged) {
                mtopDisabledLogged = true;
                log("Mtop hook disabled in hooks.json, skipping");
                CaptureStore.setHookPointState("mtop", CaptureStore.HOOK_STATE_BLACK,
                        "disabled in hooks.json");
            }
            return;
        }
        CaptureStore.setHookPointState("mtop", CaptureStore.HOOK_STATE_YELLOW,
                "resolving MtopService");
        final Object[] svcBox = new Object[1];
        Thread resolver = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    Class<?> laaClass = Class.forName(CLS_LAA, false, loader);
                    Object app = laaClass.getMethod("getInstance").invoke(null);
                    if (app == null) {
                        return;
                    }
                    Object ctx = app.getClass().getMethod("getMicroApplicationContext").invoke(app);
                    if (ctx == null) {
                        return;
                    }
                    svcBox[0] = ctx.getClass().getMethod("findServiceByInterface", String.class)
                            .invoke(ctx, CLS_MTOP_SERVICE);
                } catch (Throwable ignored) {
                }
            }
        }, "XRScriptCapture-mtop-resolve");
        resolver.setDaemon(true);
        resolver.start();
        try {
            resolver.join(10000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return;
        }
        if (resolver.isAlive()) {
            // getInstance() 还卡在框架初始化的锁上；放弃这次尝试，scheduleRetry
            // 下次再试。daemon worker 留在锁上（锁放开后它自己结束，结果丢弃）。
            log("hook Mtop: resolve timed out (framework not ready), will retry");
            return;
        }
        Object svc = svcBox[0];
        if (svc == null) {
            // 之前这里静默返回，重试几次没日志，根本不知道是 getInstance 空还是
            // findServiceByInterface 空。记一行，下次重试能看到。
            log("hook Mtop: MtopService resolved null, will retry");
            return;
        }
        try {
            final Class<?> jsonCls = Class.forName(CLS_FASTJSON_OBJECT, false, loader);
            // syncRequestFastJson 声明在 MtopService 接口上，实现类
            // MtopServiceImpl 并不重写它；按实现类名找方法会报 NoSuchMethodError。
            // 直接拿反射到的 Method 对象挂。按名+单参沿父类链找（mod 的
            // XHelpers.findMethodBestMatch 同款做法），不按精确签名找——
            // 参数的 JSONObject 来自哪个类加载器不定，精确签名匹配不到。
            final java.lang.reflect.Method syncMethod =
                    findSingleArgMethod(svc.getClass(), "syncRequestFastJson");
            if (syncMethod == null) {
                log("hook Mtop failed (will retry): syncRequestFastJson not found on "
                        + svc.getClass().getName());
                return;
            }
            installMtopHook(syncMethod, jsonCls, svc.getClass());
        } catch (Throwable t) {
            log("hook Mtop failed (will retry): " + t);
        }
    }

    /** 懒加载入口：MtopService 类一加载就挂 syncRequestFastJson（v2.0.23）。
     * 接口上声明的方法按名找得到，直接挂反射到的 Method 对象。只挂接口方法，
     * 不置 mtopHooked——实际跑的可能是父类里的方法，接口 hook 未必触发，
     * 实例解析那条重试仍要跑，挂上实现方法才置旗。两条路挂的是不同的
     * Method 对象，一次调用只走其中一个，不会重复抓。 */
    private static void hookMtopClass(Class<?> clazz) {
        // 与 tryHookMtop 同守门：大类与点级都开才装（mtop 未证实、默认关）。
        if (!CaptureStore.isHookEnabled(CaptureStore.HOOK_MTOP)
                || !CaptureStore.isHookPointEnabled("mtop")) {
            return;
        }
        try {
            final Class<?> jsonCls = Class.forName(CLS_FASTJSON_OBJECT, false,
                    clazz.getClassLoader());
            final java.lang.reflect.Method syncMethod =
                    findSingleArgMethod(clazz, "syncRequestFastJson");
            if (syncMethod == null
                    || java.lang.reflect.Modifier.isAbstract(syncMethod.getModifiers())) {
                // 接口抽象方法挂不上/不触发，不置绿，resolver 路挂实现类
                hooked.remove(CLS_MTOP_SERVICE);
                return;
            }
            final java.lang.reflect.Method getString =
                    jsonCls.getMethod("getString", String.class);
            XposedBridge.hookMethod(syncMethod, newMtopHookCallback(getString));
            log("hooked MtopService.syncRequestFastJson (class-load)");
        } catch (Throwable t) {
            log("hook Mtop (class-load) failed, fallback to resolver: " + t);
            hooked.remove(CLS_MTOP_SERVICE);
        }
    }

    private static volatile boolean mtopReadErrLogged = false;

    /** 从 mtop 入参读字符串字段：XR 4.0 传 LinkedHashMap（dex 实证），
     * mod 传 fastjson JSONObject（本身是 Map）；Map 优先，非 Map 回落 getString。 */
    private static String mtopArgString(Object arg, String key,
                                        java.lang.reflect.Method getString) throws Exception {
        if (arg instanceof java.util.Map) {
            Object v = ((java.util.Map<?, ?>) arg).get(key);
            return v == null ? null : String.valueOf(v);
        }
        Object v = getString.invoke(arg, key);
        return v == null ? null : String.valueOf(v);
    }

    /** mtop after-hook 回调：XR 4 家族全记，其余 mtop 只计数汇总。 */
    private static XC_MethodHook newMtopHookCallback(final java.lang.reflect.Method getString) {
        return new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                try {
                    Object map = param.args[0];
                    if (map == null) {
                        return;
                    }
                    String api = mtopArgString(map, "apiName", getString);
                    if (api == null) api = mtopArgString(map, "api", getString);
                    if (api == null || api.isEmpty()) {
                        return;
                    }
                    if (!CaptureStore.isMtopApiWanted(api)) {
                        CaptureStore.noteSkipped("mtop:" + api);
                        return;
                    }
                    String dataText = mtopArgString(map, "dataText", getString);
                    if (dataText == null) dataText = mtopArgString(map, "data", getString);
                    String resp = mtopResultToString(param.getResult());
                    CaptureStore.captureMtop("Mtop.syncRequestFastJson",
                            api, dataText, resp);
                } catch (Throwable t) {
                    if (!mtopReadErrLogged) {
                        mtopReadErrLogged = true;
                        log("mtop callback read failed arg="
                                + (param.args[0] == null ? "null"
                                   : param.args[0].getClass().getName()) + " err=" + t);
                    }
                }
            }
        };
    }

    /** accountSite 路第二入口 sendMtopJsapiRequest(Map, listener)：before 记请求
     * （api/v/data），响应在 listener 回调、第一版只记请求对照参数。 */
    private static XC_MethodHook newMtopJsapiHookCallback(final java.lang.reflect.Method getString) {
        return new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                try {
                    Object map = param.args[0];
                    if (map == null) return;
                    String api = mtopArgString(map, "api", getString);
                    if (api == null) api = mtopArgString(map, "apiName", getString);
                    if (api == null || api.isEmpty()) return;
                    if (!CaptureStore.isMtopApiWanted(api)) {
                        CaptureStore.noteSkipped("mtopJsapi:" + api);
                        return;
                    }
                    String data = mtopArgString(map, "data", getString);
                    if (data == null) data = mtopArgString(map, "dataText", getString);
                    CaptureStore.captureMtop("Mtop.sendMtopJsapiRequest", api, data, "");
                } catch (Throwable t) {
                    if (!mtopReadErrLogged) {
                        mtopReadErrLogged = true;
                        log("mtop jsapi callback read failed err=" + t);
                    }
                }
            }
        };
    }

    /** 在 svc 实现类上补挂 sendMtopJsapiRequest（两参），挂不上只记日志。 */
    private static void installMtopJsapiHook(Class<?> svcClass,
                                             java.lang.reflect.Method getString) {
        try {
            Class<?> cur = svcClass;
            while (cur != null) {
                for (java.lang.reflect.Method m : cur.getDeclaredMethods()) {
                    if (m.getName().equals("sendMtopJsapiRequest")
                            && m.getParameterTypes().length == 2
                            && !java.lang.reflect.Modifier.isAbstract(m.getModifiers())) {
                        XposedBridge.hookMethod(m, newMtopJsapiHookCallback(getString));
                        log("hooked MtopService.sendMtopJsapiRequest on " + cur.getName());
                        return;
                    }
                }
                cur = cur.getSuperclass();
            }
            log("sendMtopJsapiRequest not found on " + svcClass.getName());
        } catch (Throwable t) {
            log("hook sendMtopJsapiRequest failed: " + t);
        }
    }

    /** 在反射到的 syncRequestFastJson 方法上挂 after-hook，置绿灯。实例解析
     * 重试那条路用（tryHookMtop）。 */
    private static void installMtopHook(final java.lang.reflect.Method syncMethod,
                                        final Class<?> jsonCls,
                                        final Class<?> svcClass) throws Throwable {
        final java.lang.reflect.Method getString =
                jsonCls.getMethod("getString", String.class);
        XposedBridge.hookMethod(syncMethod, newMtopHookCallback(getString));
        installMtopJsapiHook(svcClass, getString);
        mtopHooked = true;
        CaptureStore.setHookPointState("mtop", CaptureStore.HOOK_STATE_GREEN,
                "hooked MtopService.syncRequestFastJson");
        log("hooked MtopService.syncRequestFastJson on " + syncMethod.getDeclaringClass().getName());
    }

    /** syncRequestFastJson 的返回值是 Pair（first/second）或字符串；取不到时转字符串。 */
    private static String mtopResultToString(Object ret) {
        if (ret == null) {
            return "";
        }
        try {
            Object second = getPairField(ret, "second");
            if (second != null) {
                return String.valueOf(second);
            }
            Object first = getPairField(ret, "first");
            if (first != null) {
                return String.valueOf(first);
            }
        } catch (Throwable ignored) {
        }
        try {
            return String.valueOf(ret);
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static Object getPairField(Object obj, String name) throws Exception {
        try {
            return obj.getClass().getField(name).get(obj);
        } catch (NoSuchFieldException e) {
            java.lang.reflect.Field f = obj.getClass().getDeclaredField(name);
            f.setAccessible(true);
            return f.get(obj);
        }
    }

    /** 从小 JSON 里按名取字符串值（如 {"iepTaskSceneCode": "…"}），取不到返回 ""。 */
    private static String extractJsonString(String json, String key) {
        if (json == null) {
            return "";
        }
        String needle = "\"" + key + "\"";
        int i = json.indexOf(needle);
        if (i < 0) {
            return "";
        }
        int colon = json.indexOf(':', i + needle.length());
        if (colon < 0) {
            return "";
        }
        int q1 = json.indexOf('"', colon + 1);
        if (q1 < 0) {
            return "";
        }
        int q2 = json.indexOf('"', q1 + 1);
        if (q2 < 0) {
            return "";
        }
        return json.substring(q1 + 1, q2);
    }

    // ---- WebView hook（v1.7）：只记 URL，不碰内容 ----
    // 移植自 mod 的 H5CaptureHook（0.1835）：系统 WebView + 支付宝 Nebula
    // APWebView/APWebViewClient；Nebula 不继承系统 WebView。
    // v2.0.17：补 UC WebView（com.uc.webview.export.WebView）——支付宝 lite
    // 小游戏跑在独立 lite 进程里，用 UC 内核，不在原来三类里，所以之前
    // 点开游戏一个 URL 都抓不到。UC WebView 与系统 WebView 同名方法
    // loadUrl / setWebViewClient，hook 方式不变。
    // Layer 1：WebView.loadUrl（页面导航兜底）；Layer 2：setWebViewClient 后对
    // 实际 client 类挂 shouldInterceptRequest（两个重载都按名挂）。
    // before-hook 只读 URL/方法，不读 body、不拦截、不改返回值。
    private static final String[] WEBVIEW_CLASSES = {
            "android.webkit.WebView",
            "com.alipay.mywebview.sdk.WebView",
            "com.alipay.mobile.nebula.webview.APWebView",
            "com.uc.webview.export.WebView"
    };
    private static final String NEBULA_WEBVIEW_CLIENT_CLASS =
            "com.alipay.mobile.nebula.webview.APWebViewClient";
    private static final Set<String> hookedLoadUrlClasses =
            Collections.synchronizedSet(new HashSet<String>());
    private static final Set<String> hookedSetClientClasses =
            Collections.synchronizedSet(new HashSet<String>());
    private static final Set<String> hookedClientClasses =
            Collections.synchronizedSet(new HashSet<String>());
    private static final Set<String> h5HookedClasses =
            Collections.synchronizedSet(new HashSet<String>());

    private static boolean isWebViewClass(String name) {
        for (String c : WEBVIEW_CLASSES) {
            if (c.equals(name)) {
                return true;
            }
        }
        return false;
    }

    private static void hookWebViewClass(Class<?> clazz) {
        hookLoadUrl(clazz);
        hookSetWebViewClient(clazz);
    }

    private static void hookLoadUrl(Class<?> clazz) {
        if (!hookedLoadUrlClasses.add(clazz.getName())) {
            return;
        }
        int n = 0;
        Class<?> cur = clazz;
        while (cur != null && cur != Object.class) {
            n += hookAllMethodsByName(cur, "loadUrl", loadUrlHook);
            cur = cur.getSuperclass();
        }
        log("hooked WebView.loadUrl: " + clazz.getName() + " count=" + n);
        if (n == 0) {
            CaptureStore.setHookPointState("h5", CaptureStore.HOOK_STATE_YELLOW,
                    "loadUrl not found on " + clazz.getName());
        }
    }

    private static final XC_MethodHook loadUrlHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                try {
                    if (param.args == null || param.args.length == 0
                            || !(param.args[0] instanceof String)) {
                        return;
                    }
                    CaptureStore.captureH5("loadUrl", (String) param.args[0]);
                } catch (Throwable ignored) {
                }
            }
    };

    private static void hookSetWebViewClient(Class<?> clazz) {
        if (!hookedSetClientClasses.add(clazz.getName())) {
            return;
        }
        int n = 0;
        Class<?> cur = clazz;
        while (cur != null && cur != Object.class) {
            n += hookAllMethodsByName(cur, "setWebViewClient", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    try {
                        if (param.args == null || param.args.length == 0 || param.args[0] == null) {
                            return;
                        }
                        hookClientClass(param.args[0].getClass());
                    } catch (Throwable ignored) {
                    }
                }
            });
            cur = cur.getSuperclass();
        }
        log("hooked WebView.setWebViewClient: " + clazz.getName() + " count=" + n);
    }

    /** 对实际 client 类沿继承链挂 shouldInterceptRequest。不能直接 hook 基类
     * WebViewClient，支付宝实际用的是子类（Nebula 是 APWebViewClient），
     * 基类方法被重写后 hook 不生效。 */
    private static void hookClientClass(Class<?> clazz) {
        Class<?> current = clazz;
        while (current != null && current != Object.class) {
            if (hookedClientClasses.add(current.getName())) {
                hookAllMethodsByName(current, "shouldInterceptRequest", interceptHook);
            }
            current = current.getSuperclass();
        }
    }

    private static final XC_MethodHook interceptHook = new XC_MethodHook() {
        @Override
        protected void beforeHookedMethod(MethodHookParam param) {
            try {
                if (param.args == null || param.args.length < 2) {
                    return;
                }
                String url = null;
                String method = "?";
                Object req = param.args[1];
                if (req instanceof String) {
                    // 旧重载 (WebView, String)：只有 URL，没有方法信息
                    url = (String) req;
                } else if (req != null) {
                    // 新重载 (WebView, WebResourceRequest)：反射取 URL 与方法
                    url = reflectRequestUrl(req);
                    method = reflectRequestMethod(req);
                }
                if (url == null) {
                    return;
                }
                CaptureStore.captureH5(method, url);
            } catch (Throwable ignored) {
            }
        }
    };

    /** 反射取请求 URL：APWebResourceRequest / WebResourceRequest 都有 getUrl()（返回 Uri）。 */
    private static String reflectRequestUrl(Object req) {
        try {
            java.lang.reflect.Method m = req.getClass().getMethod("getUrl");
            Object u = m.invoke(req);
            if (u instanceof String) {
                return (String) u;
            }
            if (u != null) {
                return u.toString();
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    /** 反射取请求方法：APWebResourceRequest / WebResourceRequest 都有 getMethod()。 */
    private static String reflectRequestMethod(Object req) {
        try {
            java.lang.reflect.Method m = req.getClass().getMethod("getMethod");
            Object v = m.invoke(req);
            if (v instanceof String && ((String) v).length() > 0) {
                return (String) v;
            }
        } catch (Throwable ignored) {
        }
        return "?";
    }

    /** 等价于 XposedBridge.hookAllMethods：遍历本类声明的同名方法逐个挂载。 */
    private static int hookAllMethodsByName(Class<?> clazz, String methodName,
                                            XC_MethodHook callback) {
        int count = 0;
        for (java.lang.reflect.Method m : clazz.getDeclaredMethods()) {
            if (!m.getName().equals(methodName)) {
                continue;
            }
            try {
                XposedBridge.hookMethod(m, callback);
                count++;
            } catch (Throwable ignored) {
            }
        }
        return count;
    }

    static void log(String msg) {
        try {
            XposedBridge.log(TAG + " " + msg);
        } catch (Throwable ignored) {
        }
        // Mirror into status.log so the app's diagnostics view shows it.
        CaptureStore.status(msg);
    }
}
