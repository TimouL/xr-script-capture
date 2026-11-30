package com.tim.xrscriptcapture;

import java.util.Collections;
import java.util.HashSet;
import java.util.IdentityHashMap;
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
 * (and Mtop paths) all funnel through it; the jv3 request object carries
 * op (field a), the [{params}] wire body (field b) and an extra string
 * (field c); the return value is the raw response JSON. Only whitelisted
 * ops are recorded (CaptureStore.RPC_OP_WHITELIST), with per-op daily
 * caps, so the hook itself stays cheap: field a is read first and
 * non-whitelisted calls return before touching anything else.
 */
public class HookEntry implements IXposedHookLoadPackage, IXposedHookZygoteInit {

    private static final String TAG = "[XRScriptCapture]";
    private static final String HOST_PKG = "com.eg.android.AlipayGphone";

    private static final String CLS_P01 = "p01";
    private static final String CLS_QJ3 = "qj3";
    private static final String CLS_RJ3 = "rj3";
    private static final String CLS_QJS = "com.whl.quickjs.wrapper.QuickJSContext";
    private static final String CLS_H25 = "h25";
    private static final String CLS_F14 = "f14";
    /** XR 共享 RPC 执行入口 ob.F（v1.6，见 hookOb）。 */
    private static final String CLS_OB = "ob";

    private static final String[] TARGETS = {
            CLS_P01, CLS_QJ3, CLS_RJ3, CLS_QJS, CLS_H25, CLS_F14, CLS_OB
    };

    private static final Set<String> hooked = new HashSet<>();
    private static final Set<ClassLoader> triedLoaders =
            Collections.newSetFromMap(new IdentityHashMap<ClassLoader, Boolean>());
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
        installChokePointHooks();
        hookAlreadyLoaded(lpparam.classLoader);
        scheduleRetry(lpparam.classLoader);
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
        } finally {
            inDiscovery.set(Boolean.FALSE);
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
                    }
                    StringBuilder missing = new StringBuilder();
                    for (String name : TARGETS) {
                        if (!hooked.contains(name)) {
                            if (missing.length() > 0) {
                                missing.append(',');
                            }
                            missing.append(name);
                        }
                    }
                    if (missing.length() > 0) {
                        log("still not loaded after retries: " + missing);
                    } else {
                        log("all target classes hooked");
                    }
                } catch (Throwable ignored) {
                }
            }
        }, "XRScriptCapture-retry").start();
    }

    private static synchronized void maybeHookClass(Class<?> clazz) {
        String name = clazz.getName();
        if (!hooked.add(name)) {
            return; // already installed (or attempted) for this class
        }
        try {
            if (CLS_P01.equals(name)) {
                hookP01(clazz);
            } else if (CLS_QJ3.equals(name)) {
                hookQj3(clazz);
            } else if (CLS_RJ3.equals(name)) {
                hookRj3(clazz);
            } else if (CLS_QJS.equals(name)) {
                hookQuickJS(clazz);
            } else if (CLS_H25.equals(name)) {
                hookH25(clazz);
            } else if (CLS_F14.equals(name)) {
                hookF14(clazz);
            } else if (CLS_OB.equals(name)) {
                hookOb(clazz);
            } else {
                hooked.remove(name); // not a target; allow a later re-check
            }
        } catch (Throwable t) {
            log("hook install failed for " + name + ": " + t);
        }
    }

    // p01.b(String, byte[]): script bytes entering the cache — earliest point.
    private static void hookP01(Class<?> clazz) {
        XposedHelpers.findAndHookMethod(clazz, "b", String.class, byte[].class,
                new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        try {
                            String name = (String) param.args[0];
                            byte[] data = (byte[]) param.args[1];
                            if (data != null) {
                                CaptureStore.capture("p01.b", name, data);
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                });
        log("hooked p01.b");
    }

    // qj3.getModuleBytecode(String): bytecode fetch by module name.
    private static void hookQj3(Class<?> clazz) {
        XposedHelpers.findAndHookMethod(clazz, "getModuleBytecode", String.class,
                new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        try {
                            String name = (String) param.args[0];
                            byte[] data = (byte[]) param.getResult();
                            if (data != null) {
                                CaptureStore.capture("qj3.getModuleBytecode", name, data);
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                });
        log("hooked qj3.getModuleBytecode");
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

    // QuickJSContext compile/evaluate (String overloads carry source text)
    // and execute(byte[]) (bytecode).
    private static void hookQuickJS(Class<?> clazz) {
        String[] textMethods = {"compile", "compileModule", "evaluate", "evaluateModule"};
        for (final String m : textMethods) {
            hookQjsText(clazz, m, new Class<?>[]{String.class});
            hookQjsText(clazz, m, new Class<?>[]{String.class, String.class});
        }
        try {
            XposedHelpers.findAndHookMethod(clazz, "execute", byte[].class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            try {
                                byte[] data = (byte[]) param.args[0];
                                if (data != null) {
                                    CaptureStore.capture("QuickJS.execute", "execute", data);
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    });
        } catch (Throwable t) {
            log("hook QuickJS.execute failed: " + t);
        }
        log("hooked QuickJSContext");
    }

    private static void hookQjsText(Class<?> clazz, final String method, Class<?>[] params) {
        try {
            XposedHelpers.findAndHookMethod(clazz, method, params,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            try {
                                String src = (String) param.args[0];
                                if (src != null && !src.isEmpty()) {
                                    CaptureStore.captureText("QuickJS." + method, "quickjs", src);
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    });
        } catch (Throwable t) {
            log("hook QuickJS." + method + " failed: " + t);
        }
    }

    // h25.F(long): decode helper, returns a String. Capture the result if it
    // looks like script text.
    private static void hookH25(Class<?> clazz) {
        XposedHelpers.findAndHookMethod(clazz, "F", long.class,
                new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        try {
                            String out = (String) param.getResult();
                            if (out != null && out.length() > 20) {
                                CaptureStore.captureText("h25.F", "h25.F#" + param.args[0], out);
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                });
        log("hooked h25.F");
    }

    // f14.H(String): decode helper, returns a String.
    private static void hookF14(Class<?> clazz) {
        XposedHelpers.findAndHookMethod(clazz, "H", String.class,
                new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        try {
                            String out = (String) param.getResult();
                            if (out != null && out.length() > 20) {
                                CaptureStore.captureText("f14.H", "f14.H", out);
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                });
        log("hooked f14.H");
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
                                if (!CaptureStore.isRpcOpWhitelisted(op)) {
                                    return;
                                }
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

    static void log(String msg) {
        try {
            XposedBridge.log(TAG + " " + msg);
        } catch (Throwable ignored) {
        }
        // Mirror into status.log so the app's diagnostics view shows it.
        CaptureStore.status(msg);
    }
}
