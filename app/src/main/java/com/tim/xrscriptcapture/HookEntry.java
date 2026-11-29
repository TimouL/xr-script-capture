package com.tim.xrscriptcapture;

import java.util.HashSet;
import java.util.Set;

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
 * XR's classes live under LspModuleClassLoader, invisible to this module's own
 * loader, so we watch ClassLoader.loadClass and install the real hooks the
 * moment each target class is loaded. Every hook body is guarded so a failure
 * can never crash the host app.
 *
 * v1.1 fix: the loadClass hook used to be installed only in
 * handleLoadPackage, which runs AFTER other modules' handleLoadPackage. XR
 * loads its engine classes eagerly at startup, so by the time our hook was
 * installed p01/qj3/rj3/QuickJSContext were already loaded and loadClass
 * never fired for them again (v1.0 captured nothing). The hook is now
 * installed in initZygote, which runs before any module's handleLoadPackage,
 * plus a proactive findClass attempt at attach and delayed retries.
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

    private static final String[] TARGETS = {
            CLS_P01, CLS_QJ3, CLS_RJ3, CLS_QJS, CLS_H25, CLS_F14
    };

    private static final Set<String> hooked = new HashSet<>();
    private static volatile boolean loadClassHookInstalled = false;
    private static volatile Boolean isHostProcess = null;

    @Override
    public void initZygote(IXposedHookZygoteInit.StartupParam startupParam) {
        installLoadClassHook();
    }

    @Override
    public void handleLoadPackage(final XC_LoadPackage.LoadPackageParam lpparam) {
        if (!HOST_PKG.equals(lpparam.packageName)) {
            return;
        }
        log("attached to " + lpparam.packageName + " (pid " + android.os.Process.myPid() + ")");
        installLoadClassHook();
        hookAlreadyLoaded(lpparam.classLoader);
        scheduleRetry(lpparam.classLoader);
    }

    /** True when this process is Alipay (main or any sub-process). */
    private static boolean isHostProcess() {
        if (isHostProcess != null) {
            return isHostProcess;
        }
        boolean host = false;
        try {
            java.io.FileInputStream fis = new java.io.FileInputStream("/proc/self/cmdline");
            byte[] buf = new byte[256];
            int n = fis.read(buf);
            fis.close();
            if (n > 0) {
                String cmd = new String(buf, 0, n, "UTF-8").trim();
                host = cmd.startsWith(HOST_PKG);
            }
        } catch (Throwable ignored) {
        }
        isHostProcess = host;
        return host;
    }

    /** Install the ClassLoader.loadClass watcher once per process. */
    private static synchronized void installLoadClassHook() {
        if (loadClassHookInstalled) {
            return;
        }
        loadClassHookInstalled = true;
        try {
            XposedHelpers.findAndHookMethod(ClassLoader.class, "loadClass",
                    String.class, boolean.class, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            try {
                                if (!isHostProcess()) {
                                    return;
                                }
                                Class<?> clazz = (Class<?>) param.getResult();
                                if (clazz != null) {
                                    maybeHookClass(clazz);
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    });
            log("loadClass hook installed");
        } catch (Throwable t) {
            log("failed to hook ClassLoader.loadClass: " + t);
            loadClassHookInstalled = false;
        }
    }

    /** Try to hook target classes that are already loaded (e.g. XR was first). */
    private static void hookAlreadyLoaded(ClassLoader cl) {
        for (String name : TARGETS) {
            if (hooked.contains(name)) {
                continue;
            }
            try {
                Class<?> clazz = XposedHelpers.findClass(name, cl);
                log("proactively found already-loaded " + name);
                maybeHookClass(clazz);
            } catch (Throwable ignored) {
                // Not loaded (yet) under this loader; the loadClass hook
                // will catch it when it loads.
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

    static void log(String msg) {
        try {
            XposedBridge.log(TAG + " " + msg);
        } catch (Throwable ignored) {
        }
    }
}
