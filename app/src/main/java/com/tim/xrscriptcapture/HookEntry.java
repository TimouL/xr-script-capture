package com.tim.xrscriptcapture;

import java.util.HashSet;
import java.util.Set;

import de.robv.android.xposed.IXposedHookLoadPackage;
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
 */
public class HookEntry implements IXposedHookLoadPackage {

    private static final String TAG = "[XRScriptCapture]";
    private static final String HOST_PKG = "com.eg.android.AlipayGphone";

    private static final String CLS_P01 = "p01";
    private static final String CLS_QJ3 = "qj3";
    private static final String CLS_RJ3 = "rj3";
    private static final String CLS_QJS = "com.whl.quickjs.wrapper.QuickJSContext";
    private static final String CLS_H25 = "h25";
    private static final String CLS_F14 = "f14";

    private final Set<String> hooked = new HashSet<>();

    @Override
    public void handleLoadPackage(final XC_LoadPackage.LoadPackageParam lpparam) {
        if (!HOST_PKG.equals(lpparam.packageName)) {
            return;
        }
        log("attached to " + lpparam.packageName + " (pid " + android.os.Process.myPid() + ")");
        try {
            XposedHelpers.findAndHookMethod(ClassLoader.class, "loadClass",
                    String.class, boolean.class, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            try {
                                Class<?> clazz = (Class<?>) param.getResult();
                                if (clazz != null) {
                                    maybeHookClass(clazz);
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    });
        } catch (Throwable t) {
            log("failed to hook ClassLoader.loadClass: " + t);
        }
    }

    private synchronized void maybeHookClass(Class<?> clazz) {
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
    private void hookP01(Class<?> clazz) {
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
    private void hookQj3(Class<?> clazz) {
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
    private void hookRj3(final Class<?> clazz) {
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
    private void hookQuickJS(Class<?> clazz) {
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

    private void hookQjsText(Class<?> clazz, final String method, Class<?>[] params) {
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
    private void hookH25(Class<?> clazz) {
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
    private void hookF14(Class<?> clazz) {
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
