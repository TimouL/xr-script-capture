#define _GNU_SOURCE
#include <jni.h>
#include <android/log.h>
#include <string.h>
#include "aead_hook.h"

#define LOG_TAG "xr40_aeadhook"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

JavaVM *g_jvm = NULL;
jclass  g_sink_cls = NULL;              /* AeadKeySink 全局引用 */
static jmethodID g_on_aead = NULL;      /* onAeadKey([B)Z */
static jmethodID g_on_aead_suffix = NULL; /* onAeadKey([BLjava/lang/String;)Z */

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    g_jvm = vm;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
        LOGE("GetEnv failed");
        return JNI_ERR;
    }
    /* 注意：此时插件 classloader 可能还没加载 AeadKeySink。
     * 不在 OnLoad 里 find class——延迟到 install() 时由 Java 传入 class。 */
    LOGI("JNI_OnLoad ok");
    return JNI_VERSION_1_6;
}

/* Java 调 install 时把 AeadKeySink.class 传进来，缓存全局引用+方法ID。 */
JNIEXPORT jint JNICALL
Java_com_tim_xrscriptcapture_xr40_NativeAeadHook_nativeInstall(JNIEnv *env,
        jclass clazz, jclass sinkCls) {
    (void)clazz;
    if (!g_sink_cls)
        g_sink_cls = (jclass)(*env)->NewGlobalRef(env, sinkCls);
    if (!g_sink_cls) { LOGE("NewGlobalRef failed"); return -1; }

    if (!g_on_aead)
        g_on_aead = (*env)->GetStaticMethodID(env, g_sink_cls, "onAeadKey", "([B)Z");
    if (!g_on_aead) {
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        LOGE("onAeadKey([B)Z not found");
        g_on_aead_suffix = (*env)->GetStaticMethodID(env, g_sink_cls,
                "onAeadKey", "([BLjava/lang/String;)Z");
        if (!g_on_aead_suffix) {
            if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
            LOGE("onAeadKey suffix overload not found either"); return -2;
        }
    }
    LOGI("sink class cached, onAeadKey=%p suffix=%p", (void*)g_on_aead, (void*)g_on_aead_suffix);
    return aead_hook_install();
}

JNIEXPORT jboolean JNICALL
Java_com_tim_xrscriptcapture_xr40_NativeAeadHook_nativeIsInstalled(JNIEnv *env, jclass clazz) {
    (void)env; (void)clazz;
    return aead_hook_is_installed() ? JNI_TRUE : JNI_FALSE;
}

/* 对照 dump 开关（验收后删） */
JNIEXPORT void JNICALL
Java_com_tim_xrscriptcapture_xr40_NativeAeadHook_nativeEnableCompare(JNIEnv *env, jclass clazz, jboolean on) {
    (void)env; (void)clazz;
    aead_hook_enable_compare_dump(on ? 1 : 0);
}

/* C 回调：把 32B key 转成 byte[] 调 onAeadKey。
 * trampoline 在 executeSealed 同线程命中，用无参版（ThreadLocal suffix 已武装）。 */
int jni_deliver_key(const uint8_t *key32, const uint8_t *iv24) {
    (void)iv24;   /* IV 由 Java hook 抓，native 不交 */
    JNIEnv *env = NULL;
    int attached = 0;
    jint r = (*g_jvm)->GetEnv(g_jvm, (void **)&env, JNI_VERSION_1_6);
    if (r == JNI_EDETACHED) {
        if ((*g_jvm)->AttachCurrentThread(g_jvm, &env, NULL) != JNI_OK) {
            LOGE("AttachCurrentThread failed"); return -1;
        }
        attached = 1;
    } else if (r != JNI_OK) {
        LOGE("GetEnv failed r=%d", r); return -1;
    }
    int rc = -1;
    do {
        if (!g_sink_cls || !g_on_aead) { LOGE("sink not ready"); break; }
        jbyteArray arr = (*env)->NewByteArray(env, 32);
        if (!arr) {
            if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
            LOGE("NewByteArray failed"); break;
        }
        (*env)->SetByteArrayRegion(env, arr, 0, 32, (const jbyte *)key32);
        jboolean ok = (*env)->CallStaticBooleanMethod(env, g_sink_cls, g_on_aead, arr);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
            LOGE("onAeadKey threw, cleared");
            ok = JNI_FALSE;
        }
        (*env)->DeleteLocalRef(env, arr);
        rc = ok ? 0 : -2;   /* false=被守门拒，原因已由 Java 写 log */
        if (!ok) LOGI("onAeadKey returned false (gate/write rejected)");
    } while (0);

    if (attached) (*g_jvm)->DetachCurrentThread(g_jvm);
    return rc;
}
