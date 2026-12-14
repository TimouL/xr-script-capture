#define _GNU_SOURCE
#include "aead_hook.h"
#include <dlfcn.h>
#include <link.h>
#include <elf.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <stdatomic.h>
#include <android/log.h>

#define LOG_TAG "xr40_aeadhook"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

/* JavaVM / sink class 与 jni_deliver_key 由 jni_bridge.c 提供。
 * jni_deliver_key 已在 aead_hook.h 声明；此处只需两个 JNI 全局。 */
#include <jni.h>
extern JavaVM *g_jvm;
extern jclass  g_sink_cls;              /* AeadKeySink 全局引用 */

static uintptr_t g_so_base   = 0;
static uintptr_t g_hook_addr = 0;       /* so_base + 0xf33d4 */
static uintptr_t g_resume    = 0;       /* so_base + 0xf33e4 */
static int       g_installed = 0;
static int       g_compare   = 0;       /* 对照 dump 开关 */
static volatile int g_compare_done = 0; /* 只 dump 一次 */

/* trampoline 汇编入口与跳回地址（aead_trampoline.S 定义） */
extern void aead_trampoline(void);
extern uintptr_t g_resume_ptr;   /* trampoline 末尾 ldr 用的全局，安装时赋值 */

/* 找 so 加载基址。主进程实测 /proc/self/maps 自扫描 5270 行 matches=0，
 * 而外部 root 读同一进程 maps 明明有该 so（子进程自扫描却能匹配）——
 * 主进程内 maps 路径不可靠（疑似被 hook/重定向）。改以 dl_iterate_phdr
 * 为主（linker 自己的登记，不读 maps），maps 动态行长扫描兜底。 */
struct find_ctx { const char *name; uintptr_t base; uintptr_t size; };
static int find_cb(struct dl_phdr_info *info, size_t sz, void *data) {
    (void)sz;
    struct find_ctx *c = (struct find_ctx *)data;
    if (!info->dlpi_name || !strstr(info->dlpi_name, c->name)) return 0;
    uintptr_t end = 0;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *p = &info->dlpi_phdr[i];
        if (p->p_type == PT_LOAD) {
            uintptr_t e = (uintptr_t)p->p_vaddr + (uintptr_t)p->p_memsz;
            if (e > end) end = e;
        }
    }
    c->base = (uintptr_t)info->dlpi_addr;
    c->size = end;
    return 1;
}
static uintptr_t find_so_base(const char *name, uintptr_t *size_out) {
    struct find_ctx c = { name, 0, 0 };
    dl_iterate_phdr(find_cb, &c);
    if (c.base) {
        if (size_out) *size_out = c.size;
        return c.base;
    }
    /* 兜底：maps 扫描，getline 动态行长防长路径截断 */
    char *line = NULL;
    size_t cap = 0;
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) { LOGE("fopen /proc/self/maps failed errno=%d", errno); return 0; }
    uintptr_t base = 0, end = 0;
    int lines = 0, matches = 0;
    while (getline(&line, &cap, f) > 0) {
        lines++;
        if (strstr(line, name)) {
            matches++;
            uintptr_t start, e;
            if (sscanf(line, "%lx-%lx", &start, &e) == 2) {
                if (!base || start < base) base = start;
                if (e > end) end = e;
            }
        }
    }
    free(line);
    fclose(f);
    if (!base) LOGE("phdr+maps scan: lines=%d matches=%d name=%s", lines, matches, name);
    if (size_out) *size_out = base ? end - base : 0;
    return base;
}

/* 页对齐 */
/* 校验 0xf33d4 首 4 字节指纹，防 so 漂移。 */
static int verify_fingerprint(uintptr_t hook) {
    static const uint32_t expect[4] = {
        0xa9ba7bfdu, 0xf9000bfcu, 0xa90267fau, 0xa9035ff8u };
    uint32_t w[4];
    memcpy(w, (void *)hook, sizeof(w));
    if (memcmp(w, expect, sizeof(w)) != 0) {
        LOGE("fingerprint mismatch @0xf33d4: got %08x %08x %08x %08x, refuse patch",
             w[0], w[1], w[2], w[3]);
        return -1;
    }
    return 0;
}

/* trampoline 回调：key_ptr 指向 32B key；iv_ptr 指向 24B IV。
 * 解引用前做基本合法性检查（非空、落在可映射区——这里只查非空，
 * 真机若遇坏指针由 SIGSEGV 保护；target 是研究环境）。 */
/* 命中计数：本回调无状态、无去重、无 arm/disarm，每次进 0xf33d4 必
 * 交付一次——「一组齐一组缺交替」不可能是 native 漏命中（根因是
 * executeSealed 双重载委托嵌套，见 AeadKeySink 帧栈注释）。计数+tid+rc
 * 日志留作真机判据：hit seq 与 Java 组数对齐、rc=0 即交付成功，
 * 缺组只能出在 Java 建组/落盘/上传侧。只报计数，不报钥匙内容。 */
static atomic_int g_hit_seq = 0;

void aead_hook_on_hit(uintptr_t key_ptr, uintptr_t iv_ptr) {
    int seq = atomic_fetch_add(&g_hit_seq, 1) + 1;
    long tid = (long)syscall(SYS_gettid);
    if (!g_jvm || !g_sink_cls) {
        LOGE("hit #%d tid=%ld JNI not ready (jvm=%p cls=%p)",
             seq, tid, (void*)g_jvm, (void*)g_sink_cls);
        return;
    }
    if (!key_ptr) { LOGE("hit #%d tid=%ld null key_ptr", seq, tid); return; }
    const uint8_t *key = (const uint8_t *)key_ptr;
    const uint8_t *iv  = iv_ptr ? (const uint8_t *)iv_ptr : NULL;
    int rc = jni_deliver_key(key, iv);
    LOGI("hit #%d tid=%ld deliver rc=%d", seq, tid, rc);
}

/* 对照 dump：验收反向印证 +0x18 == 0xf33d4 栈参。
 * session_struct_ptr = 触发时从 x9 读到的会话结构基址；+0x18 是指针字段。
 * 我们 dump (struct+0x18) 处指针，以及 0xf33d4 栈参指针，比较是否同址。
 * 只做一次，验收后删。 */
void aead_hook_compare_dump(uintptr_t session_struct_ptr) {
    if (!g_compare || g_compare_done) return;
    g_compare_done = 1;
    uintptr_t p18 = 0;
    if (session_struct_ptr) {
        memcpy(&p18, (void *)(session_struct_ptr + 0x18), sizeof(p18));
    }
    LOGI("COMPARE +0x18: session=%p ptr@+0x18=%p",
         (void*)session_struct_ptr, (void*)p18);
    /* key_ptr（0xf33d4 栈参）由 trampoline 传入，这里只报告 +0x18 指针；
     * 二者是否同址在 jni 侧或日志比对——验收时对照即可。 */
}

int aead_hook_install(void) {
    if (g_installed) return 0;

    uintptr_t size = 0;
    uintptr_t base = find_so_base(AEAD_SO_NAME, &size);
    if (!base) { LOGE("so not found in maps"); return -1; }

    g_so_base = base;
    g_hook_addr = base + AEAD_HOOK_VADDR;
    g_resume   = base + AEAD_RESUME_VADDR;
    g_resume_ptr = g_resume;   /* trampoline 跳回用 */

    if (g_resume > base + size) { LOGE("hook vaddr out of so range"); return -1; }
    if (verify_fingerprint(g_hook_addr) != 0) return -2;

    /* 构造 patch: LDR x16, #8 ; BR x16 ; .quad trampoline
     *   LDR x16, #8  = 0x58000050 (literal at PC+8)
     *   BR x16       = 0xd61f0220
     *   .quad        = trampoline 绝对地址
     * 共 16 字节，正好覆盖 0xf33d4 起 4 条指令。 */
    uint32_t patch[4];
    patch[0] = 0x58000050u;   /* LDR x16, #8  (keystone 验证) */
    patch[1] = 0xd61f0200u;   /* BR  x16        (keystone 验证) */
    uintptr_t tramp = (uintptr_t)&aead_trampoline;
    memcpy(&patch[2], &tramp, sizeof(uintptr_t));

    /* mprotect 页 RWX，写 patch，清 icache，恢复 RX。 */
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 4096;
    uintptr_t page = g_hook_addr & ~(uintptr_t)(ps - 1);
    if (mprotect((void*)page, (size_t)ps, PROT_READ|PROT_WRITE|PROT_EXEC) != 0) {
        LOGE("mprotect RWX failed"); return -3;
    }
    /* patch 窗口：先写 literal quad（此时入口仍是原指令，quad 位于
     * 原指令 3/4 处——写它会踩原指令！故顺序必须是：先单次 8B 写
     * LDR+BR（对齐 8B store 单拷贝原子，入口要么原样要么完整跳转），
     * quad 必须在此之前就位……两者矛盾，16B patch 无全原子序。
     * 现实约束：安装点在 QuickJSContext 类加载卡点/周期重试，XR 线程
     * 尚未跑 executeSealed 的概率最高；窗口仅安装瞬间、且只影响并发
     * 恰进 0xf33d4 的线程（崩溃而非缺钥匙），与交替现象无关。
     * 取窗口最小序：quad 先写 + barrier + 8B 原子写 LDR/BR，
     * 把「LDR 已生效但 quad 未就位」的必崩窗口压到零，
     * 只剩「quad 踩原指令 3/4、线程恰执行到 0xf33dc」的极小窗口。 */
    memcpy((void*)(g_hook_addr + 8), &patch[2], 8);
    __builtin___clear_cache((char*)(g_hook_addr + 8),
                            (char*)(g_hook_addr + 16));
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    uint64_t head;
    memcpy(&head, patch, 8);
    __atomic_store_n((uint64_t*)g_hook_addr, head, __ATOMIC_SEQ_CST);
    __builtin___clear_cache((char*)g_hook_addr, (char*)(g_hook_addr + 8));
    if (mprotect((void*)page, (size_t)ps, PROT_READ|PROT_EXEC) != 0)
        LOGE("mprotect restore RX failed (page left RWX)");

    g_installed = 1;
    LOGI("installed @%p (base=%p size=%lx tramp=%p)",
         (void*)g_hook_addr, (void*)base, (unsigned long)size, (void*)tramp);
    return 0;
}

int aead_hook_is_installed(void) { return g_installed; }

void aead_hook_enable_compare_dump(int enable) { g_compare = enable; }
