#ifndef AEAD_HOOK_H
#define AEAD_HOOK_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 目标常量（eec73be9 样本，实测 2026-12-13） */
#define AEAD_SO_NAME        "libquickjs-android-wrapper.so"
#define AEAD_HOOK_VADDR     0xf33d4u     /* AEAD 核心入口 */
#define AEAD_RESUME_VADDR   0xf33e4u     /* 跳回点：被覆盖的 4 条指令之后 */
#define AEAD_FIRST_WORD     0xa9ba7bfdu  /* 0xf33d4 首 4B: stp x29,x30,[sp,#-0x60]! */
#define AEAD_PATCH_BYTES    16           /* 覆盖 4 条指令 = 16B */

/* 安装 hook：找 so 基址、校验指纹、patch 0xf33d4。返回 0 成功。 */
int  aead_hook_install(void);
int  aead_hook_is_installed(void);

/* trampoline 调用的 C 回调：key_ptr=入口[sp]处的 8B 指针(指向32B key)，
 * iv_ptr=x7 处指针(指向24B IV,可为0)。本函数解引用并 JNI 回调 onAeadKey。
 * 用 C 函数而非汇编直做，是为让重的 JNI 逻辑在独立栈帧运行。 */
void aead_hook_on_hit(uintptr_t key_ptr, uintptr_t iv_ptr);

/* 对照 dump（验收用，验收后删）：记录一次 +0x18 指针值供比对。 */
void aead_hook_compare_dump(uintptr_t session_struct_ptr);
void aead_hook_enable_compare_dump(int enable);

/* jni_bridge.c 实现：把 32B key 回调 Java AeadKeySink.onAeadKey。
 * 返回 0=交付成功, 非0=失败（不打印 key 内容）。 */
int jni_deliver_key(const uint8_t *key32, const uint8_t *iv24);

#ifdef __cplusplus
}
#endif
#endif
