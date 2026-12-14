/* XR4.0 aead_key hook trampoline (AArch64)
 *
 * 挂在 libquickjs-android-wrapper.so+0xf33d4（AEAD 核心入口）。
 * patch 为 LDR x16,#8; BR x16; .quad trampoline（16B，覆盖前 4 条原指令）。
 *
 * 入口状态（序言未执行）：
 *   sp      = 调用者入口 sp（原栈帧），[sp] = key 指针（指向 32B key）
 *   x7      = iv 指针（指向 24B IV）
 *   x0-x18  = 原参数/工作寄存器，必须原样保存还原
 *   q0-q31/FPCR/FPSR 一并保存还原：回调走 JNI+Java+文件 IO，必踩
 *   caller-saved SIMD（v0-v7/v16-v31）。按 AAPCS 调用者本不该跨调用
 *   依赖它们、AEAD 参数也不在 SIMD 里，理论上踩了无害；但 trampoline
 *   不是正常被调用者，全保存消除这一候选，不留「偶发解密异常」尾巴。
 *   x16 例外：patch 的 LDR x16/BR x16 与跳回的 ldr x16/br x16 必踩，
 *   x16/x17 是 IP scratch、被调用者不读入参值，ABI 合法，不修。
 *
 * 流程：开临时栈保存现场 -> 读 key_ptr/iv_ptr -> 调 C 回调 -> 还原 ->
 *       重放被覆盖的 4 条指令 -> 跳回 base+0xf33e4
 */
    .text
    .global aead_trampoline
    .type   aead_trampoline, %function
    .align  4
aead_trampoline:
    /* 开 0x340 临时栈（对齐16）：0x140 通用寄存器区 + 0x200 SIMD 区。
     * 原入口 sp 现在是 our_sp+0x340 */
    sub     sp, sp, #0x340
    /* stp q 偏移上限 504，SIMD 区用 x16 作基址（x16 已被 patch 踩、
     * 属 IP scratch，保存的 x16 本就是 trampoline 地址，不再保真） */
    add     x16, sp, #0x140
    stp     q0,  q1,  [x16]
    stp     q2,  q3,  [x16, #0x20]
    stp     q4,  q5,  [x16, #0x40]
    stp     q6,  q7,  [x16, #0x60]
    stp     q8,  q9,  [x16, #0x80]
    stp     q10, q11, [x16, #0xa0]
    stp     q12, q13, [x16, #0xc0]
    stp     q14, q15, [x16, #0xe0]
    stp     q16, q17, [x16, #0x100]
    stp     q18, q19, [x16, #0x120]
    stp     q20, q21, [x16, #0x140]
    stp     q22, q23, [x16, #0x160]
    stp     q24, q25, [x16, #0x180]
    stp     q26, q27, [x16, #0x1a0]
    stp     q28, q29, [x16, #0x1c0]
    stp     q30, q31, [x16, #0x1e0]
    stp     x29, x30, [sp, #0x120]
    stp     x27, x28, [sp, #0x110]
    stp     x25, x26, [sp, #0x100]
    stp     x23, x24, [sp, #0xf0]
    stp     x21, x22, [sp, #0xe0]
    stp     x19, x20, [sp, #0xd0]
    stp     x17, x18, [sp, #0xc0]
    stp     x15, x16, [sp, #0xb0]
    stp     x13, x14, [sp, #0xa0]
    stp     x11, x12, [sp, #0x90]
    stp     x9,  x10, [sp, #0x80]
    stp     x7,  x8,  [sp, #0x70]
    stp     x5,  x6,  [sp, #0x60]
    stp     x3,  x4,  [sp, #0x50]
    stp     x1,  x2,  [sp, #0x40]
    str     x0,       [sp, #0x38]
    /* 保存 NZCV（状态标志），用 mrs/msr */
    mrs     x0, nzcv
    str     x0,       [sp, #0x30]
    /* 保存 FPCR/FPSR（回调的浮点/SIMD 代码可能改舍入与累积标志） */
    mrs     x0, fpcr
    mrs     x1, fpsr
    stp     x0, x1, [sp, #0x10]

    /* 读原入口的 key 指针：原 sp = sp + 0x340，*[原sp] = key_ptr */
    add     x0, sp, #0x340
    ldr     x0, [x0]              /* x0 = key_ptr（指向 32B key） */
    /* iv_ptr = 原 x7，已保存在 [sp,#0x70]（stp x7,x8 的低半） */
    ldr     x1, [sp, #0x70]       /* x1 = iv_ptr */

    /* 保存 key_ptr/iv_ptr 供对照 dump（x0/x1 会被 C 调用破坏） */
    stp     x0, x1, [sp, #0x20]

    /* 调用 C 回调 aead_hook_on_hit(key_ptr, iv_ptr) */
    bl      aead_hook_on_hit

    /* 恢复 FPCR/FPSR 与 NZCV */
    ldp     x0, x1, [sp, #0x10]
    msr     fpcr, x0
    msr     fpsr, x1
    ldr     x0, [sp, #0x30]
    msr     nzcv, x0

    /* 恢复全部寄存器（逆序） */
    ldr     x0,       [sp, #0x38]
    ldp     x1,  x2,  [sp, #0x40]
    ldp     x3,  x4,  [sp, #0x50]
    ldp     x5,  x6,  [sp, #0x60]
    ldp     x7,  x8,  [sp, #0x70]
    ldp     x9,  x10, [sp, #0x80]
    ldp     x11, x12, [sp, #0x90]
    ldp     x13, x14, [sp, #0xa0]
    ldp     x15, x16, [sp, #0xb0]
    ldp     x17, x18, [sp, #0xc0]
    ldp     x19, x20, [sp, #0xd0]
    ldp     x21, x22, [sp, #0xe0]
    ldp     x23, x24, [sp, #0xf0]
    ldp     x25, x26, [sp, #0x100]
    ldp     x27, x28, [sp, #0x110]
    ldp     x29, x30, [sp, #0x120]
    add     x16, sp, #0x140
    ldp     q0,  q1,  [x16]
    ldp     q2,  q3,  [x16, #0x20]
    ldp     q4,  q5,  [x16, #0x40]
    ldp     q6,  q7,  [x16, #0x60]
    ldp     q8,  q9,  [x16, #0x80]
    ldp     q10, q11, [x16, #0xa0]
    ldp     q12, q13, [x16, #0xc0]
    ldp     q14, q15, [x16, #0xe0]
    ldp     q16, q17, [x16, #0x100]
    ldp     q18, q19, [x16, #0x120]
    ldp     q20, q21, [x16, #0x140]
    ldp     q22, q23, [x16, #0x160]
    ldp     q24, q25, [x16, #0x180]
    ldp     q26, q27, [x16, #0x1a0]
    ldp     q28, q29, [x16, #0x1c0]
    ldp     q30, q31, [x16, #0x1e0]

    /* 收临时栈，恢复原入口 sp */
    add     sp, sp, #0x340

    /* 重放被覆盖的 4 条原指令（此刻 sp = 原入口 sp） */
    stp     x29, x30, [sp, #-0x60]!     /* 0xf33d4 */
    str     x28, [sp, #0x10]            /* 0xf33d8 */
    stp     x26, x25, [sp, #0x20]       /* 0xf33dc */
    stp     x24, x23, [sp, #0x30]       /* 0xf33e0 */

    /* 跳回 g_resume：从 C 全局变量读取绝对地址（安装时已设为 base+0xf33e4）。
     * 用 ADRP+ADD 取全局变量地址，再 ldr x16,[addr] 拿值。 */
    adrp    x16, g_resume_ptr
    add     x16, x16, :lo12:g_resume_ptr
    ldr     x16, [x16]
    br      x16
    .size   aead_trampoline, .-aead_trampoline

    .data
    .align  8
    .global g_resume_ptr
    .hidden g_resume_ptr                /* 强制直接 PC 相对访问，不走 GOT */
g_resume_ptr:
    .quad   0                           /* 安装时写入 base+0xf33e4 */
