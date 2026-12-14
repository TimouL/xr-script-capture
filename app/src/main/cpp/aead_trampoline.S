/* XR4.0 aead_key hook trampoline (AArch64)
 *
 * 挂在 libquickjs-android-wrapper.so+0xf33d4（AEAD 核心入口）。
 * patch 为 LDR x16,#8; BR x16; .quad trampoline（16B，覆盖前 4 条原指令）。
 *
 * 入口状态（序言未执行）：
 *   sp      = 调用者入口 sp（原栈帧），[sp] = key 指针（指向 32B key）
 *   x7      = iv 指针（指向 24B IV）
 *   x0-x18  = 原参数/工作寄存器，必须原样保存还原
 *
 * 流程：开临时栈保存现场 -> 读 key_ptr/iv_ptr -> 调 C 回调 -> 还原 ->
 *       重放被覆盖的 4 条指令 -> 跳回 base+0xf33e4
 */
    .text
    .global aead_trampoline
    .type   aead_trampoline, %function
    .align  4
aead_trampoline:
    /* 开 0x140 临时栈（对齐16）。原入口 sp 现在是 our_sp+0x140 */
    sub     sp, sp, #0x140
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

    /* 读原入口的 key 指针：原 sp = sp + 0x140，*[原sp] = key_ptr */
    add     x0, sp, #0x140
    ldr     x0, [x0]              /* x0 = key_ptr（指向 32B key） */
    /* iv_ptr = 原 x7，已保存在 [sp,#0x70]（stp x7,x8 的低半） */
    ldr     x1, [sp, #0x70]       /* x1 = iv_ptr */

    /* 保存 key_ptr/iv_ptr 供对照 dump（x0/x1 会被 C 调用破坏） */
    stp     x0, x1, [sp, #0x20]

    /* 调用 C 回调 aead_hook_on_hit(key_ptr, iv_ptr) */
    bl      aead_hook_on_hit

    /* 恢复 NZCV */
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

    /* 收临时栈，恢复原入口 sp */
    add     sp, sp, #0x140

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
