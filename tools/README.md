# tools/ — 抓取后的离线处理工具

这些脚本跑在本机（VM）上，不进 APK。

## qbc_dis.py — QuickJS 字节码反汇编器

把抓到的 `.bin`（XR 云下发脚本的 QuickJS 字节码）反汇编成可读的指令流，
函数名、变量名、字符串常量、跳转目标都解析出来。

```sh
python3 qbc_dis.py <xxx.bin> [xxx.dis.txt] [--opcode=quickjs-opcode.h]
```

不给输出路径时默认写到输入同目录的同名 `.dis.txt`。结尾有校验行：
全部函数零错误解出、跳转目标都在指令边界上才算格式对上了。

## qbc_parse.py — 字节码结构打印器

只解析 `JS_WriteObject` 的结构（原子表、模块记录、函数记录、常量池），
不反汇编指令。调格式、定位解析错位时用：

```sh
python3 qbc_parse.py <xxx.bin>
```

## quickjs-opcode.h — 操作码表

取自 QuickJS 2024-01-13。`qbc_dis.py` 默认读它（脚本同目录）。
XR 分支的操作码编号与这一版一致（已验证）。

## pull-and-disassemble.py — 拉取 + 反汇编 + 推回

```sh
python3 pull-and-disassemble.py [--no-push] [--mirror=DIR]
```

从测试机把 `XRScriptCapture/` 拉到 `captures/`（默认），把新出现的
`.bin` 反汇编成 `.dis.txt`，再推回手机同一目录，App 里打开就能看。
已反汇编过的跳过。`--no-push` 只拉取和反汇编，不推回。

## 已验证的格式结论（2026-11-29，AntFarm.js）

- `BC_VERSION` 字节 = 67（XR 分支自定义，官方各版是 1/2/5）
- BC 标签号：12 = 函数字节码，13 = 模块（bignum 标签已删，新版编号）
- 函数记录：2024-01-13 布局——7 个 count（无 var_ref_count）、vardef 为
  `name/scope_level/scope_next+1/flags(u8)`、closure 标志 u8、debug 为
  `filename/line_num/pc2line`（无内嵌源码）
- 操作码：2024-01-13 版，SHORT_OPCODES 开启（字节 < 183 查表本身，
  否则查表 `[op+19]`）
- 样本：37,970 字节，624 个原子，114 个函数，零解码错误

## Atom resolution (corrected 2026-11-29)

Bytecode atom indices follow stock QuickJS `JS_WriteObject2` with the
`JS_WRITE_OBJ_BYTECODE` flag (`first_atom = JS_ATOM_END = 227`):

- Record atoms (function/variable/module names, debug filename) are stored
  as LEB128 of `(serialized_idx << 1)` (odd value = tagged-int atom).
- Bytecode atom operands are u32 serialized indices, no shift.
- Serialized index `< 227` = a predefined atom from `quickjs-atom.h`
  (DEF order, index 0 = JS_ATOM_NULL); `>= 227` = `table[idx - 227]`.

An earlier version of `qbc_dis.py` indexed the table directly, which
mislabelled most atoms (off by 227, and record atoms off by x2). The
AntFarm disassembly delivered 2026-11-29 ~13:15 has this error: its
per-op counts and function names are wrong (real counts are 1-3 per op,
56 `com.alipay` references total, not 333). The corrected files were
regenerated and pushed to the phone 2026-11-29 ~14:52.
