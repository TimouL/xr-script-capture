package com.tim.xrscriptcapture;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-Java port of tools/qbc_dis.py: disassembles QuickJS bytecode as
 * produced by XRadiant's QuickJS fork.
 *
 * Format (verified against the AntFarm.js capture, 2026-11-29):
 * - JS_WriteObject layout, BC_VERSION byte = 67 (fork custom)
 * - BC tags: master numbering (12 FUNCTION_BYTECODE, 13 MODULE)
 * - function record: 2024-01-13 layout (7 counts, vardef scope_level +
 *   scope_next+1, closure flags u8, debug filename + line_num + pc2line,
 *   NO embedded source)
 * - opcodes: 2024-01-13 quickjs-opcode.h, SHORT_OPCODES on
 * - atoms: stock JS_WriteObject2 with JS_WRITE_OBJ_BYTECODE, first_atom =
 *   JS_ATOM_END = 227. Serialized atom index &lt; 227 is a predefined atom
 *   (JS_ATOM_NULL + the 226 DEF entries of tools/quickjs-atom.h, in file
 *   order); &gt;= 227 indexes the serialized atom table at idx - 227.
 *   Record atoms (function/var/closure/debug-file/module names) are stored
 *   as LEB128 of (idx &lt;&lt; 1); an odd value is a tagged-int atom.
 *   (v1.4 got this wrong and indexed the table directly, shifting every
 *   label; fixed in v1.5 to match the corrected qbc_dis.py.)
 *
 * No Android dependencies, so it can be unit-tested on a plain JVM:
 *   javac QbcDisassembler.java && java QbcDisassembler xxx.bin quickjs-opcode.h [out]
 * The output is byte-identical to qbc_dis.py's (same title line aside).
 */
public final class QbcDisassembler {

    private QbcDisassembler() {
        r = null;
        ops = null;
    }

    // ---------------- opcode table ----------------

    private static final class OpEntry {
        final String name;
        final int size;
        final String fmt;

        OpEntry(String name, int size, String fmt) {
            this.name = name;
            this.size = size;
            this.fmt = fmt;
        }
    }

    private static final Pattern DEF_RE = Pattern.compile(
            "\\s*DEF\\(\\s*(\\w+)\\s*,\\s*(\\d+)\\s*,\\s*\\d+\\s*,\\s*\\d+\\s*,\\s*(\\w+)\\s*\\)");
    private static final Pattern DEF_LOWER_RE = Pattern.compile(
            "\\s*def\\(\\s*(\\w+)\\s*,\\s*(\\d+)\\s*,\\s*\\d+\\s*,\\s*\\d+\\s*,\\s*(\\w+)\\s*\\)");
    private static final Pattern DEF_COUNT_RE = Pattern.compile("\\s*def\\(");

    private static final class OpcodeTable {
        final List<OpEntry> table = new ArrayList<>();
        final Map<String, Integer> defIndex = new HashMap<>();
        int tempCount;
        int opTempStart;
        int opPush0;
        int opGetLoc0;
        int opGetArg0;
        int opGetVarRef0;
        int opCall0;

        OpEntry entry(int op) {
            if (op < opTempStart) {
                return table.get(op);
            }
            int idx = op + tempCount;
            if (idx >= table.size()) {
                return null;
            }
            return table.get(idx);
        }
    }

    private static OpcodeTable parseOpcodeTable(String text) {
        OpcodeTable t = new OpcodeTable();
        int defCount = 0;
        for (String line : text.split("\n")) {
            // lookingAt() = Python re.match: anchored at line start, so the
            // commented-out "//DEF(...)" line and "#define def(...)" are skipped.
            Matcher m = DEF_RE.matcher(line);
            if (m.lookingAt()) {
                t.table.add(new OpEntry(m.group(1), Integer.parseInt(m.group(2)), m.group(3)));
                t.defIndex.put(m.group(1), defCount);
                defCount++;
                continue;
            }
            m = DEF_LOWER_RE.matcher(line);
            if (m.lookingAt()) {
                t.table.add(new OpEntry(m.group(1), Integer.parseInt(m.group(2)), m.group(3)));
            }
        }
        t.tempCount = 0;
        for (String line : text.split("\n")) {
            if (DEF_COUNT_RE.matcher(line).lookingAt()) {
                t.tempCount++;
            }
        }
        t.opTempStart = t.defIndex.get("nop") + 1;
        t.opPush0 = t.defIndex.get("push_0");
        t.opGetLoc0 = t.defIndex.get("get_loc0");
        t.opGetArg0 = t.defIndex.get("get_arg0");
        t.opGetVarRef0 = t.defIndex.get("get_var_ref0");
        t.opCall0 = t.defIndex.get("call0");
        return t;
    }

    // ---------------- binary reader ----------------

    private static final class Reader {
        final byte[] data;
        int pos;

        Reader(byte[] data) {
            this.data = data;
        }

        int u8() {
            return data[pos++] & 0xff;
        }

        int i8() {
            int v = u8();
            return v >= 128 ? v - 256 : v;
        }

        int u16() {
            int v = (data[pos] & 0xff) | ((data[pos + 1] & 0xff) << 8);
            pos += 2;
            return v;
        }

        int i16() {
            int v = u16();
            return v >= 32768 ? v - 65536 : v;
        }

        long u32() {
            long v = (data[pos] & 0xffL) | ((data[pos + 1] & 0xffL) << 8)
                    | ((data[pos + 2] & 0xffL) << 16) | ((data[pos + 3] & 0xffL) << 24);
            pos += 4;
            return v;
        }

        int i32() {
            return (int) u32();
        }

        long leb128() {
            long v = 0;
            int shift = 0;
            while (true) {
                int b = data[pos++] & 0xff;
                v |= (long) (b & 0x7f) << shift;
                if ((b & 0x80) == 0) {
                    return v;
                }
                shift += 7;
            }
        }

        long sleb128() {
            long v = 0;
            int shift = 0;
            while (true) {
                int b = data[pos++] & 0xff;
                v |= (long) (b & 0x7f) << shift;
                shift += 7;
                if ((b & 0x80) == 0) {
                    if ((b & 0x40) != 0) {
                        v |= -(1L << shift);
                    }
                    return v;
                }
            }
        }

        String readStr() {
            long v = leb128();
            int ln = (int) (v >> 1);
            boolean wide = (v & 1) != 0;
            String s;
            if (wide) {
                s = new String(data, pos, ln * 2, StandardCharsets.UTF_16LE);
                pos += ln * 2;
            } else {
                s = new String(data, pos, ln, StandardCharsets.UTF_8);
                pos += ln;
            }
            return s;
        }
    }

    // ---------------- structures ----------------

    private static final class Func {
        String name = "";
        int flags;
        int kind;
        int argCount;
        int varCount;
        int definedArgCount;
        int stackSize;
        int closureVarCount;
        int cpoolCount;
        int bcLen;
        final List<String> vardefs = new ArrayList<>();
        final List<String> closureVars = new ArrayList<>();
        byte[] bc = new byte[0];
        String debugFile = "";
        long debugLine;
        byte[] pc2line = new byte[0];
        final List<Object[]> cpool = new ArrayList<>();
    }

    /** A parsed constant-pool value: [type, value]. type is "null", "undef",
     * "bool", "int", "float", "str", "func", or "module:<name>". */
    private final Reader r;
    private final List<String> atoms = new ArrayList<>();
    private final List<Func> funcs = new ArrayList<>();
    private final OpcodeTable ops;

    private QbcDisassembler(byte[] data, OpcodeTable ops) {
        this.r = new Reader(data);
        this.ops = ops;
    }

    /** JS_ATOM_END in quickjs-2024-01-13. Serialized atom indices below
     * this are predefined atoms; at or above it they index the serialized
     * atom table at (idx - FIRST_ATOM). */
    private static final int FIRST_ATOM = 227;

    /** Predefined atoms, index 0..226: JS_ATOM_NULL ("null") followed by the
     * 226 DEF entries of tools/quickjs-atom.h in file order. Embedded here
     * (instead of an asset) so the JVM test path works unchanged. Generated
     * from tools/quickjs-atom.h; must stay in sync with qbc_dis.py. */
    private static final String[] PREDEF_ATOMS = {
        "null", "null", "false", "true", "if", "else", "return", "var",
        "this", "delete", "void", "typeof", "new", "in", "instanceof", "do",
        "while", "for", "break", "continue", "switch", "case", "default", "throw",
        "try", "catch", "finally", "function", "debugger", "with", "class", "const",
        "enum", "export", "extends", "import", "super", "implements", "interface", "let",
        "package", "private", "protected", "public", "static", "yield", "await", "empty_string",
        "length", "fileName", "lineNumber", "message", "cause", "errors", "stack", "name",
        "toString", "toLocaleString", "valueOf", "eval", "prototype", "constructor", "configurable", "writable",
        "enumerable", "value", "get", "set", "of", "__proto__", "undefined", "number",
        "boolean", "string", "object", "symbol", "integer", "unknown", "arguments", "callee",
        "caller", "_eval_", "_ret_", "_var_", "_arg_var_", "_with_", "lastIndex", "target",
        "index", "input", "defineProperties", "apply", "join", "concat", "split", "construct",
        "getPrototypeOf", "setPrototypeOf", "isExtensible", "preventExtensions", "has", "deleteProperty", "defineProperty", "getOwnPropertyDescriptor",
        "ownKeys", "add", "done", "next", "values", "source", "flags", "global",
        "unicode", "raw", "new_target", "this_active_func", "home_object", "computed_field", "static_computed_field", "class_fields_init",
        "brand", "hash_constructor", "as", "from", "meta", "_default_", "_star_", "Module",
        "then", "resolve", "reject", "promise", "proxy", "revoke", "async", "exec",
        "groups", "indices", "status", "reason", "globalThis", "bigint", "bigfloat", "bigdecimal",
        "roundingMode", "maximumSignificantDigits", "maximumFractionDigits", "not_equal", "timed_out", "ok", "toJSON", "Object",
        "Array", "Error", "Number", "String", "Boolean", "Symbol", "Arguments", "Math",
        "JSON", "Date", "Function", "GeneratorFunction", "ForInIterator", "RegExp", "ArrayBuffer", "SharedArrayBuffer",
        "Uint8ClampedArray", "Int8Array", "Uint8Array", "Int16Array", "Uint16Array", "Int32Array", "Uint32Array", "BigInt64Array",
        "BigUint64Array", "Float32Array", "Float64Array", "DataView", "BigInt", "BigFloat", "BigFloatEnv", "BigDecimal",
        "OperatorSet", "Operators", "Map", "Set", "WeakMap", "WeakSet", "Map_Iterator", "Set_Iterator",
        "Array_Iterator", "String_Iterator", "RegExp_String_Iterator", "Generator", "Proxy", "Promise", "PromiseResolveFunction", "PromiseRejectFunction",
        "AsyncFunction", "AsyncFunctionResolve", "AsyncFunctionReject", "AsyncGeneratorFunction", "AsyncGenerator", "EvalError", "RangeError", "ReferenceError",
        "SyntaxError", "TypeError", "URIError", "InternalError", "Private_brand", "Symbol_toPrimitive", "Symbol_iterator", "Symbol_match",
        "Symbol_matchAll", "Symbol_replace", "Symbol_search", "Symbol_split", "Symbol_toStringTag", "Symbol_isConcatSpreadable", "Symbol_hasInstance", "Symbol_species",
        "Symbol_unscopables", "Symbol_asyncIterator", "Symbol_operatorSet"
    };

    private String atomName(long idx) {
        if (idx < 0) {
            return "<atom#" + idx + "?>";
        }
        if (idx < FIRST_ATOM) {
            return idx < PREDEF_ATOMS.length
                    ? PREDEF_ATOMS[(int) idx] : "<predef#" + idx + "?>";
        }
        long j = idx - FIRST_ATOM;
        if (j >= 0 && j < atoms.size()) {
            return atoms.get((int) j);
        }
        return "<atom#" + idx + "?>";
    }

    /** Read one record atom: LEB128 of (idx &lt;&lt; 1); an odd value is a
     * tagged-int atom. Mirrors read_atom() in qbc_dis.py. */
    private String readAtom() {
        long v = r.leb128();
        if ((v & 1) != 0) {
            return "<int#" + (v >> 1) + ">";
        }
        return atomName(v >> 1);
    }

    private Object[] parseValue() throws Exception {
        int tag = r.u8();
        switch (tag) {
            case 1:
                return new Object[]{"null", null};
            case 2:
                return new Object[]{"undef", null};
            case 3:
                return new Object[]{"bool", Boolean.FALSE};
            case 4:
                return new Object[]{"bool", Boolean.TRUE};
            case 5:
                return new Object[]{"int", r.sleb128()};
            case 6: {
                long bits = 0;
                for (int i = 0; i < 8; i++) {
                    bits |= (long) (r.data[r.pos++] & 0xff) << (8 * i);
                }
                return new Object[]{"float", Double.longBitsToDouble(bits)};
            }
            case 7:
                return new Object[]{"str", r.readStr()};
            case 12:
                return new Object[]{"func", parseFunction()};
            case 13:
                return new Object[]{"module", parseModule()};
            default:
                throw new IllegalArgumentException(
                        "unknown cpool tag " + tag + " @" + (r.pos - 1));
        }
    }

    private Object[] parseModule() throws Exception {
        String name = readAtom();
        long req = r.leb128();
        for (long i = 0; i < req; i++) {
            r.leb128();
            parseValue();
        }
        long exp = r.leb128();
        for (long i = 0; i < exp; i++) {
            int et = r.u8();
            if (et == 0) {
                r.leb128();
            } else {
                r.leb128();
                r.leb128();
            }
            r.leb128();
        }
        long star = r.leb128();
        for (long i = 0; i < star; i++) {
            r.leb128();
        }
        long imp = r.leb128();
        for (long i = 0; i < imp; i++) {
            r.leb128();
            r.u8();
            r.leb128();
            r.leb128();
        }
        r.u8(); // has_tla
        return new Object[]{"module:" + name, parseValue()};
    }

    private Func parseFunction() throws Exception {
        Func f = new Func();
        f.flags = r.u16();
        r.u8(); // js_mode
        f.kind = (f.flags >> 4) & 3;
        f.name = readAtom();
        f.argCount = (int) r.leb128();
        f.varCount = (int) r.leb128();
        f.definedArgCount = (int) r.leb128();
        f.stackSize = (int) r.leb128();
        f.closureVarCount = (int) r.leb128();
        f.cpoolCount = (int) r.leb128();
        f.bcLen = (int) r.leb128();
        long nvar = r.leb128();
        for (long i = 0; i < nvar; i++) {
            String vn = readAtom();
            r.leb128();
            r.leb128();
            r.u8();
            f.vardefs.add(vn);
        }
        for (int i = 0; i < f.closureVarCount; i++) {
            String vn = readAtom();
            r.leb128();
            r.u8();
            f.closureVars.add(vn);
        }
        f.bc = new byte[f.bcLen];
        System.arraycopy(r.data, r.pos, f.bc, 0, f.bcLen);
        r.pos += f.bcLen;
        boolean hasDebug = ((f.flags >> 10) & 1) != 0;
        if (hasDebug) {
            f.debugFile = readAtom();
            f.debugLine = r.leb128();
            int pcl = (int) r.leb128();
            f.pc2line = new byte[pcl];
            System.arraycopy(r.data, r.pos, f.pc2line, 0, pcl);
            r.pos += pcl;
        }
        for (int i = 0; i < f.cpoolCount; i++) {
            f.cpool.add(parseValue());
        }
        funcs.add(f);
        return f;
    }

    // ---------------- pc2line ----------------

    private static final int PC2LINE_BASE = -1;
    private static final int PC2LINE_RANGE = 5;
    private static final int PC2LINE_OP_FIRST = 1;

    private Map<Integer, Integer> lineMap(Func f) {
        Map<Integer, Integer> res = new HashMap<>();
        if (f.pc2line.length == 0) {
            return res;
        }
        byte[] buf = f.pc2line;
        int p = 0;
        int pc = 0;
        long line = f.debugLine;
        List<int[]> segments = new ArrayList<>();
        segments.add(new int[]{0, (int) line});
        while (p < buf.length) {
            int op = buf[p++] & 0xff;
            if (op == 0) {
                long[] dpc = readLeb(buf, p);
                p = (int) dpc[1];
                long[] dline = readSleb(buf, p);
                p = (int) dline[1];
                pc += (int) dpc[0];
                line += dline[0];
            } else {
                op -= PC2LINE_OP_FIRST;
                pc += op / PC2LINE_RANGE;
                line += (op % PC2LINE_RANGE) + PC2LINE_BASE;
            }
            segments.add(new int[]{pc, (int) line});
        }
        for (int i = 0; i < segments.size(); i++) {
            int spc = segments.get(i)[0];
            int sline = segments.get(i)[1];
            int epc = i + 1 < segments.size() ? segments.get(i + 1)[0] : (1 << 30);
            for (int pcc = spc; pcc < Math.min(epc, f.bcLen); pcc++) {
                res.put(pcc, sline);
            }
        }
        return res;
    }

    private static long[] readLeb(byte[] buf, int p) {
        long v = 0;
        int s = 0;
        while (true) {
            int b = buf[p++] & 0xff;
            v |= (long) (b & 0x7f) << s;
            if ((b & 0x80) == 0) {
                return new long[]{v, p};
            }
            s += 7;
        }
    }

    private static long[] readSleb(byte[] buf, int p) {
        long v = 0;
        int s = 0;
        while (true) {
            int b = buf[p++] & 0xff;
            v |= (long) (b & 0x7f) << s;
            s += 7;
            if ((b & 0x80) == 0) {
                if ((b & 0x40) != 0) {
                    v |= -(1L << s);
                }
                return new long[]{v, p};
            }
        }
    }

    // ---------------- Python repr helpers ----------------

    /** Mimics Python repr() for str: single quotes unless the string holds
     * a single quote and no double quote; escapes backslash, the quote char,
     * \n \r \t and other control chars as \xHH. */
    static String pyRepr(String s) {
        if (s == null) {
            return "''";
        }
        boolean hasSingle = s.indexOf('\'') >= 0;
        boolean hasDouble = s.indexOf('"') >= 0;
        char q = (hasSingle && !hasDouble) ? '"' : '\'';
        StringBuilder sb = new StringBuilder(s.length() + 2);
        sb.append(q);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\') {
                sb.append("\\\\");
            } else if (c == q) {
                sb.append('\\').append(q);
            } else if (c == '\n') {
                sb.append("\\n");
            } else if (c == '\r') {
                sb.append("\\r");
            } else if (c == '\t') {
                sb.append("\\t");
            } else if (c < 0x20 || c == 0x7f) {
                sb.append(String.format("\\x%02x", (int) c));
            } else {
                sb.append(c);
            }
        }
        sb.append(q);
        return sb.toString();
    }

    /** Mimics Python repr() for float (best effort for cpool values). */
    static String pyFloatRepr(double v) {
        if (Double.isNaN(v)) {
            return "nan";
        }
        if (Double.isInfinite(v)) {
            return v > 0 ? "inf" : "-inf";
        }
        String s = Double.toString(v);
        int e = s.indexOf('E');
        if (e >= 0) {
            String mant = s.substring(0, e);
            int exp = Integer.parseInt(s.substring(e + 1));
            if (!mant.contains(".")) {
                mant += ".0";
            }
            return mant + "e" + (exp >= 0 ? "+" : "-") + String.format("%02d", Math.abs(exp));
        }
        return s;
    }

    private String fmtCpool(Object[] v) {
        String t = (String) v[0];
        Object val = v[1];
        switch (t) {
            case "str":
                return pyRepr((String) val);
            case "int":
                return Long.toString((Long) val);
            case "float":
                return pyFloatRepr((Double) val);
            case "bool":
                return ((Boolean) val) ? "true" : "false";
            case "null":
                return "null";
            case "undef":
                return "undefined";
            case "func":
                return "<function " + pyRepr(((Func) val).name) + ">";
            default:
                return "<" + t + ">";
        }
    }

    // ---------------- disassembler ----------------

    private static final class Insn {
        final int pc;
        final String name;
        final int size;
        final String operand;
        final Integer target;

        Insn(int pc, String name, int size, String operand, Integer target) {
            this.pc = pc;
            this.name = name;
            this.size = size;
            this.operand = operand;
            this.target = target;
        }
    }

    private List<String> disassemble(Func f, int fid, List<String> errors) {
        byte[] bc = f.bc;
        int len = bc.length;
        List<Insn> insns = new ArrayList<>();
        int pc = 0;
        while (pc < len) {
            int op = bc[pc] & 0xff;
            OpEntry ent = ops.entry(op);
            if (ent == null) {
                errors.add("invalid opcode 0x" + String.format("%02x", op) + " @" + pc);
                insns.add(new Insn(pc, "INVALID(0x" + String.format("%02x", op) + ")", 1, "", null));
                pc += 1;
                continue;
            }
            String name = ent.name;
            int size = ent.size;
            String fmt = ent.fmt;
            if (pc + size > len) {
                errors.add("truncated " + name + " @" + pc);
                insns.add(new Insn(pc, name + " (truncated)", len - pc, "", null));
                pc = len;
                break;
            }
            String operand = "";
            Integer target = null;
            try {
                switch (fmt) {
                    case "none":
                        break;
                    case "none_int":
                        operand = Integer.toString(op - ops.opPush0);
                        break;
                    case "none_loc": {
                        int idx = (op - ops.opGetLoc0) % 4;
                        operand = idx + ": " + (idx < f.vardefs.size() ? f.vardefs.get(idx) : "?");
                        break;
                    }
                    case "none_arg": {
                        int idx = (op - ops.opGetArg0) % 4;
                        operand = idx + ": " + (idx < f.argCount ? f.vardefs.get(idx) : "?");
                        break;
                    }
                    case "none_var_ref": {
                        int idx = (op - ops.opGetVarRef0) % 4;
                        operand = idx + ": " + (idx < f.closureVars.size() ? f.closureVars.get(idx) : "?");
                        break;
                    }
                    case "npopx":
                        operand = Integer.toString(op - ops.opCall0);
                        break;
                    case "u8":
                        operand = Integer.toString(bc[pc + 1] & 0xff);
                        break;
                    case "i8":
                        operand = Integer.toString(i8At(bc, pc + 1));
                        break;
                    case "u16":
                    case "npop":
                        operand = Integer.toString(u16At(bc, pc + 1));
                        break;
                    case "npop_u16":
                        operand = u16At(bc, pc + 1) + "," + u16At(bc, pc + 3);
                        break;
                    case "i16":
                        operand = Integer.toString(i16At(bc, pc + 1));
                        break;
                    case "i32":
                        operand = Integer.toString(i32At(bc, pc + 1));
                        break;
                    case "u32":
                        operand = Long.toString(u32At(bc, pc + 1));
                        break;
                    case "label":
                        target = (pc + 1) + i32At(bc, pc + 1);
                        operand = "-> " + target;
                        break;
                    case "label8":
                        target = (pc + 1) + i8At(bc, pc + 1);
                        operand = "-> " + target;
                        break;
                    case "label16":
                        target = (pc + 1) + i16At(bc, pc + 1);
                        operand = "-> " + target;
                        break;
                    case "label_u16":
                        target = (pc + 1) + i32At(bc, pc + 1);
                        operand = "-> " + target + ", " + u16At(bc, pc + 5);
                        break;
                    case "atom":
                        operand = pyRepr(atomName(u32At(bc, pc + 1)));
                        break;
                    case "atom_u8":
                        operand = pyRepr(atomName(u32At(bc, pc + 1))) + ", " + (bc[pc + 5] & 0xff);
                        break;
                    case "atom_u16":
                        operand = pyRepr(atomName(u32At(bc, pc + 1))) + ", " + u16At(bc, pc + 5);
                        break;
                    case "atom_label_u8":
                        target = (pc + 5) + i32At(bc, pc + 5);
                        operand = pyRepr(atomName(u32At(bc, pc + 1))) + ", -> " + target + ", " + (bc[pc + 9] & 0xff);
                        break;
                    case "atom_label_u16":
                        target = (pc + 5) + i32At(bc, pc + 5);
                        operand = pyRepr(atomName(u32At(bc, pc + 1))) + ", -> " + target + ", " + u16At(bc, pc + 9);
                        break;
                    case "const": {
                        int idx = (int) u32At(bc, pc + 1);
                        operand = idx + ": " + (idx < f.cpool.size() ? fmtCpool(f.cpool.get(idx)) : "?");
                        break;
                    }
                    case "const8": {
                        int idx = bc[pc + 1] & 0xff;
                        operand = idx + ": " + (idx < f.cpool.size() ? fmtCpool(f.cpool.get(idx)) : "?");
                        break;
                    }
                    case "var_ref": {
                        int idx = u16At(bc, pc + 1);
                        operand = idx + ": " + (idx < f.closureVars.size() ? f.closureVars.get(idx) : "?");
                        break;
                    }
                    case "loc": {
                        int idx = u16At(bc, pc + 1);
                        operand = idx + ": " + (idx < f.vardefs.size() ? f.vardefs.get(idx) : "?");
                        break;
                    }
                    case "loc8": {
                        int idx = bc[pc + 1] & 0xff;
                        operand = idx + ": " + (idx < f.vardefs.size() ? f.vardefs.get(idx) : "?");
                        break;
                    }
                    case "arg": {
                        int idx = u16At(bc, pc + 1);
                        operand = idx + ": " + (idx < f.argCount ? f.vardefs.get(idx) : "?");
                        break;
                    }
                    default:
                        operand = "<fmt " + fmt + "?>";
                        errors.add("unhandled fmt " + fmt + " @" + pc);
                        break;
                }
            } catch (Exception e) {
                errors.add("decode error " + name + " " + fmt + " @" + pc + ": " + e);
            }
            insns.add(new Insn(pc, name, size, operand, target));
            pc += size;
        }
        Set<Integer> targets = new HashSet<>();
        Set<Integer> starts = new HashSet<>();
        for (Insn in : insns) {
            starts.add(in.pc);
            if (in.target != null) {
                targets.add(in.target);
            }
        }
        for (int t : targets) {
            if (!starts.contains(t)) {
                errors.add("jump target " + t + " not on instruction boundary");
            }
        }
        Map<Integer, Integer> lmap = lineMap(f);
        List<String> out = new ArrayList<>();
        out.add(String.format("=== [%d] function %s  (args=%d vars=%d defined_args=%d stack=%d closure=%d cpool=%d bc_len=%d kind=%d file=%s line=%d) ===",
                fid, pyRepr(f.name), f.argCount, f.varCount, f.definedArgCount, f.stackSize,
                f.closureVarCount, f.cpoolCount, f.bcLen, f.kind, pyRepr(f.debugFile), f.debugLine));
        if (!f.vardefs.isEmpty()) {
            List<String> parts = new ArrayList<>();
            for (int i = 0; i < f.vardefs.size(); i++) {
                parts.add(i + ":" + f.vardefs.get(i));
            }
            out.add("    vars: " + String.join(", ", parts));
        }
        if (!f.closureVars.isEmpty()) {
            List<String> parts = new ArrayList<>();
            for (int i = 0; i < f.closureVars.size(); i++) {
                parts.add(i + ":" + f.closureVars.get(i));
            }
            out.add("    closure: " + String.join(", ", parts));
        }
        Integer lastLine = null;
        for (Insn in : insns) {
            Integer ln = lmap.get(in.pc);
            if (ln != null && !ln.equals(lastLine)) {
                out.add("    ; line " + ln);
                lastLine = ln;
            }
            String mark = targets.contains(in.pc) ? "L" + in.pc + ":" : "    ";
            out.add(String.format("%s %5d: %-18s %s", mark, in.pc, in.name, in.operand));
        }
        return out;
    }

    private static int i8At(byte[] bc, int o) {
        int v = bc[o] & 0xff;
        return v >= 128 ? v - 256 : v;
    }

    private static int u16At(byte[] bc, int o) {
        return (bc[o] & 0xff) | ((bc[o + 1] & 0xff) << 8);
    }

    private static int i16At(byte[] bc, int o) {
        int v = u16At(bc, o);
        return v >= 32768 ? v - 65536 : v;
    }

    private static long u32At(byte[] bc, int o) {
        return (bc[o] & 0xffL) | ((bc[o + 1] & 0xffL) << 8)
                | ((bc[o + 2] & 0xffL) << 16) | ((bc[o + 3] & 0xffL) << 24);
    }

    private static int i32At(byte[] bc, int o) {
        return (int) u32At(bc, o);
    }

    // ---------------- top level ----------------

    /** Disassemble one .bin capture. `title` becomes the first header line. */
    public static String disassemble(byte[] data, String opcodeTableText, String title)
            throws Exception {
        OpcodeTable ops = parseOpcodeTable(opcodeTableText);
        QbcDisassembler q = new QbcDisassembler(data, ops);
        q.r.u8(); // BC_VERSION byte (67 for the XR fork; not validated here)
        long count = q.r.leb128();
        for (long i = 0; i < count; i++) {
            q.atoms.add(q.r.readStr());
        }
        q.parseValue(); // top-level object (module or function)
        if (q.r.pos != data.length) {
            throw new IllegalArgumentException(
                    "parse ended at " + q.r.pos + ", file is " + data.length);
        }
        List<String> outLines = new ArrayList<>();
        outLines.add(title);
        outLines.add("format: fork BC_VERSION=67, 2024-01-13 function records, master BC tags, 2024 opcodes (SHORT_OPCODES)");
        outLines.add("atoms: " + q.atoms.size() + ", functions: " + q.funcs.size());
        outLines.add("");
        List<String> allErrors = new ArrayList<>();
        for (int i = 0; i < q.funcs.size(); i++) {
            Func f = q.funcs.get(i);
            List<String> errs = new ArrayList<>();
            outLines.addAll(q.disassemble(f, i, errs));
            outLines.add("");
            for (String e : errs) {
                allErrors.add("[" + i + "] " + f.name + ": " + e);
            }
        }
        outLines.add("=== VALIDATION ===");
        if (!allErrors.isEmpty()) {
            outLines.add("ERRORS (" + allErrors.size() + "):");
            outLines.addAll(allErrors.subList(0, Math.min(50, allErrors.size())));
        } else {
            outLines.add("OK: all " + q.funcs.size()
                    + " functions decoded cleanly, all jump targets on instruction boundaries.");
        }
        return String.join("\n", outLines);
    }

    /** Same, reading the opcode table from a stream (e.g. an asset). */
    public static String disassemble(byte[] data, InputStream opcodeTable, String title)
            throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        byte[] tmp = new byte[8192];
        int n;
        while ((n = opcodeTable.read(tmp)) != -1) {
            buf.write(tmp, 0, n);
        }
        return disassemble(data, buf.toString(StandardCharsets.UTF_8.name()), title);
    }

    /** JVM test entry: java QbcDisassembler <bin> <quickjs-opcode.h> [out] [title] */
    public static void main(String[] args) throws Exception {
        byte[] data = Files.readAllBytes(Paths.get(args[0]));
        String table = new String(Files.readAllBytes(Paths.get(args[1])), StandardCharsets.UTF_8);
        String title = args.length > 3 ? args[3]
                : "QuickJS bytecode disassembly - " + new File(args[0]).getName();
        String text = disassemble(data, table, title);
        if (args.length > 2) {
            Files.write(Paths.get(args[2]), text.getBytes(StandardCharsets.UTF_8));
            System.out.println("wrote " + args[2] + " (" + text.split("\n", -1).length
                    + " lines, " + text.getBytes(StandardCharsets.UTF_8).length + " bytes)");
        } else {
            System.out.print(text);
        }
    }
}
