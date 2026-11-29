"""QuickJS bytecode disassembler for the XR fork format (AntFarm.js capture).

Format (established by parsing the .bin):
- JS_WriteObject layout, BC_VERSION byte = 67 (fork custom), 624 atoms
- BC tags: master numbering (12 FUNCTION_BYTECODE, 13 MODULE)
- function record: 2024-01-13 layout (7 counts, vardef scope_level +
  scope_next+1, closure flags u8, debug filename + line_num + pc2line,
  NO embedded source)
- opcodes: 2024-01-13 quickjs-opcode.h, SHORT_OPCODES on
  (byte -> entry: table[op] if op < OP_TEMP_START else table[op+19])
"""
import os, re, struct, sys

# usage: qbc_dis.py <bin> [out.dis.txt] [--opcode=quickjs-opcode.h]
args = [a for a in sys.argv[1:] if not a.startswith('--opcode')]
opcode_arg = None
for a in sys.argv[1:]:
    if a.startswith('--opcode='):
        opcode_arg = a.split('=', 1)[1]
OPCODE_H = opcode_arg or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), 'quickjs-opcode.h')
BIN = args[0]

# ---------------- opcode table ----------------
table = []          # file order: (name, size, fmt)
def_index = {}      # name -> index among DEF lines (== opcode byte)
def_count = 0
for line in open(OPCODE_H):
    m = re.match(r'\s*DEF\(\s*(\w+)\s*,\s*(\d+)\s*,\s*\d+\s*,\s*\d+\s*,\s*(\w+)\s*\)', line)
    if m:
        name, size, fmt = m.group(1), int(m.group(2)), m.group(3)
        table.append((name, size, fmt))
        def_index[name] = def_count
        def_count += 1
        continue
    m = re.match(r'\s*def\(\s*(\w+)\s*,\s*(\d+)\s*,\s*\d+\s*,\s*\d+\s*,\s*(\w+)\s*\)', line)
    if m:
        table.append((m.group(1), int(m.group(2)), m.group(3)))
TEMP_COUNT = sum(1 for line in open(OPCODE_H) if re.match(r'\s*def\(', line))
OP_TEMP_START = def_index['nop'] + 1
OP_PUSH_0 = def_index['push_0']
OP_GET_LOC0 = def_index['get_loc0']
OP_GET_ARG0 = def_index['get_arg0']
OP_GET_VAR_REF0 = def_index['get_var_ref0']
OP_CALL0 = def_index['call0']
OP_COUNT = def_count

def opcode_entry(op):
    if op < OP_TEMP_START:
        return table[op]
    idx = op + TEMP_COUNT
    if idx >= len(table):
        return None
    return table[idx]

# ---------------- binary reader ----------------
data = open(BIN, 'rb').read()
N = len(data)
pos = 0
atoms = []
FIRST_ATOM = 227  # JS_ATOM_END in quickjs-2024-01-13 (226 predefined DEF entries)
_predef = ['null']  # idx 0 = JS_ATOM_NULL
def _load_predef():
    import os
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'quickjs-atom.h')
    try:
        for line in open(p, encoding='utf-8'):
            line = line.strip()
            if line.startswith('DEF('):
                _predef.append(line.split(',', 1)[0][4:])
    except OSError:
        pass
_load_predef()

def u8():
    global pos; v = data[pos]; pos += 1; return v
def i8():
    v = u8(); return v - 256 if v >= 128 else v
def u16():
    global pos; v = data[pos] | (data[pos+1] << 8); pos += 2; return v
def i16():
    v = u16(); return v - 65536 if v >= 32768 else v
def u32():
    global pos; v = int.from_bytes(data[pos:pos+4], 'little'); pos += 4; return v
def i32():
    v = u32(); return v - 4294967296 if v >= 2147483648 else v
def leb128():
    global pos; v = 0; shift = 0
    while True:
        b = data[pos]; pos += 1
        v |= (b & 0x7f) << shift
        if not (b & 0x80): return v
        shift += 7
def sleb128():
    global pos; v = 0; shift = 0
    while True:
        b = data[pos]; pos += 1
        v |= (b & 0x7f) << shift; shift += 7
        if not (b & 0x80):
            if b & 0x40: v |= -(1 << shift)
            return v
def read_str():
    global pos; v = leb128(); ln, wide = v >> 1, v & 1
    if wide:
        s = data[pos:pos + ln*2].decode('utf-16-le', 'replace'); pos += ln*2
    else:
        s = data[pos:pos + ln].decode('utf-8', 'replace'); pos += ln
    return s
def atom_name(idx):
    # serialized atom index -> name (stock QuickJS JS_WriteObject2/JS_ReadObject
    # with JS_WRITE_OBJ_BYTECODE: first_atom = JS_ATOM_END = 227)
    if idx < 0:
        return '<atom#%d?>' % idx
    if idx < FIRST_ATOM:
        return _predef[idx] if idx < len(_predef) else '<predef#%d?>' % idx
    j = idx - FIRST_ATOM
    return atoms[j] if 0 <= j < len(atoms) else '<atom#%d?>' % idx

def read_atom():
    # record atoms are written by bc_put_atom as LEB128 of (idx << 1);
    # odd value = tagged-int atom (numeric index)
    v = leb128()
    if v & 1:
        return '<int#%d>' % (v >> 1)
    return atom_name(v >> 1)

# ---------------- structures ----------------
class Func:
    def __init__(self):
        self.name = ''; self.flags = 0; self.kind = 0; self.js_mode = 0
        self.arg_count = 0; self.var_count = 0; self.defined_arg_count = 0
        self.stack_size = 0; self.closure_var_count = 0; self.cpool_count = 0
        self.bc_len = 0; self.vardefs = []; self.closure_vars = []
        self.bc = b''; self.bc_off = 0
        self.debug_file = ''; self.debug_line = 0; self.pc2line = b''
        self.cpool = []

funcs = []  # (func, depth) in discovery order

def parse_value():
    tag = u8()
    if tag == 1: return ('null', None)
    if tag == 2: return ('undef', None)
    if tag == 3: return ('bool', False)
    if tag == 4: return ('bool', True)
    if tag == 5: return ('int', sleb128())
    if tag == 6:
        global pos
        v = struct.unpack('<d', data[pos:pos+8])[0]; pos += 8
        return ('float', v)
    if tag == 7: return ('str', read_str())
    if tag == 12: return ('func', parse_function())
    if tag == 13: return ('module', parse_module())
    raise ValueError('unknown cpool tag %d @%d' % (tag, pos-1))

def parse_module():
    mn = leb128()
    name = atom_name(mn >> 1) if not (mn & 1) else '<int#%d>' % (mn >> 1)
    req = leb128()
    for _ in range(req):
        leb128(); parse_value()
    exp = leb128()
    for _ in range(exp):
        et = u8()
        if et == 0: leb128()
        else: leb128(); leb128()
        leb128()
    star = leb128()
    for _ in range(star): leb128()
    imp = leb128()
    for _ in range(imp):
        leb128(); u8(); leb128(); leb128()
    u8()  # has_tla
    return ('module:' + name, parse_value())

def parse_function():
    global pos
    f = Func()
    f.flags = u16(); f.js_mode = u8()
    f.kind = (f.flags >> 4) & 3
    f.name = read_atom()
    f.arg_count = leb128(); f.var_count = leb128()
    f.defined_arg_count = leb128(); f.stack_size = leb128()
    f.closure_var_count = leb128(); f.cpool_count = leb128()
    f.bc_len = leb128()
    nvar = leb128()
    for _ in range(nvar):
        vn = read_atom(); leb128(); leb128(); u8()
        f.vardefs.append(vn)
    for _ in range(f.closure_var_count):
        vn = read_atom(); leb128(); u8()
        f.closure_vars.append(vn)
    f.bc_off = pos
    f.bc = data[pos:pos+f.bc_len]; pos += f.bc_len
    has_debug = (f.flags >> 10) & 1
    if has_debug:
        f.debug_file = read_atom()
        f.debug_line = leb128()
        pcl = leb128()
        f.pc2line = data[pos:pos+pcl]; pos += pcl
    for _ in range(f.cpool_count):
        f.cpool.append(parse_value())
    funcs.append(f)
    return f

# ---------------- top level ----------------
version = u8()
count = leb128()
for _ in range(count):
    atoms.append(read_str())
top = parse_value()
assert pos == N, 'parse ended at %d, file is %d' % (pos, N)

# ---------------- pc2line ----------------
PC2LINE_BASE = -1; PC2LINE_RANGE = 5; PC2LINE_OP_FIRST = 1
def line_map(f):
    """return dict pc -> line (line at each instruction start)."""
    out = {}
    if not f.pc2line:
        return out
    p = 0; pc = 0; line = f.debug_line
    buf = f.pc2line
    def rd_leb(p):
        v = 0; s = 0
        while True:
            b = buf[p]; p += 1
            v |= (b & 0x7f) << s
            if not (b & 0x80): return v, p
            s += 7
    def rd_sleb(p):
        v = 0; s = 0
        while True:
            b = buf[p]; p += 1
            v |= (b & 0x7f) << s; s += 7
            if not (b & 0x80):
                if b & 0x40: v |= -(1 << s)
                return v, p
    # walk entries, record line for each pc
    cur_pc = 0
    segments = [(0, line)]
    while p < len(buf):
        op = buf[p]; p += 1
        if op == 0:
            dpc, p = rd_leb(p)
            dline, p = rd_sleb(p)
            pc += dpc; line += dline
        else:
            op -= PC2LINE_OP_FIRST
            pc += op // PC2LINE_RANGE
            line += (op % PC2LINE_RANGE) + PC2LINE_BASE
        segments.append((pc, line))
    # build per-pc lookup
    res = {}
    for i, (spc, sline) in enumerate(segments):
        epc = segments[i+1][0] if i+1 < len(segments) else 1 << 30
        for pcc in range(spc, min(epc, f.bc_len)):
            res[pcc] = sline
    return res

# ---------------- disassembler ----------------
def fmt_cpool(v):
    t, val = v
    if t == 'str': return repr(val)
    if t == 'int': return str(val)
    if t == 'float': return repr(val)
    if t == 'bool': return 'true' if val else 'false'
    if t == 'null': return 'null'
    if t == 'undef': return 'undefined'
    if t == 'func': return '<function %r>' % val.name
    return '<%s>' % t

def disassemble(f, fid):
    bc = f.bc; L = len(bc)
    lines = []
    errors = []
    # pass 1: decode all, collect jump targets
    insns = []  # (pc, name, size, operand_text, target_or_None)
    pc = 0
    while pc < L:
        op = bc[pc]
        ent = opcode_entry(op)
        if ent is None:
            errors.append('invalid opcode 0x%02x @%d' % (op, pc))
            insns.append((pc, 'INVALID(0x%02x)' % op, 1, '', None))
            pc += 1
            continue
        name, size, fmt = ent
        if pc + size > L:
            errors.append('truncated %s @%d' % (name, pc))
            insns.append((pc, name + ' (truncated)', L - pc, '', None))
            pc = L
            break
        operand = ''
        target = None
        def g_u8(o): return bc[o]
        def g_i8(o):
            v = bc[o]; return v - 256 if v >= 128 else v
        def g_u16(o): return bc[o] | (bc[o+1] << 8)
        def g_i16(o):
            v = g_u16(o); return v - 65536 if v >= 32768 else v
        def g_u32(o): return int.from_bytes(bc[o:o+4], 'little')
        def g_i32(o):
            v = g_u32(o); return v - 4294967296 if v >= 2147483648 else v
        try:
            if fmt == 'none':
                pass
            elif fmt == 'none_int':
                operand = str(op - OP_PUSH_0)
            elif fmt == 'none_loc':
                idx = (op - OP_GET_LOC0) % 4
                operand = '%d: %s' % (idx, f.vardefs[idx] if idx < len(f.vardefs) else '?')
            elif fmt == 'none_arg':
                idx = (op - OP_GET_ARG0) % 4
                operand = '%d: %s' % (idx, f.vardefs[idx] if idx < f.arg_count else '?')
            elif fmt == 'none_var_ref':
                idx = (op - OP_GET_VAR_REF0) % 4
                operand = '%d: %s' % (idx, f.closure_vars[idx] if idx < len(f.closure_vars) else '?')
            elif fmt == 'npopx':
                operand = str(op - OP_CALL0)
            elif fmt == 'u8':
                operand = str(g_u8(pc+1))
            elif fmt == 'i8':
                operand = str(g_i8(pc+1))
            elif fmt == 'u16' or fmt == 'npop':
                operand = str(g_u16(pc+1))
            elif fmt == 'npop_u16':
                operand = '%d,%d' % (g_u16(pc+1), g_u16(pc+3))
            elif fmt == 'i16':
                operand = str(g_i16(pc+1))
            elif fmt == 'i32':
                operand = str(g_i32(pc+1))
            elif fmt == 'u32':
                operand = str(g_u32(pc+1))
            elif fmt == 'label':
                target = (pc + 1) + g_i32(pc+1)
                operand = '-> %d' % target
            elif fmt == 'label8':
                target = (pc + 1) + g_i8(pc+1)
                operand = '-> %d' % target
            elif fmt == 'label16':
                target = (pc + 1) + g_i16(pc+1)
                operand = '-> %d' % target
            elif fmt == 'label_u16':
                target = (pc + 1) + g_i32(pc+1)
                operand = '-> %d, %d' % (target, g_u16(pc+5))
            elif fmt == 'atom':
                operand = repr(atom_name(g_u32(pc+1)))
            elif fmt == 'atom_u8':
                operand = '%r, %d' % (atom_name(g_u32(pc+1)), g_u8(pc+5))
            elif fmt == 'atom_u16':
                operand = '%r, %d' % (atom_name(g_u32(pc+1)), g_u16(pc+5))
            elif fmt == 'atom_label_u8':
                target = (pc + 5) + g_i32(pc+5)
                operand = '%r, -> %d, %d' % (atom_name(g_u32(pc+1)), target, g_u8(pc+9))
            elif fmt == 'atom_label_u16':
                target = (pc + 5) + g_i32(pc+5)
                operand = '%r, -> %d, %d' % (atom_name(g_u32(pc+1)), target, g_u16(pc+9))
            elif fmt == 'const':
                idx = g_u32(pc+1)
                operand = '%d: %s' % (idx, fmt_cpool(f.cpool[idx]) if idx < len(f.cpool) else '?')
            elif fmt == 'const8':
                idx = g_u8(pc+1)
                operand = '%d: %s' % (idx, fmt_cpool(f.cpool[idx]) if idx < len(f.cpool) else '?')
            elif fmt == 'var_ref':
                idx = g_u16(pc+1)
                operand = '%d: %s' % (idx, f.closure_vars[idx] if idx < len(f.closure_vars) else '?')
            elif fmt == 'loc':
                idx = g_u16(pc+1)
                operand = '%d: %s' % (idx, f.vardefs[idx] if idx < len(f.vardefs) else '?')
            elif fmt == 'loc8':
                idx = g_u8(pc+1)
                operand = '%d: %s' % (idx, f.vardefs[idx] if idx < len(f.vardefs) else '?')
            elif fmt == 'arg':
                idx = g_u16(pc+1)
                operand = '%d: %s' % (idx, f.vardefs[idx] if idx < f.arg_count else '?')
            else:
                operand = '<fmt %s?>' % fmt
                errors.append('unhandled fmt %s @%d' % (fmt, pc))
        except Exception as e:
            errors.append('decode error %s %s @%d: %s' % (name, fmt, pc, e))
        insns.append((pc, name, size, operand, target))
        pc += size
    targets = set(t for (_, _, _, _, t) in insns if t is not None)
    starts = set(p for (p, _, _, _, _) in insns)
    for t in targets:
        if t not in starts:
            errors.append('jump target %d not on instruction boundary' % t)
    lmap = line_map(f)
    out = []
    out.append('=== [%d] function %r  (args=%d vars=%d defined_args=%d stack=%d closure=%d cpool=%d bc_len=%d kind=%d file=%r line=%d) ===' % (
        fid, f.name, f.arg_count, f.var_count, f.defined_arg_count, f.stack_size,
        f.closure_var_count, f.cpool_count, f.bc_len, f.kind, f.debug_file, f.debug_line))
    if f.vardefs:
        out.append('    vars: %s' % ', '.join('%d:%s' % (i, v) for i, v in enumerate(f.vardefs)))
    if f.closure_vars:
        out.append('    closure: %s' % ', '.join('%d:%s' % (i, v) for i, v in enumerate(f.closure_vars)))
    last_line = None
    for (pc, name, size, operand, target) in insns:
        ln = lmap.get(pc)
        if ln is not None and ln != last_line:
            out.append('    ; line %d' % ln)
            last_line = ln
        mark = 'L%d:' % pc if pc in targets else '    '
        out.append('%s %5d: %-18s %s' % (mark, pc, name, operand))
    return out, errors

# ---------------- output ----------------
out_lines = []
out_lines.append('QuickJS bytecode disassembly - ' + __import__('os').path.basename(sys.argv[1]))
out_lines.append('format: fork BC_VERSION=67, 2024-01-13 function records, master BC tags, 2024 opcodes (SHORT_OPCODES)')
out_lines.append('atoms: %d, functions: %d' % (len(atoms), len(funcs)))
out_lines.append('')
all_errors = []
for i, f in enumerate(funcs):
    ls, errs = disassemble(f, i)
    out_lines.extend(ls)
    out_lines.append('')
    all_errors.extend('[%d] %s: %s' % (i, f.name, e) for e in errs)
out_lines.append('=== VALIDATION ===')
if all_errors:
    out_lines.append('ERRORS (%d):' % len(all_errors))
    out_lines.extend(all_errors[:50])
else:
    out_lines.append('OK: all %d functions decoded cleanly, all jump targets on instruction boundaries.' % len(funcs))
text = '\n'.join(out_lines)
out_path = args[1] if len(args) > 1 else \
    (BIN[:-4] + '.dis.txt' if BIN.endswith('.bin') else BIN + '.dis.txt')
open(out_path, 'w').write(text)
print('wrote %s (%d lines, %d bytes)' % (out_path, len(out_lines), len(text)))
print('functions: %d, errors: %d' % (len(funcs), len(all_errors)))
for e in all_errors[:20]:
    print('ERR', e)
