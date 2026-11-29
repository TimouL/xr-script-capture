"""Full recursive QuickJS JS_WriteObject parser for the XR fork format.

Format established from the .bin itself:
- atom table: version byte (67 in the fork), LEB128 count, strings
  (LEB128 len<<1|wide + bytes)
- BC tags (master-style numbering): 1 NULL, 2 UNDEFINED, 3 FALSE, 4 TRUE,
  5 INT32, 6 FLOAT64, 7 STRING, 8 OBJECT, 9 ARRAY, 10 BIG_INT,
  11 TEMPLATE_OBJECT, 12 FUNCTION_BYTECODE, 13 MODULE, 14 TYPED_ARRAY,
  15 ARRAY_BUFFER, 16 SHARED_ARRAY_BUFFER, 17 DATE, 18 OBJECT_VALUE,
  19 OBJECT_REFERENCE
- module record: module_name atom, req count (each: name atom + attributes
  value), export count, star count, import count, has_tla u8, func_obj
- function record (2024-01-13 layout): flags u16, js_mode u8, func_name
  atom, arg/var/defined/stack/closure/cpool/byte_code_len (7x LEB128),
  vardefs (count + per vardef: name atom, scope_level, scope_next+1,
  flags u8), closure vars (name atom, var_idx, flags u8), bytecode,
  debug (if has_debug: filename atom, line_num, pc2line_len + buf),
  cpool entries (recursive values)
"""
import sys

data = open(sys.argv[1], 'rb').read()
N = len(data)
pos = 0
atoms = []
depth = 0

def u8():
    global pos
    v = data[pos]; pos += 1; return v

def u16():
    global pos
    v = data[pos] | (data[pos+1] << 8); pos += 2; return v

def u32():
    global pos
    v = int.from_bytes(data[pos:pos+4], 'little'); pos += 4; return v

def leb128():
    global pos
    v = 0; shift = 0
    while True:
        b = data[pos]; pos += 1
        v |= (b & 0x7f) << shift
        if not (b & 0x80):
            return v
        shift += 7

def read_str():
    global pos
    v = leb128()
    ln, wide = v >> 1, v & 1
    if wide:
        s = data[pos:pos + ln * 2].decode('utf-16-le', 'replace')
        pos += ln * 2
    else:
        s = data[pos:pos + ln].decode('utf-8', 'replace')
        pos += ln
    return s

FIRST_ATOM = 227  # JS_ATOM_END (quickjs-2024-01-13); see tools/README.md
_predef = ['null']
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

def atom_name(idx):
    if idx < 0:
        return '<OOB %d>' % idx
    if idx < FIRST_ATOM:
        return _predef[idx] if idx < len(_predef) else '<predef#%d?>' % idx
    j = idx - FIRST_ATOM
    return atoms[j] if 0 <= j < len(atoms) else '<OOB %d>' % idx

def read_atom():
    v = leb128()
    if v & 1:
        return '<int#%d>' % (v >> 1)
    return atom_name(v >> 1)

def parse_value(indent):
    global pos, depth
    tag = u8()
    pfx = '  ' * indent
    if tag == 1:
        print(pfx + 'NULL')
    elif tag == 2:
        print(pfx + 'UNDEFINED')
    elif tag == 3:
        print(pfx + 'FALSE')
    elif tag == 4:
        print(pfx + 'TRUE')
    elif tag == 5:
        v = leb128()
        print(pfx + 'INT32 %d' % v)
    elif tag == 6:
        import struct
        v = struct.unpack('<d', data[pos:pos+8])[0]; pos += 8
        print(pfx + 'FLOAT64 %r' % v)
    elif tag == 7:
        print(pfx + 'STRING %r' % read_str())
    elif tag == 12:
        parse_function(indent)
    elif tag == 13:
        parse_module(indent)
    elif tag == 10:
        print(pfx + 'BIG_INT (unparsed)')
        raise SystemExit('bigint not handled')
    else:
        print(pfx + 'UNKNOWN TAG %d @pos %d' % (tag, pos - 1))
        raise SystemExit('unknown tag')

def parse_module(indent):
    global pos
    pfx = '  ' * indent
    mn = leb128()
    print(pfx + 'MODULE name=%r @%d' % (atom_name(mn), pos))
    req = leb128()
    print(pfx + ' req=%d' % req)
    for i in range(req):
        rm = leb128()
        print(pfx + '  req[%d] module=%r' % (i, atom_name(rm)))
        parse_value(indent + 2)  # attributes
    exp = leb128()
    print(pfx + ' exports=%d' % exp)
    for i in range(exp):
        et = u8()
        if et == 0:
            vi = leb128()
            print(pfx + '  export[%d] LOCAL var_idx=%d' % (i, vi), end='')
        else:
            ri = leb128(); ln = leb128()
            print(pfx + '  export[%d] type=%d req=%d local=%r' % (i, et, ri, atom_name(ln)), end='')
        en = leb128()
        print(' export_name=%r' % atom_name(en))
    star = leb128()
    print(pfx + ' star_exports=%d' % star)
    for i in range(star):
        print(pfx + '  star[%d] req=%d' % (i, leb128()))
    imp = leb128()
    print(pfx + ' imports=%d' % imp)
    for i in range(imp):
        vi = leb128(); st = u8(); inm = leb128(); ri = leb128()
        print(pfx + '  import[%d] var=%d star=%d name=%r req=%d' % (i, vi, st, atom_name(inm), ri))
    tla = u8()
    print(pfx + ' has_tla=%d' % tla)
    print(pfx + ' func_obj:')
    parse_value(indent + 1)

def parse_function(indent):
    global pos
    pfx = '  ' * indent
    start = pos - 1
    flags = u16()
    js_mode = u8()
    has_debug = (flags >> 10) & 1
    fn = read_atom()
    arg = leb128(); var = leb128(); defined = leb128(); stack = leb128()
    closure = leb128(); cpool = leb128(); bc_len = leb128()
    print(pfx + 'FUNCTION %r flags=0x%04x kind=%d js_mode=%d arg=%d var=%d defined=%d stack=%d closure=%d cpool=%d bc_len=%d @%d' % (
        atom_name(fn), flags, (flags >> 4) & 3, js_mode, arg, var, defined, stack, closure, cpool, bc_len, start))
    nvar = leb128()
    for i in range(nvar):
        vn = read_atom(); sl = leb128(); sn = leb128(); vf = u8()
        print(pfx + '  vardef[%d] %r scope_level=%d scope_next=%d flags=0x%02x' % (i, vn, sl, sn, vf))
    for i in range(closure):
        vn = read_atom(); vi = leb128(); cf = u8()
        print(pfx + '  closure[%d] %r var_idx=%d flags=0x%02x' % (i, vn, vi, cf))
    bc_start = pos
    pos += bc_len
    print(pfx + '  bytecode @%d..%d (%d bytes)' % (bc_start, pos, bc_len))
    if has_debug:
        dfn = read_atom()
        line_num = leb128()
        pcl = leb128()
        print(pfx + '  debug file=%r line=%d pc2line_len=%d @%d' % (dfn, line_num, pcl, pos))
        pos += pcl
    for i in range(cpool):
        print(pfx + '  cpool[%d]:' % i)
        parse_value(indent + 2)
    print(pfx + '  end function @%d' % pos)

# ---- top level ----
version = u8()
print('version byte: %d (0x%02x)' % (version, version))
count = leb128()
print('atom count: %d' % count)
for i in range(count):
    atoms.append(read_str())
print('atom table ends @%d (file %d bytes)' % (pos, N))
print('atoms[0..4]: %r' % atoms[:5])
parse_value(0)
print('\nFINAL pos=%d file size=%d  %s' % (pos, N, 'EXACT MATCH' if pos == N else 'MISMATCH: %d bytes left' % (N - pos)))
