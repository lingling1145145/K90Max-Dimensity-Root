#!/usr/bin/env python3
"""极简 BTF 解析：从 vmlinux.bin 的 .BTF 里打印指定 struct 的成员偏移。
用法: btfdump.py <vmlinux.bin> <btf_off> <struct> [<struct> ...]
"""
import struct
import sys

KIND_INT, KIND_PTR, KIND_ARRAY, KIND_STRUCT, KIND_UNION = 1, 2, 3, 4, 5
KIND_ENUM, KIND_FWD, KIND_TYPEDEF, KIND_VOLATILE, KIND_CONST = 6, 7, 8, 9, 10
KIND_RESTRICT, KIND_FUNC, KIND_FUNC_PROTO, KIND_VAR, KIND_DATASEC = 11, 12, 13, 14, 15
KIND_FLOAT, KIND_DECL_TAG, KIND_TYPE_TAG, KIND_ENUM64 = 16, 17, 18, 19


def load(path, off):
    with open(path, 'rb') as f:
        f.seek(off)
        head = f.read(24)
        magic, ver, flags, hdr_len, type_off, type_len, str_off, str_len = \
            struct.unpack('<HBBIIIII', head)
        assert magic == 0xEB9F, hex(magic)
        f.seek(off + hdr_len + type_off)
        types_blob = f.read(type_len)
        f.seek(off + hdr_len + str_off)
        strs = f.read(str_len)
    return types_blob, strs


def s(strs, off):
    if off == 0:
        return ''
    end = strs.index(b'\0', off)
    return strs[off:end].decode('utf-8', 'replace')


def parse(types_blob, strs):
    types = [None]  # 1-based
    p = 0
    n = len(types_blob)
    while p < n:
        name_off, info, size = struct.unpack_from('<III', types_blob, p)
        p += 12
        vlen, kind = info & 0xFFFF, (info >> 24) & 0x1F
        kflag = (info >> 31) & 1
        t = {'name': s(strs, name_off), 'kind': kind, 'size': size,
             'vlen': vlen, 'members': []}
        if kind == KIND_INT:
            p += 4
        elif kind == KIND_ARRAY:
            p += 12
        elif kind in (KIND_STRUCT, KIND_UNION):
            for _ in range(vlen):
                mn, mt, mo = struct.unpack_from('<III', types_blob, p)
                p += 12
                if kflag:
                    bit_off, bit_sz = mo & 0xFFFFFF, mo >> 24
                else:
                    bit_off, bit_sz = mo, 0
                t['members'].append((s(strs, mn), mt, bit_off // 8, bit_sz))
        elif kind == KIND_ENUM:
            p += 8 * vlen
        elif kind == KIND_FUNC_PROTO:
            p += 8 * vlen
        elif kind == KIND_VAR:
            p += 4
        elif kind == KIND_DATASEC:
            p += 12 * vlen
        elif kind == KIND_DECL_TAG:
            p += 4
        elif kind == KIND_ENUM64:
            p += 12 * vlen
        types.append(t)
    return types


def typename(types, tid):
    t = types[tid]
    if t is None:
        return '?'
    k = t['kind']
    if k == KIND_PTR:
        return typename(types, t['size']) + ' *'
    if k in (KIND_STRUCT, KIND_UNION):
        return ('struct ' if k == KIND_STRUCT else 'union ') + t['name']
    if k in (KIND_TYPEDEF, KIND_CONST, KIND_VOLATILE, KIND_RESTRICT):
        return t['name'] or typename(types, t['size'])
    if k == KIND_ARRAY:
        return typename(types, t['size']) + '[]'
    if k == KIND_INT:
        return t['name']
    return t['name'] or 'kind%d' % k


def main():
    path, off = sys.argv[1], int(sys.argv[2])
    want = set(sys.argv[3:])
    types = parse(*load(path, off))
    for i, t in enumerate(types):
        if t is None or t['kind'] not in (KIND_STRUCT, KIND_UNION):
            continue
        hit = t['name'] in want or any(
            m[0] in want and m[0] != '' for m in t['members'])
        if not hit:
            continue
        print('== %s %s size=%d vlen=%d' % (
            'struct' if t['kind'] == KIND_STRUCT else 'union', t['name'],
            t['size'], t['vlen']))
        for mn, mt, mo, bsz in t['members']:
            print('  +0x%-4x %-34s %s%s' % (
                mo, mn, typename(types, mt),
                (' : %d' % bsz) if bsz else ''))


main()
