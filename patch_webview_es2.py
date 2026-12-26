#!/usr/bin/env python3
#
# SPDX-FileCopyrightText: The LineageOS Project
# SPDX-License-Identifier: Apache-2.0
#
"""Usage: patch_webview_es2.py IN.apk OUT.apk   (32-bit ARM WebView only)"""
import re
import struct
import sys
import zipfile
import zlib

LIB = "lib/armeabi-v7a/libwebviewchromium.so"
NOP_W = bytes.fromhex("aff30080")
# GLContextAttribs::GLContextAttribs(), which stores every member's default.
CTOR = bytes.fromhex(
    "10b5 0123 0021 0222 0324 c0e90021 4ff0010c 4ff0ff3e 4ff00122"
    "c0f20013 0172 c0e90341 c0e90532 c0e907ec 10bd".replace(" ", ""))
FALLBACK_OFFSET = 0x14
# add rA,sp,#imm; mov r0,rA; bl ctor; movs r0,#0; mov r1,rX; mov r2,rA;
# strb.w r0,[sp,#imm]; bl
SITE = re.compile(
    rb"(?=(?P<add>.[\xa8-\xaf])(?P<mov0>.\x46)(?P<bl>.[\xf0-\xf7].[\xd0-\xff])"
    rb"\x00\x20.\x46(?P<mov2>.\x46)(?P<strb>\x8d\xf8.\x00).[\xf0-\xf7].[\xd0-\xff])", re.S)
STRINGS = (b"gpu_info_collector::InitializeGLContext\0",
           b"gl::init::CreateGLContext failed\0")


def die(msg):
    sys.exit("patch_webview_es2: " + msg)


def segments(so):
    phoff, = struct.unpack_from("<I", so, 28)
    size, num = struct.unpack_from("<HH", so, 42)
    for i in range(num):
        ptype, off, vaddr, _, filesz, _, flags, _ = struct.unpack_from("<8I", so, phoff + i * size)
        if ptype == 1:
            yield off, vaddr, filesz, flags


def bl_target(code, at):
    hi, lo = struct.unpack_from("<HH", code, at)
    if lo & 0xd000 != 0xd000:
        return None
    s = hi >> 10 & 1
    i1, i2 = 1 ^ (lo >> 13 & 1) ^ s, 1 ^ (lo >> 11 & 1) ^ s
    imm = s << 24 | i1 << 23 | i2 << 22 | (hi & 0x3ff) << 12 | (lo & 0x7ff) << 1
    return at + 4 + imm - (s << 25)


def mov_regs(insn):
    v, = struct.unpack("<H", insn)
    return (v & 7) | (v >> 4 & 8), v >> 3 & 15


def referenced_strings(so, vaddr_of, start, length):
    found, literal = set(), {}
    for at in range(start, start + length, 2):
        h, = struct.unpack_from("<H", so, at)
        if h & 0xf800 == 0x4800:
            pool = ((at + 4) & ~3) + 4 * (h & 0xff)
            literal[h >> 8 & 7] = struct.unpack_from("<I", so, pool)[0]
        elif h & 0xfff8 == 0x4478 and h & 7 in literal:
            found.add((literal[h & 7] + vaddr_of(at) + 4) & 0xffffffff)
    return found


def find_site(so):
    text = [s for s in segments(so) if s[3] & 1]
    if not text:
        die("no executable segment")

    def vaddr_of(off):
        for o, v, sz, _ in segments(so):
            if o <= off < o + sz:
                return v + off - o
        die("offset %#x outside every segment" % off)

    ctors = [m.start() for m in re.finditer(re.escape(CTOR), so)]
    if len(ctors) != 1:
        die("GLContextAttribs constructor: %d matches, expected 1" % len(ctors))

    sites = []
    for off, _, size, _ in text:
        for m in SITE.finditer(so, off, off + size):
            at = m.start()
            if at % 2:
                continue
            add, = struct.unpack("<H", m["add"])
            reg, imm = add >> 8 & 7, (add & 0xff) * 4
            store = struct.unpack("<H", m["strb"][2:])[0] & 0xfff
            if (mov_regs(m["mov0"]) == (0, reg) and mov_regs(m["mov2"]) == (2, reg)
                    and store - imm == FALLBACK_OFFSET
                    and bl_target(so, m.start("bl")) == ctors[0]):
                sites.append(m.start("strb"))
    if len(sites) != 1:
        die("store site: %d matches, expected 1" % len(sites))

    refs = referenced_strings(so, vaddr_of, sites[0], 0x1000)
    for s in STRINGS:
        hits = [vaddr_of(m.start()) for m in re.finditer(re.escape(s), so)]
        if not refs.intersection(hits):
            die("the matched function does not reference %r" % s[:-1].decode())
    return sites[0]


def main():
    if len(sys.argv) != 3:
        die("usage: patch_webview_es2.py IN.apk OUT.apk")
    src, dst = sys.argv[1:]
    with open(src, "rb") as f:
        apk = bytearray(f.read())
    with zipfile.ZipFile(src) as z:
        if LIB not in z.namelist():
            die("no %s in %s" % (LIB, src))
        info = z.getinfo(LIB)
        central = z.start_dir
    if info.compress_type != zipfile.ZIP_STORED:
        die(LIB + " is compressed")
    local = info.header_offset
    data = local + 30 + sum(struct.unpack_from("<HH", apk, local + 26))
    so = bytes(apk[data:data + info.file_size])
    if zlib.crc32(so) != info.CRC:
        die("CRC of the input library is wrong")

    site = find_site(so)
    old = so[site:site + 4]
    apk[data + site:data + site + 4] = NOP_W
    crc = struct.pack("<I", zlib.crc32(apk[data:data + info.file_size]))

    if struct.unpack_from("<H", apk, local + 6)[0] & 8:
        die("zip entry uses a data descriptor")
    apk[local + 14:local + 18] = crc
    entry = central
    while apk[entry:entry + 4] == b"PK\1\2":
        lengths = struct.unpack_from("<HHH", apk, entry + 28)
        if struct.unpack_from("<I", apk, entry + 42)[0] == local:
            apk[entry + 16:entry + 20] = crc
            break
        entry += 46 + sum(lengths)
    else:
        die("central directory entry not found")

    with open(dst, "wb") as f:
        f.write(apk)
    print("patched %s+%#x: %s -> %s" % (LIB, site, old.hex(), NOP_W.hex()))


if __name__ == "__main__":
    main()
