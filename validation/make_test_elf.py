#!/usr/bin/env python3
"""Write a minimal MN10300 ELF executable for the ELF-opinion check (ElfOpinionTest.java).

usage: make_test_elf.py OUT.elf [e_machine]
One PT_LOAD segment at 0x1000 holding `mov 5,d0 ; rets`, entry 0x1000. e_machine defaults to 89 (EM_MN10300);
pass 48879 for the older EM_CYGNUS_MN10300 (0xbeef).
"""
import struct
import sys

out = sys.argv[1]
machine = int(sys.argv[2]) if len(sys.argv) > 2 else 89
code = bytes.fromhex("8005f0fc")          # mov 5,d0 ; rets
vaddr, off = 0x1000, 0x100
ident = b"\x7fELF\x01\x01\x01" + b"\0" * 9  # 32-bit, little-endian, version 1
ehdr = struct.pack("<16sHHIIIIIHHHHHH", ident, 2, machine, 1, vaddr, 52, 0, 0, 52, 32, 1, 40, 0, 0)
phdr = struct.pack("<IIIIIIII", 1, off, vaddr, vaddr, len(code), len(code), 5, 4)  # PT_LOAD, R+X
data = ehdr + phdr
data += b"\0" * (off - len(data)) + code
with open(out, "wb") as f:
    f.write(data)
