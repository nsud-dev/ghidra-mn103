# MN103 processor module for Ghidra

Disassembler, decompiler support and emulator semantics for Panasonic MN103 / MN10300 / AM33 / AM33-2 CPUs, built
and checked on real camera firmware.

## Install

Download the ZIP that matches your Ghidra version from the assets below. In Ghidra choose **File > Install
Extensions**, click **+**, pick the ZIP and restart Ghidra. Raw firmware images: import as **Raw Binary** with language
`MN103:LE:32:AM33-2`. MN10300 ELF files pick the language on their own.

Using another Ghidra version? Copy the `MN103` folder from the ZIP into `<ghidra>/Ghidra/Processors/` and run
`<ghidra>/support/sleigh <ghidra>/Ghidra/Processors/MN103/data/languages/mn103.slaspec` once.

## Checked in CI for every release

- Built with Ghidra 11.4.2 (Java 21) and the newest Ghidra release (Java 25).
- 64 hand-computed emulator cases (flags, carries, shifts, loads and stores, `setlb` loops, `movm`), run from the
  installed extension.
- Calling-convention check for the `ptrregs` compiler spec (pointers in a0/a1).
- MN10300 ELF files (e_machine 89 and 0xbeef) open with this language, and their entry point disassembles and
  decompiles.
- Every script compiles.

Decoding was checked against GNU objdump on all 14.1 million instruction positions of a 25 MB camera firmware block
and 3.2 million random encodings, with no differences. See the README for the decompile check and the known limits.
