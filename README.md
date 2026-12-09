# ropfinder

[![CI](https://github.com/noahv10fox-byte/ropfinder/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/ropfinder/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)

A fast, static ROP gadget finder for ELF, PE and Mach-O binaries (x86, x86-64, ARM, ARM64).

`ropfinder` reads a binary, decodes the executable sections, and prints every short instruction run that ends in a `ret`, a register or memory-indirect branch, or a syscall. These runs are called **gadgets**. Exploit developers and CTF players use them to study a binary and to build ROP chains.

```
$ ropfinder ./_speedups.cpython-310-x86_64-linux-gnu.so --only "^pop rdi ; ret$" --unique
0x00000000000012d2 : pop rdi ; ret
```

## Demo

A 43-second walkthrough of the tool on real binaries (ELF and PE, x86 and x86-64):

<p align="center">
  <video src="https://raw.githubusercontent.com/noahv10fox-byte/ropfinder/main/docs/showcase.mp4" controls width="100%"></video>
</p>

Direct link: [docs/showcase.mp4](https://raw.githubusercontent.com/noahv10fox-byte/ropfinder/main/docs/showcase.mp4).

## Scope note: read this first

This is a **static analysis** tool. It does not attack anything.

- It **reads one file** that you name on the command line. It never executes
  that file.
- It opens **no sockets** and sends **no network traffic**.
- It **writes no file**. It installs nothing and changes no system state.
- It contains **no exploit, payload, shellcode, C2 or evasion code**. The
  output is a text list of addresses and instructions.
- A gadget list does **not** bypass ASLR, NX, CET or any other protection. It
  is one input for research, not a working exploit.

**Allowed use:** your own binaries, CTF challenges, lab machines, malware
samples in a safe lab, and any target inside a signed engagement scope.

**Not allowed:** systems you do not own or have no written permission to test.
Follow the law where you live and the rules of your engagement. The authors
accept no liability for misuse.

## Features

- **Formats:** ELF 32/64, PE 32/64, Mach-O (thin and universal/fat) 32/64,
  and headerless code blobs with `--raw`.
- **Architectures:** x86, x86-64, ARM (ARM and Thumb), ARM64. Capstone 5 does
  the decoding.
- **Gadget endings:** `ret`, `retf`, `iret`, `jmp reg`, `call reg`,
  `jmp`/`call` through a register (`jmp qword ptr [rax]`), `syscall`,
  `sysenter`, `int 0x80`, `svc`/`hvc`/`smc`; ARM `bx`/`blx` and
  `pop {..., pc}`; ARM64 `ret`, `br`, `blr`.
- **Filters:** regex include/exclude, bad bytes, address range, maximum depth,
  no-syscall mode, duplicate removal.
- **Output:** plain text, JSON or CSV. Stable, script-friendly layout.
- **Speed:** a 7.2 MB DLL takes about 5.4 s. A 54 KB file takes about 0.1 s. See the benchmark below.

## Quick start

```sh
python -m pip install .
ropfinder ./target --only "^pop rdi ; ret$" --unique
```

## Install

From this folder:

```sh
python -m pip install .
```

Or for development:

```sh
python -m pip install -e ".[dev]"
```

Run it as `ropfinder`, or as `python -m ropfinder`.

Requires Python 3.9 or later. The only dependency is
[Capstone](https://www.capstone-engine.org/).

## Use

```sh
ropfinder FILE [options]
```

Common examples:

```sh
# All gadgets, with a summary on stderr
ropfinder ./target

# Only gadgets that set RDI, one copy of each
ropfinder ./target --only "^pop rdi ; ret$" --unique

# Gadgets without null bytes, for a buffer-overflow payload
ropfinder ./target --badbytes 00

# Keep only short gadgets
ropfinder ./target --depth 3

# Machine-readable output
ropfinder ./target --json > gadgets.json
ropfinder ./target --csv > gadgets.csv

# A code blob with no file header
ropfinder ./shellcode.bin --raw --arch x86_64 --base 0x400000
```

### Options

| Option | Meaning |
| --- | --- |
| `-d, --depth N` | Longest gadget in instructions. Default 6. |
| `--only REGEX` | Keep gadgets whose text matches REGEX (case-insensitive). |
| `--exclude REGEX` | Drop gadgets whose text matches REGEX. |
| `--badbytes BYTES` | Drop gadgets that contain these bytes, e.g. `00,0a,0d`. |
| `--range START-END` | Keep gadgets in this address range, e.g. `0x1000-0x2000`. |
| `--nosys` | Drop gadgets that end in a syscall, int or iret. |
| `--unique` | Keep one copy of each distinct gadget text. |
| `--json` / `--csv` | Write JSON or CSV instead of text. |
| `--count` | Print only the number of gadgets. |
| `-q, --quiet` | Hide the summary on stderr. |
| `--raw --arch ARCH` | Read a headerless blob as x86, x86_64, arm or arm64. |
| `--base ADDR` | Base address for `--raw`. Default `0x0`. |
| `--thumb` | Decode 32-bit ARM as Thumb. |

Text output has one line per gadget:

```
0x00000000000012d2 : pop rdi ; ret
```

JSON output has this shape:

```json
{
  "file": "target",
  "format": "ELF",
  "arch": "x86_64",
  "bits": 64,
  "count": 1,
  "gadgets": [
    {"vaddr": "0x00000000000012d2", "bytes": "5fc3", "gadget": "pop rdi ; ret"}
  ]
}
```

## Supported files

| Format | Bits | Architectures | Notes |
| --- | --- | --- | --- |
| ELF | 32, 64 | x86, ARM, ARM64, x86-64 | Uses section headers, then program headers |
| PE | 32, 64 | x86, x86-64, ARM64 | Addresses include the image base |
| Mach-O | 32, 64 | x86, ARM, x86-64, ARM64 | Thin and universal (fat) files; Thumb auto-detected for ARM |
| raw | 32, 64 | x86, ARM, ARM64, x86-64 | You supply the arch and base |

Not supported: PE ARM/Thumb images, MIPS, PowerPC, RISC-V, and mixed
ARM/Thumb code. The tool stops with a clear error instead of printing wrong
results.

## Benchmark

Measured on Windows 11, Python 3.10, Capstone 5.0.7, with real Linux and
Windows binaries:

| File | Size | Gadgets | Time |
| --- | --- | --- | --- |
| `version.dll` (PE) | 54 KB | 792 | 0.1 s |
| `kernel32.dll` (PE) | 691 KB | 34,599 | 2.5 s |
| `capstone.dll` (PE) | 7.2 MB | 109,186 | 5.4 s |

Measured on Windows 11, Python 3.10, Capstone 5.0.7, with `--depth 6`.
All three are real binaries shipped with Windows and with Python. Times are
for the full scan, including output.

For comparison, ROPGadget 7.7 found 356,071 gadgets in 16.4 s on the 10.4 MB
file. The lists are not identical: ROPgadget also lists gadgets that end in a
jump to a fixed address, and this tool keeps only endings that a chain can
redirect (returns, register and memory-indirect branches, syscalls). Both tools
report the same
address for common gadgets, for example `0x12d2 : pop rdi ; ret` in
`_speedups.so`.

## How it works

1. **Load.** Parse the header, find the executable sections or segments, and
   keep their bytes and virtual addresses.
2. **Decode.** For x86, decode forward from every byte. For ARM and ARM64,
   step through the aligned instructions. The only limit is `--depth`
   instructions: Capstone stops after that many, so a long gadget is never cut
   by its size.
3. **Validate.** Keep a run only if it stops at its first terminator and that
   terminator is a real one (return, register branch, syscall).
4. **Filter and print.** Apply the filters, sort by address, and write text,
   JSON or CSV.

The tool never follows jumps and never touches a running process. Two
different runs on the same file give the same output.

## Limits

- It lists gadgets. It does **not** build a chain, prove exploitability or
  find vulnerabilities.
- Unaligned gadgets are included on purpose, as in other ROP tools. Some output
  lines are junk that no compiler ever emitted.
- `--depth` counts instructions only. A gadget of 6 instructions may be up to
  90 bytes long (15 bytes per instruction is the x86 maximum), so no long
  gadget is dropped because of its size.
- No decompiler, no debug symbols, no string analysis.
- Thumb mode is auto-detected for Mach-O ARM binaries (Thumb-only cores and
  a Thumb entry point); `--thumb` still forces it. Mixed ARM/Thumb code in
  one file is not handled.
- Speed is linear in the code size. A very large binary takes tens of seconds.

## Development

```sh
python -m pip install -e ".[dev]"
python -m pytest -q
```

Layout:

```
src/ropfinder/formats.py   binary loaders
src/ropfinder/engine.py    gadget search
src/ropfinder/cli.py       command line and output
tests/                     builders for small valid binaries, end-to-end tests
```

The tests build small ELF, PE and Mach-O files in a temp folder, so they do not
need a compiler or an emulator. CI runs them on Linux, Windows and macOS with
Python 3.9 and 3.12.

## License

MIT. See [LICENSE](LICENSE).
