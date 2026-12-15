# ropfinder

[![CI](https://github.com/noahv10fox-byte/ropfinder/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/ropfinder/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![PyPI](https://img.shields.io/badge/pypi-ropfinder-orange.svg)](https://pypi.org/project/ropfinder/)

_Version: 1.6.0_

> **A fast, static ROP gadget finder for ELF, PE and Mach-O binaries** (x86, x86-64, ARM, ARM64).

`ropfinder` reads a binary, decodes its executable sections, and prints every short instruction run that ends in a `ret`, a register or memory-indirect branch, or a syscall. These runs are called **gadgets**. Exploit developers and CTF players use them to study a binary and to build ROP chains.

```sh
$ ropfinder ./_speedups.cpython-310-x86_64-linux-gnu.so --only "^pop rdi ; ret$" --unique
0x00000000000012d2 : pop rdi ; ret
```

---

## 🎬 Demo

A 43-second walkthrough on real binaries (ELF and PE, x86 and x86-64):

<p align="center">
  <video src="https://raw.githubusercontent.com/noahv10fox-byte/ropfinder/main/docs/showcase.mp4" controls width="100%"></video>
</p>

🔗 [Direct link to the video](https://raw.githubusercontent.com/noahv10fox-byte/ropfinder/main/docs/showcase.mp4)

---

## ⚠️ Scope note: read this first

This is a **static analysis** tool. It does not attack anything.

- 📖 It **reads one file** you name on the command line. It never executes it.
- 🌐 It opens **no sockets** and sends **no network traffic**.
- 💾 It **writes no file**. It installs nothing and changes no system state.
- 🛡️ It contains **no exploit, payload, shellcode, C2 or evasion code**. Output is a text list of addresses and instructions.
- 🔒 A gadget list does **not** bypass ASLR, NX, CET or any other protection. It is one input for research, not a working exploit.

**Allowed use:** your own binaries, CTF challenges, lab machines, malware samples in a safe lab, and any target inside a signed engagement scope.

**Not allowed:** systems you do not own or have no written permission to test. Follow the law where you live and the rules of your engagement. The authors accept no liability for misuse.

---

## ✨ Features

| | |
| --- | --- |
| 📦 **Formats** | ELF 32/64, PE 32/64, Mach-O 32/64 (thin + universal/fat), headerless blobs (`--raw`) |
| 🖥️ **Architectures** | x86, x86-64, ARM (ARM + Thumb), ARM64 (Capstone 5) |
| 🎯 **Gadget endings** | `ret`, `retf`, `iret`, `jmp reg`, `call reg`, `jmp`/`call` via register (`jmp qword ptr [rax]`), `syscall`, `sysenter`, `int 0x80`, `svc`/`hvc`/`smc`; ARM `bx`/`blx` + `pop {..., pc}`; ARM64 `ret`/`br`/`blr` |
| 🔍 **Filters** | regex include/exclude, bad bytes, address range, max depth, max gadget bytes, no-syscall mode, pivot filter, duplicate removal |
| 📤 **Output** | plain text, JSON, CSV — stable, script-friendly |
| ⚡ **Speed** | 7.2 MB DLL ≈ 5.4 s · 54 KB file ≈ 0.1 s |

---

## 🚀 Quick start

```sh
python -m pip install .
ropfinder ./target --only "^pop rdi ; ret$" --unique
```

## 📥 Install

```sh
python -m pip install .
# or for development:
python -m pip install -e ".[dev]"
```

Run as `ropfinder`, or as `python -m ropfinder`.

> Requires Python 3.9+. The only dependency is [Capstone](https://www.capstone-engine.org/).

---

## 🛠️ Use

```sh
ropfinder FILE [options]
```

### Common examples

```sh
# All gadgets, with a summary on stderr
ropfinder ./target

# Only gadgets that set RDI, one copy of each
ropfinder ./target --only "^pop rdi ; ret$" --unique

# Gadgets without null bytes (for a buffer-overflow payload)
ropfinder ./target --badbytes 00

# Keep only short gadgets
ropfinder ./target --depth 3

# Keep only gadgets that fit in 8 bytes
ropfinder ./target --max-bytes 8

# Machine-readable output
ropfinder ./target --json > gadgets.json
ropfinder ./target --csv  > gadgets.csv

# A code blob with no file header
ropfinder ./shellcode.bin --raw --arch x86_64 --base 0x400000
```

### Options

| Option | Meaning |
| --- | --- |
| `-d, --depth N` | Longest gadget in instructions (default 6) |
| `--max-bytes N` | Drop gadgets whose machine code is longer than N bytes |
| `--only REGEX` | Keep gadgets whose text matches REGEX (case-insensitive) |
| `--exclude REGEX` | Drop gadgets whose text matches REGEX |
| `--badbytes BYTES` | Drop gadgets containing these bytes, e.g. `00,0a,0d` |
| `--range START-END` | Keep gadgets in this address range, e.g. `0x1000-0x2000` |
| `--nosys` | Drop gadgets ending in a syscall, int or iret |
| `--pivots` | Keep only stack-pivot gadgets (write rsp/esp/sp, `leave`, `ret imm`) |
| `--unique` | Keep one copy of each distinct gadget text |
| `--limit N` | Print at most N gadgets after filtering |
| `--offset N` | Skip the first N gadgets after filtering |
| `--stats` | Print a count of gadgets by ending mnemonic on stderr |
| `--json` / `--csv` | Write JSON or CSV instead of text |
| `--count` | Print only the number of gadgets |
| `-q, --quiet` | Hide the summary on stderr |
| `--raw --arch ARCH` | Read a headerless blob as `x86`, `x86_64`, `arm` or `arm64` |
| `--base ADDR` | Base address for `--raw` (default `0x0`) |
| `--thumb` | Decode 32-bit ARM as Thumb |

### Output format

Text — one line per gadget:

```
0x00000000000012d2 : pop rdi ; ret
```

JSON:

```json
{
  "file": "target",
  "format": "ELF",
  "arch": "x86_64",
  "bits": 64,
  "count": 1,
  "gadgets": [
    { "vaddr": "0x00000000000012d2", "bytes": "5fc3", "gadget": "pop rdi ; ret" }
  ]
}
```

---

## Stack-pivot filter

`--pivots` keeps only gadgets that change the stack pointer: `leave`, `enter`,
`ret imm`, and instructions that write `rsp`/`esp`/`sp` (`mov`, `add`, `sub`,
`xchg`, `pop`, `lea`, `ldr`, ARM `mov sp`, and similar).

```sh
$ python -c "open('/tmp/piv.bin','wb').write(bytes.fromhex('c9c35fc35cc34883c408c3'))"
$ ropfinder /tmp/piv.bin --raw --arch x86_64 --pivots
0x0000000000000000 : leave ; ret
0x0000000000000004 : pop rsp ; ret
0x0000000000000006 : add rsp, 8 ; ret
0x0000000000000007 : add esp, 8 ; ret
ropfinder: 4 gadgets in raw x86_64
```

Limits: the filter matches instruction text, not data flow. It finds candidates
for a stack pivot; it does not prove the new stack pointer is controlled.
Cleanup gadgets such as `add rsp, 8 ; ret` also pass the filter.

---

## Byte-length filter

`--max-bytes N` keeps only gadgets whose machine code is at most `N` bytes.
Use it when a payload has a fixed buffer size: `--depth` counts instructions,
not bytes, so a 2-instruction gadget can still be longer than a 4-instruction
one.

```sh
$ python -c "open('/tmp/max.bin','wb').write(bytes.fromhex('c9c35fc34883c408c34889c4c3'))"
$ ropfinder /tmp/max.bin --raw --arch x86_64 --only "pop rdi|add rsp|leave|mov rsp" --max-bytes 4
0x0000000000000000 : leave ; ret
0x0000000000000002 : pop rdi ; ret
0x0000000000000009 : mov rsp, rax ; ret
ropfinder: 3 gadgets in raw x86_64
```

Without `--max-bytes`, the same range also lists the 5-byte `add rsp, 8 ; ret`
at `0x4` and a 6-byte unaligned run at `0x7`. Values below 1 are rejected with
exit code 2. The filter runs before `--offset` and `--limit`, combines with the
other filters, and does not change text, JSON or CSV fields.

---

## 📂 Supported files

| Format | Bits | Architectures | Notes |
| --- | --- | --- | --- |
| ELF | 32, 64 | x86, ARM, ARM64, x86-64 | Section headers, then program headers |
| PE | 32, 64 | x86, x86-64, ARM64 | Addresses include the image base |
| Mach-O | 32, 64 | x86, ARM, x86-64, ARM64 | Thin + universal (fat); Thumb auto-detected for ARM |
| raw | 32, 64 | x86, ARM, ARM64, x86-64 | You supply arch and base |

> **Not supported:** PE ARM/Thumb images, MIPS, PowerPC, RISC-V, mixed ARM/Thumb code. The tool errors out instead of printing wrong results.

---

## 📊 Benchmark

Measured on Windows 11, Python 3.10, Capstone 5.0.7:

| File | Size | Gadgets | Time |
| --- | --- | --- | --- |
| `version.dll` (PE) | 54 KB | 792 | 0.1 s |
| `kernel32.dll` (PE) | 691 KB | 34,599 | 2.5 s |
| `capstone.dll` (PE) | 7.2 MB | 109,186 | 5.4 s |

> With `--depth 6`. All three are real Windows/Python binaries. Times include output.

**Comparison with ROPGadget 7.7:** it found 356,071 gadgets in 16.4 s on a 10.4 MB file. The lists differ on purpose: ROPGadget also lists gadgets ending in a jump to a *fixed* address, while this tool keeps only endings a chain can redirect (returns, register and memory-indirect branches, syscalls). Both agree on common gadgets, e.g. `0x12d2 : pop rdi ; ret` in `_speedups.so`.

---

## 🔧 How it works

1. **Load** — parse the header, find executable sections/segments, keep their bytes and virtual addresses.
2. **Decode** — x86 decodes forward from every byte; ARM/ARM64 step through aligned instructions. The only limit is `--depth` instructions (Capstone stops after that many, so a long gadget is never cut by its byte size).
3. **Validate** — keep a run only if it stops at its first terminator, and that terminator is real (return, register/memory-indirect branch, syscall).
4. **Filter & print** — apply filters, sort by address, write text/JSON/CSV.

> The tool never follows jumps and never touches a running process. Two runs on the same file give identical output.

---

## 📏 Limits

- It lists gadgets. It does **not** build a chain, prove exploitability, or find vulnerabilities.
- Unaligned gadgets are included on purpose (as in other ROP tools). Some lines are junk no compiler emitted.
- `--depth` counts instructions only. A 6-instruction gadget may be up to ~90 bytes (15 bytes per x86 instruction max), so no long gadget is dropped for its size unless you pass `--max-bytes`.
- `--max-bytes` counts the exact machine bytes printed in the `bytes` field, including instruction prefixes. Unaligned copies of the same gadget text can have different lengths, so one copy may pass while another does not.
- No decompiler, debug symbols, or string analysis.
- Thumb is auto-detected for Mach-O ARM (Thumb-only cores, Thumb entry point); `--thumb` still forces it. Mixed ARM/Thumb in one file is not handled.
- Speed is linear in code size. A very large binary takes tens of seconds.

---

## 🧑‍💻 Development

```sh
python -m pip install -e ".[dev]"
python -m pytest -q
```

Layout:

```
src/ropfinder/formats.py   binary loaders
src/ropfinder/engine.py    gadget search
src/ropfinder/cli.py       command line and output
tests/                     builders for small valid binaries + end-to-end tests
```

Tests build small ELF/PE/Mach-O files in a temp folder — no compiler or emulator needed. CI runs them on Linux, Windows and macOS with Python 3.9 and 3.12.

---

## 📄 License

MIT. See [LICENSE](LICENSE).