"""Gadget search.

The engine decodes executable bytes with Capstone and keeps every instruction
run that ends in a control-transfer instruction. It does not run the target and
does not open a socket.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from capstone import (
    CS_ARCH_ARM,
    CS_ARCH_ARM64,
    CS_ARCH_X86,
    CS_MODE_32,
    CS_MODE_64,
    CS_MODE_ARM,
    CS_MODE_BIG_ENDIAN,
    CS_MODE_LITTLE_ENDIAN,
    CS_MODE_THUMB,
    Cs,
)

from .formats import Binary

# Instructions that end a gadget but do not return or branch to a register.
# The CLI uses the wider set for --nosys.
SYSCALL_MNEMONICS = frozenset(
    {
        "syscall",
        "sysenter",
        "sysret",
        "int",
        "iret",
        "iretd",
        "iretq",
        "svc",
        "hvc",
        "smc",
    }
)
_X86_END_MNEMONICS = SYSCALL_MNEMONICS - {"int"}

# Capstone reports register names in lowercase. A branch needs a general
# register of native, 32-bit or 16-bit width: 8-bit and rip/eip targets cannot
# be encoded, so they are not listed.
_X86_GPRS = frozenset(
    [
        "rax",
        "rbx",
        "rcx",
        "rdx",
        "rsi",
        "rdi",
        "rbp",
        "rsp",
        "r8",
        "r9",
        "r10",
        "r11",
        "r12",
        "r13",
        "r14",
        "r15",
        "eax",
        "ebx",
        "ecx",
        "edx",
        "esi",
        "edi",
        "ebp",
        "esp",
        "r8d",
        "r9d",
        "r10d",
        "r11d",
        "r12d",
        "r13d",
        "r14d",
        "r15d",
        "ax",
        "bx",
        "cx",
        "dx",
        "si",
        "di",
        "bp",
        "sp",
        "r8w",
        "r9w",
        "r10w",
        "r11w",
        "r12w",
        "r13w",
        "r14w",
        "r15w",
    ]
)

_ARM_REGS = frozenset(
    {
        "r0",
        "r1",
        "r2",
        "r3",
        "r4",
        "r5",
        "r6",
        "r7",
        "r8",
        "r9",
        "r10",
        "r11",
        "r12",
        "r13",
        "r14",
        "r15",
        "sp",
        "lr",
        "pc",
        "ip",
        "fp",
        "sl",
        "sb",
    }
)

# 15 is the longest x86 instruction. A run of depth instructions is never longer
# than depth * 15 bytes, so --depth counts instructions only and never cuts a
# gadget because of its byte length.
_MAX_X86_INSN = 15


@dataclass(frozen=True)
class Gadget:
    """One gadget: address, machine bytes, text and last mnemonic."""

    vaddr: int
    code: bytes
    text: str
    last: str


@dataclass
class ArchSpec:
    """How to disassemble one architecture."""

    arch: str
    endian: str = "little"
    thumb: bool = False

    @property
    def fixed_width(self) -> bool:
        return self.arch in ("arm", "arm64")

    @property
    def step(self) -> int:
        return 2 if self.thumb else 4


def _x86_is_end(mnemonic: str, operands: str) -> bool:
    if mnemonic.startswith("ret") or mnemonic in _X86_END_MNEMONICS:
        return True
    if mnemonic == "int":  # only int 0x80 is a usable ending; int3 and int imm8 are not
        return operands.strip().lower() == "0x80"
    if mnemonic in ("jmp", "call"):
        op = operands.strip().lower()
        if op in _X86_GPRS:
            return True
        # Accept memory-indirect jumps/calls through a register (e.g. jmp qword ptr [rax]).
        # Reject rip-relative targets: the address is fixed, not controllable.
        if "[" in op and "]" in op:
            return (
                "rip" not in op
                and "eip" not in op
                and any(reg in op for reg in _X86_GPRS)
            )
        return False
    return False


def _arm_is_end(mnemonic: str, operands: str) -> bool:
    """True when the instruction writes the program counter."""
    base = mnemonic.split(".")[0]
    if base in ("svc", "hvc", "smc"):
        return True
    if base.startswith(("bx", "blx")):
        return operands.strip().lower() in _ARM_REGS
    if base.startswith(("pop", "ldm")):
        return (
            re.search(r"(^|[\s,{])pc([\s,}!]|$)", operands, re.IGNORECASE) is not None
        )
    if base.startswith(("ldr", "mov")):
        return operands.split(",")[0].strip().lower() == "pc"
    return False


def _arm64_is_end(mnemonic: str, operands: str) -> bool:
    return mnemonic.split(".")[0] in (
        "ret",
        "br",
        "blr",
        "braa",
        "brab",
        "braaz",
        "brabz",
        "retaa",
        "retab",
        "eret",
        "svc",
        "hvc",
        "smc",
    )


def make_disassembler(spec: ArchSpec) -> Cs:
    """Build the Capstone engine for a specification."""
    if spec.arch == "x86":
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    elif spec.arch == "x86_64":
        decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    elif spec.arch == "arm":
        mode = CS_MODE_THUMB if spec.thumb else CS_MODE_ARM
        mode |= CS_MODE_BIG_ENDIAN if spec.endian == "big" else CS_MODE_LITTLE_ENDIAN
        decoder = Cs(CS_ARCH_ARM, mode)
    elif spec.arch == "arm64":
        decoder = Cs(
            CS_ARCH_ARM64,
            CS_MODE_BIG_ENDIAN if spec.endian == "big" else CS_MODE_LITTLE_ENDIAN,
        )
    else:
        raise ValueError(f"unknown architecture {spec.arch!r}")
    decoder.detail = False
    return decoder


def _join(insns) -> str:
    return " ; ".join(
        (f"{mnemonic} {operands}").strip() for _, _, mnemonic, operands in insns
    )


def _iter_x86(code: bytes, base: int, decoder: Cs, depth: int):
    """Yield every run of at most ``depth`` instructions that ends in a terminator.

    Decoding starts at every byte. Capstone stops after ``depth`` instructions,
    and the run stops at the first terminator, so the instruction count is the
    only limit on the length of a gadget.
    """
    if depth < 1 or depth > 64:
        raise ValueError("depth must be between 1 and 64")
    limit = depth * _MAX_X86_INSN
    disassemble = decoder.disasm_lite
    for start in range(len(code)):
        run = []
        for insn in disassemble(code[start : start + limit], base + start, depth):
            run.append(insn)
            if _x86_is_end(insn[2], insn[3]):
                stop = insn[0] - base + insn[1]  # offset just past the last instruction
                yield Gadget(run[0][0], code[start:stop], _join(run), insn[2])
                break
            mnemonic = insn[2].lower()
            # Stop when control leaves the block before a usable terminator:
            # conditional jumps, fixed jmp/call and loop instructions are not
            # redirectable endings, so a run must not span them.
            if mnemonic.startswith(("j", "loop")) or mnemonic == "call":
                break


def _iter_fixed(code: bytes, base: int, decoder: Cs, depth: int, step: int, is_end):
    if depth < 1 or depth > 64:
        raise ValueError("depth must be between 1 and 64")
    disassemble = decoder.disasm_lite
    for start in range(0, len(code) - step + 1, step):
        # A chunk must hold ``depth`` instructions; ARM/Thumb/ARM64 instructions
        # are at most 4 bytes, so size for the worst case instead of step*size.
        chunk = code[start : start + depth * 4]
        run = []
        for insn in disassemble(chunk, base + start, depth):
            run.append(insn)
            if is_end(insn[2], insn[3]):
                stop = insn[0] - base - start + insn[1]
                yield Gadget(run[0][0], chunk[:stop], _join(run), insn[2])
                break
            base_mn = insn[2].split(".")[0]
            # Any branch that is not a terminator leaves the block; stop so we
            # do not produce a gadget that spans a redirect.
            if base_mn.startswith(("cb", "tb")) or (
                base_mn.startswith("b") and base_mn not in ("bic", "bfc", "bfi")
            ):
                break


def scan(binary: Binary, depth: int = 6, thumb: bool = False) -> list[Gadget]:
    """Return every gadget in every executable segment of a binary."""
    if depth < 1 or depth > 64:
        raise ValueError("depth must be between 1 and 64")
    if thumb and binary.arch != "arm":
        raise ValueError("thumb mode is only valid for 32-bit ARM")
    spec = ArchSpec(binary.arch, binary.endian, thumb)
    decoder = make_disassembler(spec)
    gadgets: list[Gadget] = []
    for segment in binary.segments:
        if segment.size <= 0:
            continue
        if segment.offset < 0 or segment.offset + segment.size > len(binary.data):
            continue
        code = binary.data[segment.offset : segment.offset + segment.size]
        if spec.fixed_width:
            is_end = _arm64_is_end if spec.arch == "arm64" else _arm_is_end
            gadgets.extend(
                _iter_fixed(code, segment.vaddr, decoder, depth, spec.step, is_end)
            )
        else:
            gadgets.extend(_iter_x86(code, segment.vaddr, decoder, depth))
    return gadgets
