"""Build small, valid test files for each supported format."""

import struct

ARCHS = {
    "x86": (32, 3, 7, 0x14C),
    "x86_64": (64, 62, 0x01000007, 0x8664),
    "arm": (32, 40, 12, 0x1C0),
    "arm64": (64, 183, 0x0100000C, 0xAA64),
}


def make_elf(code, arch="x86_64", text_addr=0x1000):
    bits, machine, _, _ = ARCHS[arch]
    shstr = b"\x00.text\x00.shstrtab\x00"
    text_off = 64 if bits == 64 else 52
    shstr_off = text_off + len(code)
    shoff = (shstr_off + len(shstr) + 7) & ~7
    ident = b"\x7fELF" + bytes([2 if bits == 64 else 1, 1, 1, 0]) + b"\x00" * 8

    if bits == 64:
        header = ident + struct.pack(
            "<HHIQQQIHHHHHH", 1, machine, 1, 0, 0, shoff, 0, 64, 56, 0, 64, 3, 2
        )
        null = b"\x00" * 64
        text = struct.pack(
            "<IIQQQQIIQQ", 1, 1, 0x6, text_addr, text_off, len(code), 0, 0, 16, 0
        )
        names = struct.pack(
            "<IIQQQQIIQQ", 7, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0
        )
    else:
        header = ident + struct.pack(
            "<HHIIIIIHHHHHH", 1, machine, 1, 0, 0, shoff, 0, 52, 32, 0, 40, 3, 2
        )
        null = b"\x00" * 40
        text = struct.pack(
            "<IIIIIIIIII", 1, 1, 0x6, text_addr, text_off, len(code), 0, 0, 16, 0
        )
        names = struct.pack(
            "<IIIIIIIIII", 7, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0
        )

    blob = header + code + shstr
    blob += b"\x00" * (shoff - len(blob))
    return blob + null + text + names


def make_elf_phdr_only(code, text_addr=0x1000):
    """ELF64 with no section headers, only one executable PT_LOAD."""
    phoff = 64
    code_off = phoff + 56
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header = ident + struct.pack(
        "<HHIQQQIHHHHHH", 1, 62, 1, 0, phoff, 0, 0, 64, 56, 1, 64, 0, 0
    )
    program = struct.pack(
        "<IIQQQQQQ", 1, 5, code_off, text_addr, text_addr, len(code), len(code), 0x1000
    )
    return header + program + code


def make_pe(code, arch="x86_64", image_base=0x140000000, rva=0x1000):
    bits, _, _, machine = ARCHS[arch]
    optional_size = 240 if bits == 64 else 224
    lfanew = 0x40
    coff = lfanew + 4
    optional = coff + 20
    table = optional + optional_size
    raw = table + 40

    blob = bytearray(b"\x00" * raw)
    blob[0:2] = b"MZ"
    struct.pack_into("<I", blob, 0x3C, lfanew)
    blob[lfanew : lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", blob, coff, machine, 1, 0, 0, 0, optional_size, 0x0022)
    struct.pack_into("<H", blob, optional, 0x20B if bits == 64 else 0x10B)
    if bits == 64:
        struct.pack_into("<Q", blob, optional + 24, image_base)
    else:
        struct.pack_into("<I", blob, optional + 28, image_base)
    struct.pack_into("<I", blob, optional + 32, 0x1000)
    struct.pack_into("<I", blob, optional + 36, 0x200)
    struct.pack_into("<I", blob, optional + 56, rva + len(code))
    struct.pack_into("<I", blob, optional + 60, raw)
    struct.pack_into("<H", blob, optional + 68, 3)
    blob[table : table + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", blob, table + 8, len(code), rva, len(code), raw)
    struct.pack_into("<I", blob, table + 36, 0x60000020)
    return bytes(blob) + code


def make_macho(code, arch="x86_64", vmaddr=0x100000000):
    bits, _, cputype, _ = ARCHS[arch]
    header_size = 32 if bits == 64 else 28
    command_size = 72 if bits == 64 else 56
    fileoff = header_size + command_size

    if bits == 64:
        command = struct.pack("<II", 0x19, command_size) + b"__TEXT".ljust(16, b"\x00")
        command += struct.pack(
            "<QQQQiiII", vmaddr, len(code), fileoff, len(code), 5, 5, 0, 0
        )
        header = struct.pack("<IIIIIII", 0xFEEDFACF, cputype, 3, 2, 1, len(command), 0)
        header += struct.pack("<I", 0)
    else:
        command = struct.pack("<II", 0x1, command_size) + b"__TEXT".ljust(16, b"\x00")
        command += struct.pack(
            "<IIIIiiII", vmaddr, len(code), fileoff, len(code), 5, 5, 0, 0
        )
        header = struct.pack("<IIIIIII", 0xFEEDFACE, cputype, 3, 2, 1, len(command), 0)
    return header + command + code
