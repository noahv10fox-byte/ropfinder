"""Format and engine edge-case tests."""

import struct

import pytest
from builders import make_elf, make_elf_phdr_only, make_macho, make_pe

from ropfinder.cli import main
from ropfinder.engine import ArchSpec, make_disassembler, scan
from ropfinder.formats import Binary, Segment, make_raw

X64 = b"\x5f\xc3" + b"\x5e\xc3" + b"\x0f\x05" + b"\xc3"
X86 = b"\x58\xc3" + b"\x5b\xc3"


def gadget_lines(capsys):
    out = capsys.readouterr().out
    return [line.split(" : ", 1)[1] for line in out.splitlines() if " : " in line]


def write(tmp_path, name, blob):
    path = tmp_path / name
    path.write_bytes(blob)
    return path


def make_fat_macho(thin_blobs):
    # thin_blobs: list of (cputype, cpusubtype, blob_bytes)
    nfat = len(thin_blobs)
    header = struct.pack(">II", 0xCAFEBABE, nfat)
    # Each fat_arch is 5 * uint32: cputype, cpusubtype, offset, size, align
    arch_table = b""
    offset = 8 + 20 * nfat
    # align to 2^14
    bodies = []
    offsets = []
    for _cpu, _sub, blob in thin_blobs:
        align = 14
        aligned = (offset + (1 << align) - 1) & ~((1 << align) - 1)
        offsets.append(aligned)
        bodies.append((aligned, blob))
        offset = aligned + len(blob)
    for (cputype, cpusubtype, blob), off in zip(thin_blobs, offsets):
        arch_table += struct.pack(">IIIII", cputype, cpusubtype, off, len(blob), 14)
    out = bytearray(header + arch_table)
    for off, blob in bodies:
        if len(out) < off:
            out.extend(b"\x00" * (off - len(out)))
        out.extend(blob)
    return bytes(out)


def test_fat_macho_two_slices(capsys, tmp_path):
    x64 = make_macho(X64, "x86_64", vmaddr=0x100000000)
    arm64 = make_macho(bytes.fromhex("c0035fd6"), "arm64", vmaddr=0x100000000)
    fat = make_fat_macho([(0x01000007, 3, x64), (0x0100000C, 0, arm64)])
    path = write(tmp_path, "fat.macho", fat)
    assert main([str(path), "--json"]) == 0
    import json

    payload = json.loads(capsys.readouterr().out)
    assert payload["arch"] == "universal"
    assert len(payload["slices"]) == 2
    assert payload["count"] == len(payload["gadgets"])
    assert payload["count"] > 0


def test_fat_macho_text_output(capsys, tmp_path):
    x64 = make_macho(X64, "x86_64", vmaddr=0x100000000)
    arm64 = make_macho(bytes.fromhex("c0035fd6"), "arm64", vmaddr=0x100000000)
    fat = make_fat_macho([(0x01000007, 3, x64), (0x0100000C, 0, arm64)])
    path = write(tmp_path, "fat.macho", fat)
    assert main([str(path)]) == 0
    err = capsys.readouterr().err
    assert "universal" in err


def test_engine_rejects_bad_depth():
    binary = Binary("raw", "x86_64", 64, "little", [Segment(0, 0, 1)], b"\xc3")
    with pytest.raises(ValueError):
        scan(binary, depth=0)
    with pytest.raises(ValueError):
        scan(binary, depth=65)


def test_engine_rejects_thumb_for_non_arm():
    binary = Binary("raw", "x86_64", 64, "little", [Segment(0, 0, 1)], b"\xc3")
    with pytest.raises(ValueError):
        scan(binary, depth=6, thumb=True)


def test_engine_unknown_arch():
    with pytest.raises(ValueError):
        make_disassembler(ArchSpec("mips"))


def test_make_raw_ok():
    b = make_raw(b"\xc3", "x86_64", 0x1000)
    assert b.arch == "x86_64"
    assert b.segments[0].vaddr == 0x1000


def test_scan_empty_segment_skipped():
    binary = Binary("raw", "x86_64", 64, "little", [Segment(0, 0, 0)], b"\xc3")
    # empty segment is skipped by scan guard
    assert scan(binary, depth=6) == []


def test_scan_out_of_bounds_segment_skipped():
    binary = Binary("raw", "x86_64", 64, "little", [Segment(0, 10, 5)], b"\xc3")
    assert scan(binary, depth=6) == []


def test_elf_phdr_only_still_works(capsys, tmp_path):
    path = write(tmp_path, "s.elf", make_elf_phdr_only(X64))
    assert main([str(path), "-q"]) == 0
    assert "pop rdi ; ret" in gadget_lines(capsys)


def test_pe_bad_signature(capsys, tmp_path):
    blob = bytearray(make_pe(X64))
    lfanew = struct.unpack_from("<I", blob, 0x3C)[0]
    blob[lfanew : lfanew + 4] = b"PX\x00\x00"
    path = write(tmp_path, "bad.exe", bytes(blob))
    assert main([str(path)]) == 2


def test_pe_too_many_sections_zero(capsys, tmp_path):
    blob = bytearray(make_pe(X64))
    lfanew = struct.unpack_from("<I", blob, 0x3C)[0]
    coff = lfanew + 4
    struct.pack_into("<H", blob, coff + 2, 0)
    path = write(tmp_path, "bad.exe", bytes(blob))
    assert main([str(path)]) == 2


def test_elf_bad_machine(capsys, tmp_path):
    blob = bytearray(make_elf(X64, "x86_64"))
    struct.pack_into("<H", blob, 18, 999)
    path = write(tmp_path, "bad.elf", bytes(blob))
    assert main([str(path)]) == 2
    assert "not supported" in capsys.readouterr().err


def test_elf_bad_ident(capsys, tmp_path):
    blob = bytearray(make_elf(X64, "x86_64"))
    blob[5] = 9
    path = write(tmp_path, "bad.elf", bytes(blob))
    assert main([str(path)]) == 2


def test_macho_bad_cpu(capsys, tmp_path):
    blob = bytearray(make_macho(X64, "x86_64"))
    struct.pack_into("<I", blob, 4, 999)
    path = write(tmp_path, "bad.macho", bytes(blob))
    assert main([str(path)]) == 2


def test_truncated_macho(capsys, tmp_path):
    path = write(tmp_path, "bad.macho", b"\xcf\xfa\xed\xfe" + b"\x00" * 10)
    assert main([str(path)]) == 2


def test_x86_ends_int80(capsys, tmp_path):
    code = b"\xcd\x80"  # int 0x80
    path = write(tmp_path, "int.bin", code)
    assert main([str(path), "--raw", "--arch", "x86", "-q"]) == 0
    assert "int 0x80" in gadget_lines(capsys)


def test_x86_int3_not_gadget(capsys, tmp_path):
    code = b"\xcc"  # int3
    path = write(tmp_path, "int3.bin", code)
    assert main([str(path), "--raw", "--arch", "x86", "-q", "--count"]) == 0
    out = capsys.readouterr().out.strip()
    assert out == "0"


def test_x86_call_reg_gadget(capsys, tmp_path):
    code = b"\xff\xd0"  # call rax
    path = write(tmp_path, "call.bin", code)
    assert main([str(path), "--raw", "--arch", "x86_64", "-q"]) == 0
    assert "call rax" in gadget_lines(capsys)


def test_x86_jmp_reg_gadget(capsys, tmp_path):
    code = b"\xff\xe0"  # jmp rax
    path = write(tmp_path, "jmp.bin", code)
    assert main([str(path), "--raw", "--arch", "x86_64", "-q"]) == 0
    assert "jmp rax" in gadget_lines(capsys)


def test_x86_fixed_jmp_not_gadget(capsys, tmp_path):
    code = b"\xeb\x00"  # jmp short $+2
    path = write(tmp_path, "jmp.bin", code)
    assert main([str(path), "--raw", "--arch", "x86_64", "-q", "--count"]) == 0
    assert capsys.readouterr().out.strip() == "0"


def test_sysenter_gadget(capsys, tmp_path):
    code = b"\x0f\x34"  # sysenter
    path = write(tmp_path, "se.bin", code)
    assert main([str(path), "--raw", "--arch", "x86", "-q"]) == 0
    assert "sysenter" in gadget_lines(capsys)


def test_sysexit_not_ending(capsys, tmp_path):
    # sysexit is not in the end list (it's not a usable gadget ending in our model)
    code = b"\x0f\x35"  # sysexit
    path = write(tmp_path, "sx.bin", code)
    assert main([str(path), "--raw", "--arch", "x86", "-q", "--count"]) == 0
    assert capsys.readouterr().out.strip() == "0"
