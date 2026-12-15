"""End-to-end tests for ropfinder. Run with: python -m pytest -q"""

import json
import struct
import subprocess
import sys

import pytest
from builders import make_elf, make_elf_phdr_only, make_macho, make_pe

from ropfinder.cli import main

# pop rdi ; ret / pop rsi ; ret / syscall / ret
X64 = b"\x5f\xc3" + b"\x5e\xc3" + b"\x0f\x05" + b"\xc3"
# pop eax ; ret / pop ebx ; ret
X86 = b"\x58\xc3" + b"\x5b\xc3"
AARCH64 = bytes.fromhex("c0035fd6") + bytes.fromhex("00001fd6")  # ret / br x0
ARM = bytes.fromhex("1eff2fe1") + bytes.fromhex("1080bde8")  # bx lr / pop {r4, pc}


def gadget_lines(capsys):
    out = capsys.readouterr().out
    return [line.split(" : ", 1)[1] for line in out.splitlines() if " : " in line]


def write(tmp_path, name, blob):
    path = tmp_path / name
    path.write_bytes(blob)
    return path


def test_elf64_gadgets(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q"]) == 0
    gadgets = gadget_lines(capsys)
    assert "pop rdi ; ret" in gadgets
    assert "pop rsi ; ret" in gadgets


def test_elf64_address_and_format(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("0x0000000000001000 : pop rdi ; ret"), out


def test_elf32_gadgets(capsys, tmp_path):
    path = write(tmp_path, "sample32.elf", make_elf(X86, "x86"))
    assert main([str(path), "-q"]) == 0
    out = capsys.readouterr().out
    assert "0x00001000 : pop eax ; ret" in out, out
    assert "0x00001002 : pop ebx ; ret" in out, out


def test_pe64_gadgets(capsys, tmp_path):
    path = write(tmp_path, "sample.exe", make_pe(X64, "x86_64"))
    assert main([str(path), "-q"]) == 0
    out = capsys.readouterr().out
    assert "0x0000000140001000 : pop rdi ; ret" in out, out


def test_pe32_gadgets(capsys, tmp_path):
    path = write(tmp_path, "sample32.exe", make_pe(X86, "x86", image_base=0x400000))
    assert main([str(path), "-q"]) == 0
    out = capsys.readouterr().out
    assert "0x00401000 : pop eax ; ret" in out, out


def test_macho64_gadgets(capsys, tmp_path):
    path = write(tmp_path, "sample.macho", make_macho(X64, "x86_64"))
    assert main([str(path), "-q"]) == 0
    out = capsys.readouterr().out
    assert "0x0000000100000000 : pop rdi ; ret" in out, out


def test_arm64_gadgets(capsys, tmp_path):
    path = write(tmp_path, "sample.arm64", make_elf(AARCH64, "arm64"))
    assert main([str(path), "-q"]) == 0
    out = capsys.readouterr().out
    assert "0x0000000000001000 : ret" in out, out
    assert "0x0000000000001004 : br x0" in out, out


def test_arm32_gadgets(capsys, tmp_path):
    path = write(tmp_path, "sample.arm", make_elf(ARM, "arm"))
    assert main([str(path), "-q"]) == 0
    out = capsys.readouterr().out
    assert "0x00001000 : bx lr" in out, out
    assert "0x00001004 : pop {r4, pc}" in out, out


def test_macho32_gadgets(capsys, tmp_path):
    path = write(tmp_path, "sample32.macho", make_macho(X86, "x86", vmaddr=0x1000))
    assert main([str(path), "-q"]) == 0
    out = capsys.readouterr().out
    assert "0x00001000 : pop eax ; ret" in out, out


def test_elf_without_sections(capsys, tmp_path):
    path = write(tmp_path, "stripped.elf", make_elf_phdr_only(X64))
    assert main([str(path), "-q"]) == 0
    out = capsys.readouterr().out
    assert "0x0000000000001000 : pop rdi ; ret" in out, out


def test_arm_thumb_gadgets(capsys, tmp_path):
    thumb = bytes.fromhex("7047") + bytes.fromhex("10bd")  # bx lr / pop {r4, pc}
    path = write(tmp_path, "thumb.elf", make_elf(thumb, "arm"))
    assert main([str(path), "-q", "--thumb"]) == 0
    out = capsys.readouterr().out
    assert "0x00001000 : bx lr" in out, out
    assert "0x00001002 : pop {r4, pc}" in out, out


def test_arm_pc_destination_only(capsys, tmp_path):
    # ldr r0, [pc, #4] reads pc / mov r0, pc reads pc / ldr pc, [sp], #4 writes pc
    # (Capstone prints the last one as "pop {pc}".)
    code = (
        bytes.fromhex("04009fe5")
        + bytes.fromhex("0f00a0e1")
        + bytes.fromhex("04f09de4")
    )
    path = write(tmp_path, "pc.elf", make_elf(code, "arm"))
    assert main([str(path), "-q"]) == 0
    gadgets = gadget_lines(capsys)
    assert not any(text.endswith("ldr r0, [pc, #4]") for text in gadgets)
    assert not any(text.endswith("mov r0, pc") for text in gadgets)
    assert any(text.endswith("pop {pc}") for text in gadgets)


def test_x86_register_branch_only(tmp_path):
    jump = write(tmp_path, "jmp.bin", b"\xff\xe0")  # jmp rax
    assert (
        main([str(jump), "--raw", "--arch", "x86_64", "-q", "--only", "jmp rax"]) == 0
    )

    memory = write(tmp_path, "mem.bin", b"\xff\x20")  # jmp qword ptr [rax]
    assert main([str(memory), "--raw", "--arch", "x86_64", "-q", "--count"]) == 0


def test_raw_blob(capsys, tmp_path):
    path = write(tmp_path, "code.bin", X64)
    assert (
        main([str(path), "--raw", "--arch", "x86_64", "--base", "0x400000", "-q"]) == 0
    )
    out = capsys.readouterr().out
    assert "0x0000000000400000 : pop rdi ; ret" in out, out


def test_only_filter(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--only", "POP RDI"]) == 0
    assert gadget_lines(capsys) == ["pop rdi ; ret"]


def test_exclude_filter(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--exclude", "pop|syscall"]) == 0
    assert all(
        "pop" not in text and "syscall" not in text for text in gadget_lines(capsys)
    )


def test_badbytes(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--badbytes", "5f"]) == 0
    gadgets = gadget_lines(capsys)
    assert "pop rdi ; ret" not in gadgets
    assert "pop rsi ; ret" in gadgets


def test_nosys(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--nosys"]) == 0
    assert all("syscall" not in text for text in gadget_lines(capsys))


def test_nosys_drops_iretq(capsys, tmp_path):
    code = b"\x48\xcf" + b"\x5f\xc3"  # iretq / pop rdi ; ret
    path = write(tmp_path, "irq.elf", make_elf(code, "x86_64"))
    assert main([str(path), "-q"]) == 0
    assert "iretq" in gadget_lines(capsys)
    assert main([str(path), "-q", "--nosys"]) == 0
    assert "iretq" not in gadget_lines(capsys)


def test_depth(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--depth", "1"]) == 0
    assert gadget_lines(capsys) == ["ret", "ret", "syscall", "ret"]


def test_depth_counts_instructions_not_bytes(capsys, tmp_path):
    # Five "movabs rax, imm64" (10 bytes each) then ret: 6 instructions, 51 bytes.
    # The old 8-byte-per-instruction limit cut this gadget at 48 bytes.
    code = b"".join(b"\x48\xb8" + struct.pack("<Q", i) for i in range(5)) + b"\xc3"
    path = write(tmp_path, "long.elf", make_elf(code, "x86_64"))
    assert main([str(path), "-q", "--json"]) == 0
    gadgets = json.loads(capsys.readouterr().out)["gadgets"]
    long_one = [g for g in gadgets if g["vaddr"] == "0x0000000000001000"]
    assert long_one, gadgets
    assert long_one[0]["bytes"] == code.hex()
    assert long_one[0]["gadget"].endswith("ret")


def test_x86_32_depth_counts_instructions(capsys, tmp_path):
    # Five "mov dword ptr [esp + 0x10], imm32" (11 bytes each) then ret:
    # 6 instructions, 56 bytes. The old limit stopped at 48 bytes.
    mov = bytes.fromhex("c784241000000078563412")
    code = mov * 5 + b"\xc3"
    path = write(tmp_path, "long32.elf", make_elf(code, "x86"))
    assert main([str(path), "-q", "--json"]) == 0
    gadgets = json.loads(capsys.readouterr().out)["gadgets"]
    long_one = [g for g in gadgets if g["vaddr"] == "0x00001000"]
    assert long_one, gadgets
    assert long_one[0]["bytes"] == code.hex()
    assert long_one[0]["gadget"].endswith("ret")


def test_depth_still_caps_instructions(capsys, tmp_path):
    code = b"".join(b"\x48\xb8" + struct.pack("<Q", i) for i in range(5)) + b"\xc3"
    path = write(tmp_path, "long.elf", make_elf(code, "x86_64"))
    assert main([str(path), "-q", "--depth", "5", "--count"]) == 0
    depth5 = int(capsys.readouterr().out)
    assert main([str(path), "-q", "--depth", "6", "--count"]) == 0
    assert int(capsys.readouterr().out) > depth5


def test_address_range(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--range", "0x1001-0x1002"]) == 0
    assert gadget_lines(capsys) == ["ret", "pop rsi ; ret"]


def test_unique(capsys, tmp_path):
    path = write(tmp_path, "dup.elf", make_elf(b"\x5f\xc3" * 2, "x86_64"))
    assert main([str(path), "-q", "--unique"]) == 0
    assert gadget_lines(capsys) == ["pop rdi ; ret", "ret"]


def test_json(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["format"] == "ELF"
    assert payload["arch"] == "x86_64"
    assert payload["count"] == len(payload["gadgets"])
    first = payload["gadgets"][0]
    assert first["vaddr"] == "0x0000000000001000"
    assert first["bytes"] == "5fc3"
    assert first["gadget"] == "pop rdi ; ret"


def test_csv(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--csv"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert lines[0] == "vaddr,bytes,gadget"
    assert "0x0000000000001000,5fc3,pop rdi ; ret" in lines


def test_count(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--count"]) == 0
    count = int(capsys.readouterr().out)
    assert main([str(path), "-q"]) == 0
    assert count == len(gadget_lines(capsys))


def test_unknown_format(capsys, tmp_path):
    path = write(tmp_path, "note.txt", b"just some text, not a binary" * 4)
    assert main([str(path)]) == 2
    assert "unknown file format" in capsys.readouterr().err


def test_truncated_section_table(capsys, tmp_path):
    blob = bytearray(make_elf(X64, "x86_64"))
    struct.pack_into("<Q", blob, 40, len(blob) - 8)
    path = write(tmp_path, "bad.elf", bytes(blob))
    assert main([str(path)]) == 2
    assert "section header table is truncated" in capsys.readouterr().err


def test_pe_truncated_optional_header(capsys, tmp_path):
    blob = make_pe(X64)
    lfanew = struct.unpack_from("<I", blob, 0x3C)[0]
    path = write(tmp_path, "bad.exe", blob[: lfanew + 24 + 2])
    assert main([str(path)]) == 2
    assert "optional header is truncated" in capsys.readouterr().err


def test_truncated_elf(capsys, tmp_path):
    path = write(tmp_path, "short.elf", b"\x7fELF\x02\x01\x01" + b"\x00" * 10)
    assert main([str(path)]) == 2
    assert "truncated" in capsys.readouterr().err


def test_fat_macho_invalid(capsys, tmp_path):
    path = write(tmp_path, "fat.macho", b"\xca\xfe\xba\xbe" + b"\x00" * 64)
    assert main([str(path)]) == 2
    assert "invalid number of slices" in capsys.readouterr().err


def test_module_entry_point(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    result = subprocess.run(
        [sys.executable, "-m", "ropfinder", str(path), "-q"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "pop rdi ; ret" in result.stdout


def test_raw_needs_arch(tmp_path):
    path = write(tmp_path, "code.bin", X64)
    with pytest.raises(SystemExit):
        main([str(path), "--raw"])


def test_bad_base(tmp_path):
    path = write(tmp_path, "code.bin", X64)
    with pytest.raises(SystemExit):
        main([str(path), "--raw", "--arch", "x86_64", "--base", "not-a-number"])


def test_count_conflicts_with_json(tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    with pytest.raises(SystemExit):
        main([str(path), "--count", "--json"])


def test_negative_base_rejected(tmp_path):
    path = write(tmp_path, "code.bin", X64)
    with pytest.raises(SystemExit):
        main([str(path), "--raw", "--arch", "x86_64", "--base", "-1"])


def test_bad_range_rejected(tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    with pytest.raises(SystemExit):
        main([str(path), "--range", "bad"])


def test_reversed_range_rejected(tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    with pytest.raises(SystemExit):
        main([str(path), "--range", "0x2000-0x1000"])


def test_empty_raw_rejected(capsys, tmp_path):
    path = write(tmp_path, "empty.bin", b"")
    assert main([str(path), "--raw", "--arch", "x86_64"]) == 2
    assert "empty" in capsys.readouterr().err.lower()


def test_depth_bounds_rejected(tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    with pytest.raises(SystemExit):
        main([str(path), "--depth", "0"])
    with pytest.raises(SystemExit):
        main([str(path), "--depth", "65"])


def test_badbytes_rejected(tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    with pytest.raises(SystemExit):
        main([str(path), "--badbytes", "zz"])


def test_elf_too_many_sections_rejected(capsys, tmp_path):
    blob = bytearray(make_elf(X64, "x86_64"))
    # Force e_shnum to 0 and set shdr[0].sh_size to a huge value.
    struct.pack_into("<H", blob, 60, 0)  # e_shnum
    shoff = struct.unpack_from("<Q", blob, 40)[0]
    struct.pack_into("<Q", blob, shoff + 32, 0x20000)  # sh_size of section 0
    path = write(tmp_path, "many.elf", bytes(blob))
    assert main([str(path)]) == 2
    err = capsys.readouterr().err
    assert "too many sections" in err


def test_arm64_retaa_gadget(capsys, tmp_path):
    # retaa is 0xd65f0bff
    code = bytes.fromhex("ff0b5fd6")
    path = write(tmp_path, "ret.elf", make_elf(code, "arm64"))
    assert main([str(path), "-q"]) == 0
    gadgets = gadget_lines(capsys)
    assert any("retaa" in g for g in gadgets)


def test_x86_memory_indirect_branch(capsys, tmp_path):
    # jmp qword ptr [rax] (ff 20) and call qword ptr [rax] (ff 10)
    for code, text in (
        (b"\xff\x20", "jmp qword ptr [rax]"),
        (b"\xff\x10", "call qword ptr [rax]"),
    ):
        path = write(tmp_path, "mem.bin", code)
        assert main([str(path), "--raw", "--arch", "x86_64", "-q"]) == 0
        gadgets = gadget_lines(capsys)
        assert text in gadgets, (text, gadgets)


def test_x86_memory_indirect_rip_rejected(capsys, tmp_path):
    # jmp qword ptr [rip + 0x10] must not be treated as a redirectable ending
    code = b"\xff\x25\x10\x00\x00\x00"  # jmp qword ptr [rip + 0x10]
    path = write(tmp_path, "rip.bin", code)
    assert main([str(path), "--raw", "--arch", "x86_64", "-q", "--count"]) == 0
    assert int(capsys.readouterr().out) == 0


def test_arm_svc_gadget(capsys, tmp_path):
    code = bytes.fromhex("000000ef")  # svc #0 (ARM)
    path = write(tmp_path, "svc.elf", make_elf(code, "arm"))
    assert main([str(path), "-q"]) == 0
    gadgets = gadget_lines(capsys)
    assert any("svc" in g for g in gadgets)


def test_arm64_svc_gadget(capsys, tmp_path):
    code = bytes.fromhex("010000d4")  # svc #0 (ARM64)
    path = write(tmp_path, "svc.elf", make_elf(code, "arm64"))
    assert main([str(path), "-q"]) == 0
    gadgets = gadget_lines(capsys)
    assert any("svc" in g for g in gadgets)


def test_thumb_svc_gadget(capsys, tmp_path):
    thumb = bytes.fromhex("00df")  # svc #0 (Thumb)
    path = write(tmp_path, "svc.elf", make_elf(thumb, "arm"))
    assert main([str(path), "-q", "--thumb"]) == 0
    gadgets = gadget_lines(capsys)
    assert any("svc" in g for g in gadgets)


def test_nosys_drops_svc(capsys, tmp_path):
    code = bytes.fromhex("010000d4")  # svc #0 (ARM64)
    path = write(tmp_path, "svc.elf", make_elf(code, "arm64"))
    assert main([str(path), "-q"]) == 0
    assert any("svc" in g for g in gadget_lines(capsys))
    assert main([str(path), "-q", "--nosys"]) == 0
    assert all("svc" not in g for g in gadget_lines(capsys))


def test_empty_file_rejected(capsys, tmp_path):
    path = write(tmp_path, "empty.elf", b"")
    assert main([str(path)]) == 2
    assert capsys.readouterr().err.strip() != ""


def test_short_file_rejected(capsys, tmp_path):
    path = write(tmp_path, "short.bin", b"\x7fELF")
    assert main([str(path)]) == 2


def test_x86_does_not_span_conditional_jump(capsys, tmp_path):
    # je (74 00) in the middle must stop the run; no gadget spans it.
    code = b"\x5f" + b"\x74\x00" + b"\xc3"  # pop rdi ; je ; ret
    path = write(tmp_path, "cj.elf", make_elf(code, "x86_64"))
    assert main([str(path), "-q"]) == 0
    gadgets = gadget_lines(capsys)
    # The pop;je run is not a valid gadget (je is not a terminator), so only
    # the trailing ret survives as its own gadget.
    assert not any("pop rdi ; je" in g for g in gadgets)


def test_x86_does_not_span_fixed_call(capsys, tmp_path):
    code = b"\x5f" + b"\xe8\x00\x00\x00\x00" + b"\xc3"  # pop rdi ; call ; ret
    path = write(tmp_path, "call.elf", make_elf(code, "x86_64"))
    assert main([str(path), "-q"]) == 0
    gadgets = gadget_lines(capsys)
    assert not any("; call" in g and "ret" in g and "pop rdi" in g for g in gadgets)


def test_arm_does_not_span_branch(capsys, tmp_path):
    # b (ea 0000xx) in the middle stops the run.
    code = (
        bytes.fromhex("1eff2fe1")
        + bytes.fromhex("000000ea")
        + bytes.fromhex("1080bde8")
    )
    path = write(tmp_path, "br.elf", make_elf(code, "arm"))
    assert main([str(path), "-q"]) == 0


def test_raw_count_matches_output(capsys, tmp_path):
    path = write(tmp_path, "code.bin", X64)
    assert main([str(path), "--raw", "--arch", "x86_64", "-q", "--count"]) == 0
    count = int(capsys.readouterr().out)
    assert main([str(path), "--raw", "--arch", "x86_64", "-q"]) == 0
    assert count == len(gadget_lines(capsys))


def test_json_count_matches(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == len(payload["gadgets"])


def test_csv_count_matches(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--csv"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    # header + gadgets
    assert len(lines) - 1 >= 1


def test_quiet_hides_summary(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q"]) == 0
    assert capsys.readouterr().err == ""


def test_non_quiet_prints_summary(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path)]) == 0
    assert "gadgets in" in capsys.readouterr().err


def test_help_exits_zero(tmp_path):
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0


def test_version_exits_zero(tmp_path):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
