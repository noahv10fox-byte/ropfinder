"""Additional robustness and feature tests."""

import json
import struct

import pytest
from builders import make_elf, make_macho, make_pe

from ropfinder.cli import main
from ropfinder.formats import FormatError, detect, load, make_raw

X64 = b"\x5f\xc3" + b"\x5e\xc3" + b"\x0f\x05" + b"\xc3"
X86 = b"\x58\xc3" + b"\x5b\xc3"


def gadget_lines(capsys):
    out = capsys.readouterr().out
    return [line.split(" : ", 1)[1] for line in out.splitlines() if " : " in line]


def write(tmp_path, name, blob):
    path = tmp_path / name
    path.write_bytes(blob)
    return path


def test_version_matches_package():
    from ropfinder import __version__
    from ropfinder.cli import _build_parser

    assert __version__
    parser = _build_parser()
    assert parser.prog == "ropfinder"


def test_detect_empty():
    with pytest.raises(FormatError):
        detect(b"")


def test_detect_too_small():
    with pytest.raises(FormatError):
        detect(b"MZ")


def test_detect_elf():
    assert detect(b"\x7fELFxxxx") == "ELF"


def test_detect_pe():
    assert detect(b"MZ" + b"\x00" * 100) == "PE"


def test_detect_macho():
    assert detect(b"\xcf\xfa\xed\xfe" + b"\x00" * 100) == "Mach-O"


def test_detect_unknown():
    with pytest.raises(FormatError):
        detect(b"NOPE" + b"\x00" * 100)


def test_make_raw_negative_base():
    with pytest.raises(FormatError):
        make_raw(b"\xc3", "x86_64", -1)


def test_make_raw_unknown_arch():
    with pytest.raises(FormatError):
        make_raw(b"\xc3", "mips")


def test_make_raw_empty():
    with pytest.raises(FormatError):
        make_raw(b"", "x86_64")


def test_make_raw_bool_base():
    with pytest.raises(FormatError):
        make_raw(b"\xc3", "x86_64", True)  # type: ignore[arg-type]


def test_load_missing_file():
    with pytest.raises(FormatError):
        load("/no/such/file/hopefully")


def test_limit(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--limit", "2"]) == 0
    assert len(gadget_lines(capsys)) == 2


def test_limit_zero(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--limit", "0"]) == 0
    assert gadget_lines(capsys) == []


def test_limit_negative_rejected(tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    with pytest.raises(SystemExit):
        main([str(path), "--limit", "-1"])


def test_limit_larger_than_count(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--limit", "9999"]) == 0
    assert len(gadget_lines(capsys)) > 0


def test_unique_with_limit(capsys, tmp_path):
    path = write(tmp_path, "dup.elf", make_elf(b"\x5f\xc3" * 10, "x86_64"))
    assert main([str(path), "-q", "--unique", "--limit", "1"]) == 0
    assert gadget_lines(capsys) == ["pop rdi ; ret"]


def test_badbytes_hex_uppercase(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--badbytes", "5F"]) == 0
    gadgets = gadget_lines(capsys)
    assert "pop rdi ; ret" not in gadgets


def test_badbytes_space_separated(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--badbytes", "5f 0a"]) == 0
    assert "pop rdi ; ret" not in gadget_lines(capsys)


def test_badbytes_0x_prefix(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--badbytes", "0x5f"]) == 0
    assert "pop rdi ; ret" not in gadget_lines(capsys)


def test_range_hex_uppercase(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--range", "0X1001-0X1002"]) == 0
    assert gadget_lines(capsys) == ["ret", "pop rsi ; ret"]


def test_range_single_address(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--range", "0x1000-0x1000"]) == 0
    assert gadget_lines(capsys) == ["pop rdi ; ret"]


def test_json_has_all_fields(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert set(payload.keys()) == {"file", "format", "arch", "bits", "count", "gadgets"}
    assert isinstance(payload["gadgets"], list)


def test_csv_header(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "--csv"]) == 0
    first = capsys.readouterr().out.splitlines()[0]
    assert first == "vaddr,bytes,gadget"


def test_count_zero_when_filtered(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "--count", "--only", "nope"]) == 0
    assert capsys.readouterr().out.strip() == "0"


def test_only_invalid_regex(tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    with pytest.raises(SystemExit):
        main([str(path), "--only", "("])


def test_exclude_invalid_regex(tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    with pytest.raises(SystemExit):
        main([str(path), "--exclude", "("])


def test_raw_with_arch_and_base_ok(capsys, tmp_path):
    path = write(tmp_path, "code.bin", X64)
    assert (
        main([str(path), "--raw", "--arch", "x86_64", "--base", "0x400000", "--count"])
        == 0
    )
    assert int(capsys.readouterr().out.strip()) > 0


def test_raw_arch_x86(capsys, tmp_path):
    path = write(tmp_path, "code.bin", X86)
    assert main([str(path), "--raw", "--arch", "x86", "-q"]) == 0
    out = capsys.readouterr().out
    assert "pop eax ; ret" in out


def test_raw_arch_arm64(capsys, tmp_path):
    code = bytes.fromhex("c0035fd6")
    path = write(tmp_path, "code.bin", code)
    assert main([str(path), "--raw", "--arch", "arm64", "-q"]) == 0
    assert "ret" in capsys.readouterr().out


def test_raw_arch_arm_thumb(capsys, tmp_path):
    code = bytes.fromhex("7047")
    path = write(tmp_path, "code.bin", code)
    assert main([str(path), "--raw", "--arch", "arm", "--thumb", "-q"]) == 0
    assert "bx lr" in capsys.readouterr().out


def test_thumb_flag_on_non_arm_rejected(tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    with pytest.raises(SystemExit):
        main([str(path), "--thumb"])


def test_conflicting_output_modes(tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    with pytest.raises(SystemExit):
        main([str(path), "--json", "--csv"])
    with pytest.raises(SystemExit):
        main([str(path), "--count", "--csv"])


def test_no_gadgets_returns_zero(capsys, tmp_path):
    path = write(tmp_path, "empty.bin", b"\x90" * 16)
    assert main([str(path), "--raw", "--arch", "x86_64", "--count"]) == 0
    assert capsys.readouterr().out.strip() == "0"


def test_summary_reports_format(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path)]) == 0
    err = capsys.readouterr().err
    assert "ELF" in err
    assert "x86_64" in err


def test_nonexistent_file(capsys):
    assert main(["/nope/not-here.bin"]) == 2
    assert "cannot read" in capsys.readouterr().err


def test_directory_rejected(capsys, tmp_path):
    assert main([str(tmp_path)]) == 2
    err = capsys.readouterr().err.lower()
    assert err.strip() != ""


def test_pe_section_no_exec_skipped(capsys, tmp_path):
    blob = bytearray(make_pe(X64, "x86_64"))
    target = struct.pack("<I", 0x60000020)
    idx = blob.find(target)
    assert idx != -1
    blob[idx : idx + 4] = struct.pack("<I", 0x00000040)
    path = write(tmp_path, "nx.exe", bytes(blob))
    assert main([str(path)]) == 2
    assert "no executable section" in capsys.readouterr().err.lower()


def test_elf_nobits_skipped(capsys, tmp_path):
    blob = bytearray(make_elf(X64, "x86_64"))
    shoff = struct.unpack_from("<Q", blob, 40)[0]
    shentsize = 64
    text_sh = shoff + shentsize
    struct.pack_into("<I", blob, text_sh + 4, 8)  # sh_type = SHT_NOBITS
    path = write(tmp_path, "nobits.elf", bytes(blob))
    assert main([str(path)]) == 2


def test_base_zero_default(capsys, tmp_path):
    path = write(tmp_path, "code.bin", X64)
    assert main([str(path), "--raw", "--arch", "x86_64", "-q"]) == 0
    out = capsys.readouterr().out
    assert "0x0000000000000000 : pop rdi ; ret" in out


def test_only_and_exclude_combined(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--only", "pop", "--exclude", "rdi"]) == 0
    gadgets = gadget_lines(capsys)
    assert "pop rdi ; ret" not in gadgets
    assert "pop rsi ; ret" in gadgets


def test_macho64_address(capsys, tmp_path):
    path = write(
        tmp_path, "sample.macho", make_macho(X64, "x86_64", vmaddr=0x100000000)
    )
    assert main([str(path), "-q", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["gadgets"][0]["vaddr"] == "0x0000000100000000"


def test_gadget_bytes_hex(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    for g in payload["gadgets"]:
        int(g["bytes"], 16)
        int(g["vaddr"], 16)
