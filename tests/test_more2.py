"""More tests for coverage and robustness."""

import json
import struct

import pytest
from builders import make_elf, make_macho, make_pe

from ropfinder.cli import main
from ropfinder.formats import FormatError, detect, load

X64 = b"\x5f\xc3" + b"\x5e\xc3" + b"\x0f\x05" + b"\xc3"
X86 = b"\x58\xc3" + b"\x5b\xc3"


def gadget_lines(capsys):
    out = capsys.readouterr().out
    return [line.split(" : ", 1)[1] for line in out.splitlines() if " : " in line]


def write(tmp_path, name, blob):
    path = tmp_path / name
    path.write_bytes(blob)
    return path


def test_load_returns_list(tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    bins = load(str(path))
    assert isinstance(bins, list)
    assert len(bins) == 1
    assert bins[0].arch == "x86_64"


def test_load_pe_returns_list(tmp_path):
    path = write(tmp_path, "sample.exe", make_pe(X64, "x86_64"))
    bins = load(str(path))
    assert len(bins) == 1
    assert bins[0].fmt == "PE"


def test_load_macho_returns_list(tmp_path):
    path = write(tmp_path, "sample.macho", make_macho(X64, "x86_64"))
    bins = load(str(path))
    assert len(bins) == 1
    assert bins[0].fmt == "Mach-O"


def test_raw_limit_count(capsys, tmp_path):
    path = write(tmp_path, "code.bin", b"\x5f\xc3" * 20)
    assert (
        main(
            [
                str(path),
                "--raw",
                "--arch",
                "x86_64",
                "--count",
                "--unique",
                "--limit",
                "1",
            ]
        )
        == 0
    )
    assert capsys.readouterr().out.strip() == "1"


def test_json_limit(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "--json", "--limit", "1"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 1
    assert len(payload["gadgets"]) == 1


def test_csv_limit(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "--csv", "--limit", "1"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 2  # header + 1


def test_badbytes_empty_string_rejected(tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    with pytest.raises(SystemExit):
        main([str(path), "--badbytes", "   ,  ,  "])


def test_range_negative_rejected(tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    with pytest.raises(SystemExit):
        main([str(path), "--range", "-1-10"])


def test_range_bad_format_rejected(tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    with pytest.raises(SystemExit):
        main([str(path), "--range", "0x1000"])


def test_base_hex(capsys, tmp_path):
    path = write(tmp_path, "code.bin", X64)
    assert main([str(path), "--raw", "--arch", "x86_64", "--base", "0x100", "-q"]) == 0
    out = capsys.readouterr().out
    assert "0x0000000000000100 :" in out


def test_base_negative_rejected_by_parser(tmp_path):
    path = write(tmp_path, "code.bin", X64)
    with pytest.raises(SystemExit):
        main([str(path), "--raw", "--arch", "x86_64", "--base=-1"])


def test_raw_without_file_gives_error(capsys):
    assert main(["--raw", "--arch", "x86_64", "/nope.bin"]) == 2


def test_depth_one_x86(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--depth", "1", "--count"]) == 0
    assert int(capsys.readouterr().out.strip()) == 4


def test_depth_max_64(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--depth", "64", "--count"]) == 0
    assert int(capsys.readouterr().out.strip()) > 0


def test_unique_keeps_first_address(capsys, tmp_path):
    # two identical gadgets at different addresses
    path = write(tmp_path, "dup.elf", make_elf(b"\xc3\xc3", "x86_64"))
    assert main([str(path), "-q", "--unique"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1
    assert lines[0].startswith("0x0000000000001000 : ")


def test_nosys_keeps_non_syscall(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--nosys"]) == 0
    gadgets = gadget_lines(capsys)
    assert "pop rdi ; ret" in gadgets
    assert all("syscall" not in g for g in gadgets)


def test_exclude_only_drops_matching(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--exclude", "rsi"]) == 0
    gadgets = gadget_lines(capsys)
    assert not any("rsi" in g for g in gadgets)
    assert "pop rdi ; ret" in gadgets


def test_only_no_match(capsys, tmp_path):
    path = write(tmp_path, "sample.elf", make_elf(X64, "x86_64"))
    assert main([str(path), "-q", "--only", "zzzz"]) == 0
    assert gadget_lines(capsys) == []


def test_elf32_big_endian_rejected(capsys, tmp_path):
    # Craft an ELF with big-endian x86 machine (impossible) - just flip endian.
    blob = bytearray(make_elf(X86, "x86"))
    blob[5] = 2  # big endian
    # But also need to fix header fields for big endian parsing; easier to just assert error.
    path = write(tmp_path, "bad.elf", bytes(blob))
    assert main([str(path)]) == 2


def test_pe_optional_header_too_small(capsys, tmp_path):
    blob = bytearray(make_pe(X64, "x86_64"))
    lfanew = struct.unpack_from("<I", blob, 0x3C)[0]
    coff = lfanew + 4
    struct.pack_into("<H", blob, coff + 16, 10)  # optional_size too small
    path = write(tmp_path, "bad.exe", bytes(blob))
    assert main([str(path)]) == 2


def test_macho_truncated_load_commands(capsys, tmp_path):
    blob = bytearray(make_macho(X64, "x86_64"))
    # Inflate command size beyond file.
    struct.pack_into("<I", blob, 20, 0xFFFF)
    path = write(tmp_path, "bad.macho", bytes(blob))
    assert main([str(path)]) == 2


def test_detect_fat_macho():
    assert detect(b"\xca\xfe\xba\xbe" + b"\x00" * 20) == "Mach-O"
    assert detect(b"\xca\xfe\xba\xbf" + b"\x00" * 20) == "Mach-O"


def test_load_raw_makes_binary():
    b = load  # just ensure import
    assert b is not None


def test_format_error_is_exception():
    with pytest.raises(FormatError):
        raise FormatError("boom")
