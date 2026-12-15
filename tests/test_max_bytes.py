"""Tests for the --max-bytes gadget length filter."""

import json

import pytest
from builders import make_elf

from ropfinder.cli import main


def gadget_lines(capsys):
    out = capsys.readouterr().out
    return [line for line in out.splitlines() if " : " in line]


def write(tmp_path, name, blob):
    path = tmp_path / name
    path.write_bytes(blob)
    return path


def test_max_bytes_exact_boundary_x86_64(capsys, tmp_path):
    # pop rdi ; ret with a REX.W prefix (3 bytes) and without (2 bytes).
    code = bytes.fromhex("485fc3")
    path = write(tmp_path, "lens.bin", code)
    args = ["--raw", "--arch", "x86_64", "--only", "^pop rdi ; ret$", "-q"]
    assert main([str(path), *args, "--max-bytes", "2"]) == 0
    assert gadget_lines(capsys) == ["0x0000000000000001 : pop rdi ; ret"]
    assert main([str(path), *args, "--max-bytes", "3"]) == 0
    assert gadget_lines(capsys) == [
        "0x0000000000000000 : pop rdi ; ret",
        "0x0000000000000001 : pop rdi ; ret",
    ]
    assert main([str(path), *args, "--max-bytes", "1"]) == 0
    assert gadget_lines(capsys) == []


def test_max_bytes_rejects_zero_and_negative(tmp_path, capsys):
    missing = tmp_path / "missing.bin"
    for value in ("0", "-1"):
        with pytest.raises(SystemExit) as excinfo:
            main([str(missing), "--raw", "--arch", "x86_64", "--max-bytes", value])
        captured = capsys.readouterr()
        assert excinfo.value.code == 2
        assert "--max-bytes must be at least 1" in captured.err
        assert "cannot read" not in captured.err


def test_max_bytes_combines_with_pivots_and_count(capsys, tmp_path):
    code = (
        bytes.fromhex("c9c3")  # leave ; ret (2 bytes)
        + bytes.fromhex("4883c408c3")  # add rsp, 8 ; ret (5 bytes)
        + bytes.fromhex("5fc3")  # pop rdi ; ret (2 bytes)
    )
    path = write(tmp_path, "mix.bin", code)
    base = [
        str(path),
        "--raw",
        "--arch",
        "x86_64",
        "--pivots",
        "--only",
        "leave|add rsp",
    ]
    assert main([*base, "--max-bytes", "2", "--count"]) == 0
    assert capsys.readouterr().out.strip() == "1"
    assert main([*base, "--max-bytes", "2", "-q"]) == 0
    assert gadget_lines(capsys) == ["0x0000000000000000 : leave ; ret"]
    assert main([*base, "--max-bytes", "5", "--count"]) == 0
    assert capsys.readouterr().out.strip() == "2"


def test_max_bytes_json_and_csv(capsys, tmp_path):
    code = bytes.fromhex("485fc3")
    path = write(tmp_path, "lens.bin", code)
    args = [
        str(path),
        "--raw",
        "--arch",
        "x86_64",
        "--only",
        "^pop rdi ; ret$",
        "--max-bytes",
        "2",
    ]
    assert main([*args, "--json", "-q"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 1
    assert payload["gadgets"] == [
        {"vaddr": "0x0000000000000001", "bytes": "5fc3", "gadget": "pop rdi ; ret"}
    ]
    assert main([*args, "--csv"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "vaddr,bytes,gadget",
        "0x0000000000000001,5fc3,pop rdi ; ret",
    ]


def test_max_bytes_applies_before_offset_and_limit(capsys, tmp_path):
    code = bytes.fromhex("485fc3")
    path = write(tmp_path, "lens.bin", code)
    base = [
        str(path),
        "--raw",
        "--arch",
        "x86_64",
        "--only",
        "^pop rdi ; ret$",
    ]
    assert main([*base, "--max-bytes", "2", "--offset", "1", "--count"]) == 0
    assert capsys.readouterr().out.strip() == "0"
    assert (
        main([*base, "--max-bytes", "3", "--offset", "1", "--limit", "5", "--count"])
        == 0
    )
    assert capsys.readouterr().out.strip() == "1"


def test_max_bytes_arm64_elf(capsys, tmp_path):
    path = write(tmp_path, "ret.elf", make_elf(bytes.fromhex("c0035fd6"), "arm64"))
    assert main([str(path), "--max-bytes", "3", "--count"]) == 0
    assert capsys.readouterr().out.strip() == "0"
    assert main([str(path), "--max-bytes", "4", "--count"]) == 0
    assert capsys.readouterr().out.strip() == "1"
    assert main([str(path), "--max-bytes", "4", "-q"]) == 0
    assert gadget_lines(capsys) == ["0x0000000000001000 : ret"]


def test_max_bytes_on_elf_x86_64_with_badbytes(capsys, tmp_path):
    code = (
        bytes.fromhex("5fc3")  # pop rdi ; ret (2 bytes)
        + bytes.fromhex("4883c408c3")  # add rsp, 8 ; ret (5 bytes)
    )
    path = write(tmp_path, "elf.bin", make_elf(code, "x86_64"))
    base = [str(path), "--only", "^(pop rdi|add rsp)"]
    assert main([*base, "--max-bytes", "5", "--badbytes", "08", "--count"]) == 0
    assert capsys.readouterr().out.strip() == "1"
    assert main([*base, "--max-bytes", "2", "--count"]) == 0
    assert capsys.readouterr().out.strip() == "1"
    assert main([*base, "--max-bytes", "5", "--badbytes", "c3", "--count"]) == 0
    assert capsys.readouterr().out.strip() == "0"
