"""Tests for the --pivots stack-pivot filter."""

import json

from builders import make_elf

from ropfinder.cli import main


def gadget_lines(capsys):
    out = capsys.readouterr().out
    return [line.split(" : ", 1)[1] for line in out.splitlines() if " : " in line]


def write(tmp_path, name, blob):
    path = tmp_path / name
    path.write_bytes(blob)
    return path


def test_pivots_keeps_stack_pivots_x86_64(capsys, tmp_path):
    code = (
        bytes.fromhex("c9c3")  # leave ; ret
        + bytes.fromhex("5fc3")  # pop rdi ; ret
        + bytes.fromhex("5cc3")  # pop rsp ; ret
        + bytes.fromhex("4883c408c3")  # add rsp, 8 ; ret
        + bytes.fromhex("4889c4c3")  # mov rsp, rax ; ret
        + bytes.fromhex("4894c3")  # xchg rsp, rax ; ret
        + bytes.fromhex("c20800")  # ret 8
    )
    path = write(tmp_path, "pivots.bin", code)
    assert main([str(path), "--raw", "--arch", "x86_64", "--pivots", "-q"]) == 0
    gadgets = gadget_lines(capsys)
    assert "leave ; ret" in gadgets
    assert "pop rsp ; ret" in gadgets
    assert "add rsp, 8 ; ret" in gadgets
    assert "mov rsp, rax ; ret" in gadgets
    assert "xchg rsp, rax ; ret" in gadgets
    assert "ret 8" in gadgets
    assert "pop rdi ; ret" not in gadgets


def test_pivots_count_and_json(capsys, tmp_path):
    code = bytes.fromhex("c9c3") + bytes.fromhex("5fc3")  # leave;ret / pop rdi;ret
    path = write(tmp_path, "pivots.bin", code)
    assert main([str(path), "--raw", "--arch", "x86_64", "--pivots", "--count"]) == 0
    assert int(capsys.readouterr().out.strip()) == 1
    assert (
        main([str(path), "--raw", "--arch", "x86_64", "--pivots", "--json", "-q"]) == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 1
    assert payload["gadgets"][0]["gadget"] == "leave ; ret"


def test_pivots_arm(capsys, tmp_path):
    code = bytes.fromhex("00d0a0e1") + bytes.fromhex("1eff2fe1")  # mov sp, r0 / bx lr
    path = write(tmp_path, "pivot.elf", make_elf(code, "arm"))
    assert main([str(path), "--pivots", "-q"]) == 0
    assert "mov sp, r0 ; bx lr" in gadget_lines(capsys)


def test_pivots_drops_plain_ret_arm64(capsys, tmp_path):
    code = bytes.fromhex("c0035fd6")  # ret (not a pivot)
    path = write(tmp_path, "plain.elf", make_elf(code, "arm64"))
    assert main([str(path), "--pivots", "--count"]) == 0
    assert capsys.readouterr().out.strip() == "0"


def test_pivots_combined_with_only(capsys, tmp_path):
    code = bytes.fromhex("c9c3") + bytes.fromhex("5fc3")  # leave;ret / pop rdi;ret
    path = write(tmp_path, "pivots.bin", code)
    assert (
        main([str(path), "--raw", "--arch", "x86_64", "--pivots", "--only", "leave"])
        == 0
    )
    assert gadget_lines(capsys) == ["leave ; ret"]


def test_pivots_does_not_match_plain_ret(capsys, tmp_path):
    path = write(tmp_path, "plain.bin", b"\xc3")
    assert main([str(path), "--raw", "--arch", "x86_64", "--pivots", "--count"]) == 0
    assert capsys.readouterr().out.strip() == "0"
