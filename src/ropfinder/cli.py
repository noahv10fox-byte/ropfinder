"""Command-line interface for ropfinder."""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys

from . import __version__
from .engine import SYSCALL_MNEMONICS, scan
from .formats import FormatError, load, make_raw

_EPILOG = (
    "Static analysis only: the tool reads one file, prints gadgets and stops.\n"
    "Use it only on binaries you own or have written permission to analyze."
)

_BAD_BYTE_CHARS = frozenset("0123456789abcdef")


def _parse_number(text: str, what: str = "number") -> int:
    try:
        return int(text, 0)
    except ValueError:
        raise ValueError("%s must be a number, got %r" % (what, text))


def _parse_badbytes(text: str) -> set[int]:
    values = set()
    for token in re.split(r"[,\s|]+", text.strip()):
        if not token:
            continue
        token = token.lower()
        if token.startswith("0x"):
            token = token[2:]
        if len(token) == 1:
            token = "0" + token
        if len(token) != 2 or any(char not in _BAD_BYTE_CHARS for char in token):
            raise ValueError("bad byte value %r" % token)
        values.add(int(token, 16))
    if not values:
        raise ValueError("no bad bytes given")
    return values


def _parse_range(text: str) -> tuple[int, int]:
    parts = text.split("-")
    if len(parts) != 2:
        raise ValueError("range must be START-END, for example 0x1000-0x2000")
    start, end = _parse_number(parts[0], "range start"), _parse_number(parts[1], "range end")
    if start > end:
        raise ValueError("range start is greater than range end")
    return start, end


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ropfinder",
        description="Find ROP gadgets in ELF, PE and Mach-O binaries.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("file", help="binary to read")
    parser.add_argument("-v", "--version", action="version", version="%(prog)s " + __version__)
    parser.add_argument("-d", "--depth", type=int, default=6, metavar="N",
                        help="maximum instructions in one gadget (default: 6)")
    parser.add_argument("--only", metavar="REGEX",
                        help="keep gadgets whose text matches REGEX (case-insensitive)")
    parser.add_argument("--exclude", metavar="REGEX",
                        help="drop gadgets whose text matches REGEX (case-insensitive)")
    parser.add_argument("--badbytes", metavar="BYTES",
                        help="drop gadgets that contain these bytes, for example 00,0a,0d")
    parser.add_argument("--range", dest="address_range", metavar="START-END",
                        help="keep gadgets in this address range")
    parser.add_argument("--nosys", action="store_true",
                        help="drop gadgets that end in a syscall, int or iret family instruction")
    parser.add_argument("--unique", action="store_true",
                        help="keep one copy of each distinct gadget text")
    parser.add_argument("--json", action="store_true", help="write JSON")
    parser.add_argument("--csv", action="store_true", help="write CSV")
    parser.add_argument("--count", action="store_true", help="print only the gadget count")
    parser.add_argument("-q", "--quiet", action="store_true", help="hide the summary on stderr")
    parser.add_argument("--raw", action="store_true", help="read a headerless code blob")
    parser.add_argument("--arch", choices=["x86", "x86_64", "arm", "arm64"],
                        help="architecture of a --raw blob")
    parser.add_argument("--base", metavar="ADDR",
                        help="base address of a --raw blob (default: 0x0)")
    parser.add_argument("--thumb", action="store_true", help="decode 32-bit ARM as Thumb")
    return parser


def _load(args, parser: argparse.ArgumentParser):
    if not args.raw:
        if args.arch or args.base is not None:
            parser.error("--arch and --base only work together with --raw")
        return load(args.file)

    if not args.arch:
        parser.error("--raw needs --arch")
    try:
        base = _parse_number(args.base, "--base") if args.base is not None else 0
        with open(args.file, "rb") as handle:
            data = handle.read()
    except ValueError as exc:
        parser.error(str(exc))
    except OSError as exc:
        raise FormatError("cannot read %s: %s" % (args.file, exc)) from exc
    return make_raw(data, args.arch, base)


def _apply_filters(gadgets, only, exclude, badbytes, address_range, args):
    if only:
        gadgets = [g for g in gadgets if only.search(g.text)]
    if exclude:
        gadgets = [g for g in gadgets if not exclude.search(g.text)]
    if badbytes:
        gadgets = [g for g in gadgets if not badbytes.intersection(g.code)]
    if address_range:
        low, high = address_range
        gadgets = [g for g in gadgets if low <= g.vaddr <= high]
    if args.nosys:
        gadgets = [g for g in gadgets if g.last not in SYSCALL_MNEMONICS]
    if args.unique:
        unique = []
        seen: set[str] = set()
        for gadget in gadgets:
            if gadget.text not in seen:
                seen.add(gadget.text)
                unique.append(gadget)
        gadgets = unique
    return gadgets


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if sum((args.json, args.csv, args.count)) > 1:
        parser.error("choose one of --json, --csv or --count")
    if args.depth < 1 or args.depth > 64:
        parser.error("--depth must be between 1 and 64")

    try:
        only = re.compile(args.only, re.IGNORECASE) if args.only else None
        exclude = re.compile(args.exclude, re.IGNORECASE) if args.exclude else None
        badbytes = _parse_badbytes(args.badbytes) if args.badbytes else None
        address_range = _parse_range(args.address_range) if args.address_range else None
        binary = _load(args, parser)
    except (ValueError, re.error) as exc:
        parser.error(str(exc))
    except FormatError as exc:
        print("ropfinder: %s" % exc, file=sys.stderr)
        return 2

    if args.thumb and binary.arch != "arm":
        parser.error("--thumb only works with 32-bit ARM")

    gadgets = scan(binary, depth=args.depth, thumb=args.thumb)
    gadgets.sort(key=lambda gadget: gadget.vaddr)
    gadgets = _apply_filters(gadgets, only, exclude, badbytes, address_range, args)

    width = 16 if binary.bits == 64 else 8
    if args.count:
        print(len(gadgets))
        return 0
    if args.json:
        payload = {
            "file": args.file,
            "format": binary.fmt,
            "arch": binary.arch,
            "bits": binary.bits,
            "count": len(gadgets),
            "gadgets": [
                {"vaddr": "0x%0*x" % (width, g.vaddr), "bytes": g.code.hex(), "gadget": g.text}
                for g in gadgets
            ],
        }
        print(json.dumps(payload, indent=2))
        return 0
    if args.csv:
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["vaddr", "bytes", "gadget"])
        for gadget in gadgets:
            writer.writerow(["0x%0*x" % (width, gadget.vaddr), gadget.code.hex(), gadget.text])
        sys.stdout.write(buffer.getvalue())
        return 0

    if gadgets:
        sys.stdout.write("\n".join(
            "0x%0*x : %s" % (width, gadget.vaddr, gadget.text) for gadget in gadgets) + "\n")
    if not args.quiet:
        print("ropfinder: %d gadgets in %s %s" % (len(gadgets), binary.fmt, binary.arch),
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
