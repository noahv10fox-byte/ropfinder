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
from .formats import _MAX_FILE_SIZE, FormatError, load, make_raw

_EPILOG = (
    "Static analysis only: the tool reads one file, prints gadgets and stops.\n"
    "Use it only on binaries you own or have written permission to analyze."
)

_BAD_BYTE_CHARS = frozenset("0123456789abcdef")


def _parse_number(text: str, what: str = "number") -> int:
    try:
        return int(text, 0)
    except ValueError as exc:
        raise ValueError(f"{what} must be a number, got {text!r}") from exc


def _parse_badbytes(text: str) -> set[int]:
    values = set()
    for token in re.split(r"[,\s|]+", text.strip()):
        if not token:
            continue
        token = token.lower()
        token = token.removeprefix("0x")
        if len(token) == 1:
            token = "0" + token
        if len(token) != 2 or any(char not in _BAD_BYTE_CHARS for char in token):
            raise ValueError(f"bad byte value {token!r}")
        values.add(int(token, 16))
    if not values:
        raise ValueError("no bad bytes given")
    return values


def _writes_stack_pointer(instruction: str) -> bool:
    """True when one instruction changes the stack pointer."""
    text = " ".join(instruction.strip().lower().split())
    if not text:
        return False
    mnemonic, _, operands = text.partition(" ")
    if mnemonic in ("leave", "enter", "lss", "lgs", "lfs"):
        return True
    if mnemonic == "ret" and operands:
        return True
    if mnemonic == "pop":
        return bool(re.search(r"(^|[\s,{])(rsp|esp|sp)([\s,!]|$)", operands))
    if mnemonic == "xchg":
        return any(part.strip() in ("rsp", "esp", "sp") for part in operands.split(","))
    if mnemonic in (
        "mov",
        "movabs",
        "add",
        "sub",
        "and",
        "or",
        "xor",
        "lea",
        "ldr",
        "ldp",
        "adr",
        "adrp",
    ):
        dest = operands.split(",", 1)[0].strip()
        return dest in ("rsp", "esp", "sp")
    if mnemonic.startswith("ldm"):
        return bool(re.search(r"(^|[{,\s])(rsp|esp|sp)([},!\s]|$)", operands))
    return False


def _is_pivot(text: str) -> bool:
    """True when any instruction in a gadget writes the stack pointer."""
    return any(_writes_stack_pointer(part) for part in text.split(" ; "))


def _parse_range(text: str) -> tuple[int, int]:
    text = text.strip()
    # Split on '-' that is a range separator (not a sign and not inside 0x).
    match = re.match(r"^(0[xX][0-9a-fA-F]+|\d+)\s*-\s*(0[xX][0-9a-fA-F]+|\d+)$", text)
    if not match:
        raise ValueError("range must be START-END, for example 0x1000-0x2000")
    start = _parse_number(match.group(1), "range start")
    end = _parse_number(match.group(2), "range end")
    if start < 0 or end < 0:
        raise ValueError("range addresses must not be negative")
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
    parser.add_argument(
        "-v", "--version", action="version", version="%(prog)s " + __version__
    )
    parser.add_argument(
        "-d",
        "--depth",
        type=int,
        default=6,
        metavar="N",
        help="maximum instructions in one gadget (default: 6)",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        metavar="N",
        help="keep gadgets whose machine code is at most N bytes",
    )
    parser.add_argument(
        "--only",
        metavar="REGEX",
        help="keep gadgets whose text matches REGEX (case-insensitive)",
    )
    parser.add_argument(
        "--exclude",
        metavar="REGEX",
        help="drop gadgets whose text matches REGEX (case-insensitive)",
    )
    parser.add_argument(
        "--badbytes",
        metavar="BYTES",
        help="drop gadgets that contain these bytes, for example 00,0a,0d",
    )
    parser.add_argument(
        "--range",
        dest="address_range",
        metavar="START-END",
        help="keep gadgets in this address range",
    )
    parser.add_argument(
        "--nosys",
        action="store_true",
        help="drop gadgets that end in a syscall, int or iret family instruction",
    )
    parser.add_argument(
        "--pivots",
        action="store_true",
        help="keep only stack-pivot gadgets (write rsp/esp/sp, leave, ret imm)",
    )
    parser.add_argument(
        "--unique",
        action="store_true",
        help="keep one copy of each distinct gadget text",
    )
    parser.add_argument(
        "--limit", type=int, metavar="N", help="print at most N gadgets after filtering"
    )
    parser.add_argument(
        "--offset",
        type=int,
        metavar="N",
        default=0,
        help="skip the first N gadgets after filtering (default: 0)",
    )
    parser.add_argument(
        "--stats",
        action="store_true",
        help="print a count of gadgets by ending mnemonic on stderr",
    )
    parser.add_argument("--json", action="store_true", help="write JSON")
    parser.add_argument("--csv", action="store_true", help="write CSV")
    parser.add_argument(
        "--count", action="store_true", help="print only the gadget count"
    )
    parser.add_argument(
        "-q", "--quiet", action="store_true", help="hide the summary on stderr"
    )
    parser.add_argument(
        "--raw", action="store_true", help="read a headerless code blob"
    )
    parser.add_argument(
        "--arch",
        choices=["x86", "x86_64", "arm", "arm64"],
        help="architecture of a --raw blob",
    )
    parser.add_argument(
        "--base", metavar="ADDR", help="base address of a --raw blob (default: 0x0)"
    )
    parser.add_argument(
        "--thumb", action="store_true", help="decode 32-bit ARM as Thumb"
    )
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
            handle.seek(0, 2)
            size = handle.tell()
            if size > _MAX_FILE_SIZE:
                raise FormatError(
                    f"file is too large ({size} bytes); limit is {_MAX_FILE_SIZE}"
                )
            handle.seek(0)
            data = handle.read()
    except ValueError as exc:
        parser.error(str(exc))
    except OSError as exc:
        raise FormatError(f"cannot read {args.file}: {exc}") from exc
    return [make_raw(data, args.arch, base)]


def _apply_filters(gadgets, only, exclude, badbytes, max_bytes, address_range, args):
    if only:
        gadgets = [g for g in gadgets if only.search(g.text)]
    if exclude:
        gadgets = [g for g in gadgets if not exclude.search(g.text)]
    if badbytes:
        gadgets = [g for g in gadgets if not badbytes.intersection(g.code)]
    if max_bytes is not None:
        gadgets = [g for g in gadgets if len(g.code) <= max_bytes]
    if address_range:
        low, high = address_range
        gadgets = [g for g in gadgets if low <= g.vaddr <= high]
    if args.nosys:
        gadgets = [g for g in gadgets if g.last not in SYSCALL_MNEMONICS]
    if args.pivots:
        gadgets = [g for g in gadgets if _is_pivot(g.text)]
    if args.unique:
        unique = []
        seen: set[str] = set()
        for gadget in gadgets:
            if gadget.text not in seen:
                seen.add(gadget.text)
                unique.append(gadget)
        gadgets = unique
    return gadgets


def _main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if sum((args.json, args.csv, args.count)) > 1:
        parser.error("choose one of --json, --csv or --count")
    if args.depth < 1 or args.depth > 64:
        parser.error("--depth must be between 1 and 64")
    if args.max_bytes is not None and args.max_bytes < 1:
        parser.error("--max-bytes must be at least 1")
    if args.limit is not None and args.limit < 0:
        parser.error("--limit must not be negative")
    if args.offset < 0:
        parser.error("--offset must not be negative")
    if args.base is not None:
        try:
            base = _parse_number(args.base, "--base")
        except ValueError as exc:
            parser.error(str(exc))
        if base < 0:
            parser.error("--base must not be negative")

    try:
        only = re.compile(args.only, re.IGNORECASE) if args.only else None
        exclude = re.compile(args.exclude, re.IGNORECASE) if args.exclude else None
        badbytes = _parse_badbytes(args.badbytes) if args.badbytes else None
        address_range = _parse_range(args.address_range) if args.address_range else None
        binaries = _load(args, parser)
    except (ValueError, re.error) as exc:
        parser.error(str(exc))
    except (FormatError, OSError) as exc:
        print(f"ropfinder: {exc}", file=sys.stderr)
        return 2

    if args.thumb and any(b.arch != "arm" for b in binaries):
        parser.error("--thumb only works with 32-bit ARM")

    # Determine thumb mode per binary.
    all_gadgets = []
    slice_counts: list[int] = []
    for binary in binaries:
        use_thumb = args.thumb or binary.thumb
        if use_thumb and binary.arch != "arm":
            use_thumb = False
        gadgets = scan(binary, depth=args.depth, thumb=use_thumb)
        slice_counts.append(len(gadgets))
        all_gadgets.extend(gadgets)
    all_gadgets.sort(key=lambda gadget: gadget.vaddr)
    all_gadgets = _apply_filters(
        all_gadgets, only, exclude, badbytes, args.max_bytes, address_range, args
    )
    if args.offset:
        all_gadgets = all_gadgets[args.offset :]
    if args.limit is not None:
        all_gadgets = all_gadgets[: args.limit]

    if args.stats:
        from collections import Counter

        counts = Counter(g.last for g in all_gadgets)
        summary = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
        print(f"ropfinder: stats: {summary}", file=sys.stderr)

    # Width: use the widest binary.
    max_bits = max((b.bits for b in binaries), default=32)
    width = 16 if max_bits == 64 else 8
    primary = binaries[0]
    if args.count:
        print(len(all_gadgets))
        return 0
    if args.json:
        payload = {
            "file": args.file,
            "format": primary.fmt,
            "arch": primary.arch if len(binaries) == 1 else "universal",
            "bits": primary.bits,
            "count": len(all_gadgets),
            "gadgets": [
                {
                    "vaddr": f"0x{g.vaddr:0{width}x}",
                    "bytes": g.code.hex(),
                    "gadget": g.text,
                }
                for g in all_gadgets
            ],
        }
        if len(binaries) > 1:
            payload["slices"] = [
                {"arch": b.arch, "bits": b.bits, "count": slice_counts[i]}
                for i, b in enumerate(binaries)
            ]
        print(json.dumps(payload, indent=2))
        return 0
    if args.csv:
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["vaddr", "bytes", "gadget"])
        for gadget in all_gadgets:
            writer.writerow(
                [f"0x{gadget.vaddr:0{width}x}", gadget.code.hex(), gadget.text]
            )
        sys.stdout.write(buffer.getvalue())
        return 0

    if all_gadgets:
        sys.stdout.write(
            "\n".join(
                f"0x{gadget.vaddr:0{width}x} : {gadget.text}" for gadget in all_gadgets
            )
            + "\n"
        )
    if not args.quiet:
        if len(binaries) == 1:
            print(
                f"ropfinder: {len(all_gadgets)} gadgets in {primary.fmt} {primary.arch}",
                file=sys.stderr,
            )
        else:
            summary = ", ".join(
                f"{b.arch}={slice_counts[i]}" for i, b in enumerate(binaries)
            )
            print(
                f"ropfinder: {len(all_gadgets)} gadgets in {primary.fmt} universal ({summary})",
                file=sys.stderr,
            )
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except BrokenPipeError:
            pass
        return 0


if __name__ == "__main__":
    sys.exit(main())
