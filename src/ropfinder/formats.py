"""Binary loaders for ELF, PE, Mach-O and raw code blobs.

Every loader returns a Binary with a list of executable segments. The loaders
read bytes and compute offsets. They never execute the file.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

_MAX_FILE_SIZE = 512 * 1024 * 1024  # 512 MiB


class FormatError(Exception):
    """The input is not a supported binary format."""


@dataclass(frozen=True)
class Segment:
    """One executable range: virtual address, file offset and size."""

    vaddr: int
    offset: int
    size: int


@dataclass
class Binary:
    """A loaded file: format, architecture and executable segments."""

    fmt: str
    arch: str
    bits: int
    endian: str
    segments: list[Segment] = field(default_factory=list)
    data: bytes = b""
    thumb: bool = False


_ELF_MACHINES = {3: "x86", 40: "arm", 62: "x86_64", 183: "arm64"}
_PE_MACHINES = {0x14C: "x86", 0x8664: "x86_64", 0xAA64: "arm64"}
_MACHO_CPUS = {7: "x86", 12: "arm", 0x01000007: "x86_64", 0x0100000C: "arm64"}

_ARCH_BITS = {"x86": 32, "arm": 32, "x86_64": 64, "arm64": 64}

_SHF_EXECINSTR = 0x4
_SHT_NOBITS = 8
_PT_LOAD = 1
_PF_X = 0x1

_SCN_MEM_EXECUTE = 0x20000000
_VM_PROT_EXECUTE = 0x4
_LC_SEGMENT = 0x1
_LC_SEGMENT_64 = 0x19

_MACHO_MAGICS = {
    b"\xce\xfa\xed\xfe": (32, "little"),
    b"\xcf\xfa\xed\xfe": (64, "little"),
    b"\xfe\xed\xfa\xce": (32, "big"),
    b"\xfe\xed\xfa\xcf": (64, "big"),
}
_FAT_MAGICS = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")


def detect(data: bytes) -> str:
    """Return the format name for a byte string, or raise FormatError."""
    if not data:
        raise FormatError("file is empty")
    if len(data) < 4:
        raise FormatError("file is too small to be a supported binary")
    if data[:4] == b"\x7fELF":
        return "ELF"
    if data[:4] in _MACHO_MAGICS or data[:4] in _FAT_MAGICS:
        return "Mach-O"
    if data[:2] == b"MZ":
        return "PE"
    raise FormatError("unknown file format; use --raw --arch ARCH to read a code blob")


def _check_table(
    data: bytes, offset: int, count: int, entry_size: int, what: str
) -> None:
    """Raise FormatError unless a table of count entries fits inside the file."""
    if count <= 0:
        raise FormatError(f"{what} is empty")
    if entry_size <= 0:
        raise FormatError(f"{what} entry size is invalid")
    end = offset + count * entry_size
    if offset < 0 or end > len(data):
        raise FormatError(f"{what} is truncated")


def _check_segment(segment: Segment, file_size: int, what: str) -> Segment:
    if segment.size <= 0:
        raise FormatError(f"{what} is empty")
    if segment.offset < 0 or segment.offset + segment.size > file_size:
        raise FormatError(f"{what} points outside the file")
    return segment


def _load_elf(data: bytes) -> Binary:
    if len(data) < 52:
        raise FormatError("ELF header is truncated")
    if data[4] not in (1, 2) or data[5] not in (1, 2):
        raise FormatError("invalid ELF identification bytes")
    if data[4] == 2 and len(data) < 64:
        raise FormatError("ELF header is truncated")

    bits = 32 if data[4] == 1 else 64
    endian = "little" if data[5] == 1 else "big"
    prefix = "<" if endian == "little" else ">"

    machine = struct.unpack_from(prefix + "H", data, 18)[0]
    arch = _ELF_MACHINES.get(machine)
    if arch is None:
        raise FormatError(f"ELF machine type {machine} is not supported")
    if arch in ("x86", "x86_64") and endian != "little":
        raise FormatError("big-endian x86 ELF files do not exist")

    if bits == 64:
        phoff = struct.unpack_from(prefix + "Q", data, 32)[0]
        shoff = struct.unpack_from(prefix + "Q", data, 40)[0]
        phentsize, phnum = struct.unpack_from(prefix + "HH", data, 54)
        shentsize, shnum = struct.unpack_from(prefix + "HH", data, 58)
        sh_format = prefix + "IIQQQQIIQQ"
        ph_format = prefix + "IIQQQQQQ"
    else:
        phoff = struct.unpack_from(prefix + "I", data, 28)[0]
        shoff = struct.unpack_from(prefix + "I", data, 32)[0]
        phentsize, phnum = struct.unpack_from(prefix + "HH", data, 42)
        shentsize, shnum = struct.unpack_from(prefix + "HH", data, 46)
        sh_format = prefix + "IIIIIIIIII"
        ph_format = prefix + "IIIIIIII"

    segments: list[Segment] = []

    # Section headers are the precise source. Use them when they exist.
    if shoff and shentsize >= struct.calcsize(sh_format):
        if shnum == 0:  # ELF extended numbering: the real count is in shdr[0].sh_size
            if shoff + shentsize > len(data):
                raise FormatError("ELF section header table is truncated")
            shnum = struct.unpack_from(sh_format, data, shoff)[5]
        if shnum > 0xFFFF:
            raise FormatError("ELF file has too many sections")
        if shnum:
            _check_table(data, shoff, shnum, shentsize, "ELF section header table")
            for index in range(shnum):
                fields = struct.unpack_from(sh_format, data, shoff + index * shentsize)
                sh_type, flags, addr, offset, size = (
                    fields[1],
                    fields[2],
                    fields[3],
                    fields[4],
                    fields[5],
                )
                if sh_type == _SHT_NOBITS or not flags & _SHF_EXECINSTR or size == 0:
                    continue
                segments.append(
                    _check_segment(
                        Segment(addr, offset, size), len(data), f"ELF section {index}"
                    )
                )

    # Stripped files and some embedded images have no section headers.
    if not segments and phoff and phnum and phentsize >= struct.calcsize(ph_format):
        _check_table(data, phoff, phnum, phentsize, "ELF program header table")
        for index in range(phnum):
            fields = struct.unpack_from(ph_format, data, phoff + index * phentsize)
            if bits == 64:
                p_type, p_flags = fields[0], fields[1]
                p_offset, p_vaddr, p_filesz = fields[2], fields[3], fields[5]
            else:
                p_type, p_offset, p_vaddr, p_filesz = (
                    fields[0],
                    fields[1],
                    fields[2],
                    fields[4],
                )
                p_flags = fields[6]
            if p_type != _PT_LOAD or not p_flags & _PF_X or p_filesz == 0:
                continue
            segments.append(
                _check_segment(
                    Segment(p_vaddr, p_offset, p_filesz),
                    len(data),
                    f"ELF program header {index}",
                )
            )

    if not segments:
        raise FormatError("ELF file has no executable section or segment")
    return [Binary("ELF", arch, bits, endian, segments, data)]


def _load_pe(data: bytes) -> Binary:
    if len(data) < 0x40:
        raise FormatError("PE file is truncated")
    lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if lfanew + 24 > len(data) or data[lfanew : lfanew + 4] != b"PE\x00\x00":
        raise FormatError("bad PE signature")

    coff = lfanew + 4
    machine, section_count = struct.unpack_from("<HH", data, coff)
    optional_size = struct.unpack_from("<H", data, coff + 16)[0]
    arch = _PE_MACHINES.get(machine)
    if arch is None:
        raise FormatError(f"PE machine type 0x{machine:04x} is not supported")
    if section_count == 0:
        raise FormatError("PE file has no sections")

    optional = coff + 20
    if optional_size < 32:
        raise FormatError("PE optional header is missing or too small")
    if optional + 32 > len(data):
        raise FormatError("PE optional header is truncated")

    magic = struct.unpack_from("<H", data, optional)[0]
    bits = {0x10B: 32, 0x20B: 64}.get(magic)
    if bits is None:
        raise FormatError(f"bad PE optional header magic 0x{magic:04x}")
    if _ARCH_BITS[arch] != bits:
        raise FormatError("PE machine and optional header disagree on 32/64 bits")
    if bits == 64 and optional_size < 240:
        raise FormatError("PE optional header is too small")
    if bits == 32 and optional_size < 224:
        raise FormatError("PE optional header is too small")
    if bits == 64:
        image_base = struct.unpack_from("<Q", data, optional + 24)[0]
    else:
        image_base = struct.unpack_from("<I", data, optional + 28)[0]

    table = optional + optional_size
    if table > len(data):
        raise FormatError("PE section table is truncated")
    _check_table(data, table, section_count, 40, "PE section table")

    segments: list[Segment] = []
    for index in range(section_count):
        base = table + index * 40
        virtual_size, virtual_address = struct.unpack_from("<II", data, base + 8)
        raw_size, raw_pointer = struct.unpack_from("<II", data, base + 16)
        characteristics = struct.unpack_from("<I", data, base + 36)[0]
        if not characteristics & _SCN_MEM_EXECUTE or raw_size == 0:
            continue
        size = min(raw_size, virtual_size) if virtual_size else raw_size
        if size:
            segments.append(
                _check_segment(
                    Segment(image_base + virtual_address, raw_pointer, size),
                    len(data),
                    f"PE section {index}",
                )
            )

    if not segments:
        raise FormatError("PE file has no executable section")
    return [Binary("PE", arch, bits, "little", segments, data)]


def _load_macho_thin(data: bytes) -> Binary:
    if len(data) < 28:
        raise FormatError("Mach-O file is truncated")
    magic = _MACHO_MAGICS.get(data[:4])
    if magic is None:
        raise FormatError("not a Mach-O file")
    bits, endian = magic
    if bits == 64 and len(data) < 32:
        raise FormatError("Mach-O header is truncated")
    prefix = "<" if endian == "little" else ">"

    cputype = struct.unpack_from(prefix + "I", data, 4)[0]
    cpusubtype = struct.unpack_from(prefix + "I", data, 8)[0]
    arch = _MACHO_CPUS.get(cputype)
    if arch is None:
        raise FormatError(f"Mach-O CPU type 0x{cputype:x} is not supported")
    if _ARCH_BITS[arch] != bits:
        raise FormatError("Mach-O CPU type and header size disagree")
    if arch in ("x86", "x86_64") and endian != "little":
        raise FormatError("big-endian x86 Mach-O files do not exist")

    command_count = struct.unpack_from(prefix + "I", data, 16)[0]
    command_size = struct.unpack_from(prefix + "I", data, 20)[0]
    cursor = 32 if bits == 64 else 28
    end_commands = cursor + command_size
    if end_commands > len(data):
        raise FormatError("Mach-O load commands are truncated")

    if command_count > 0x10000:
        raise FormatError("Mach-O file has too many load commands")

    segments: list[Segment] = []
    thread_pc: int | None = None
    for _ in range(command_count):
        if cursor + 8 > end_commands:
            raise FormatError("Mach-O load commands are truncated")
        command, size = struct.unpack_from(prefix + "II", data, cursor)
        if size < 8 or cursor + size > end_commands:
            raise FormatError("bad Mach-O load command size")
        if bits == 64 and command == _LC_SEGMENT_64:
            vmaddr = struct.unpack_from(prefix + "Q", data, cursor + 24)[0]
            fileoff = struct.unpack_from(prefix + "Q", data, cursor + 40)[0]
            filesize = struct.unpack_from(prefix + "Q", data, cursor + 48)[0]
            initprot = struct.unpack_from(prefix + "I", data, cursor + 60)[0]
        elif bits == 32 and command == _LC_SEGMENT:
            vmaddr, _, fileoff, filesize = struct.unpack_from(
                prefix + "IIII", data, cursor + 24
            )
            initprot = struct.unpack_from(prefix + "I", data, cursor + 44)[0]
        elif bits == 32 and command == 0x5:  # LC_UNIXTHREAD
            # ARM thread state: pc is the 16th register word (r0..r12, sp, lr, pc).
            flavor = struct.unpack_from(prefix + "I", data, cursor + 8)[0]
            if flavor == 1 and cursor + 8 + 8 + 17 * 4 <= cursor + size:
                thread_pc = struct.unpack_from(
                    prefix + "I", data, cursor + 8 + 8 + 15 * 4
                )[0]
            cursor += size
            continue
        else:
            cursor += size
            continue
        if initprot & _VM_PROT_EXECUTE and filesize:
            segments.append(
                _check_segment(
                    Segment(vmaddr, fileoff, filesize), len(data), "Mach-O segment"
                )
            )
        cursor += size

    if not segments:
        raise FormatError("Mach-O file has no executable segment")

    # Thumb auto-detection for 32-bit ARM: Thumb-only cores or a thread PC
    # whose low bit is set (standard ARM/Thumb interworking signal).
    thumb = False
    if arch == "arm":
        # CPU_SUBTYPE_ARM_V7M == 10, V7EM == 16 are Thumb-only cores.
        if cpusubtype in (10, 16):
            thumb = True
        if thread_pc is not None and (thread_pc & 1):
            thumb = True

    return Binary("Mach-O", arch, bits, endian, segments, data, thumb=thumb)


def _load_macho(data: bytes) -> list[Binary]:
    if len(data) < 28:
        raise FormatError("Mach-O file is truncated")
    if data[:4] in _FAT_MAGICS:
        # Universal (fat) Mach-O: parse the fat header and load each slice.
        if data[:4] == b"\xca\xfe\xba\xbf":
            fat64 = True
        else:
            fat64 = False
        if len(data) < 8:
            raise FormatError("fat Mach-O header is truncated")
        nfat = struct.unpack(">I", data[4:8])[0]
        if nfat == 0 or nfat > 32:
            raise FormatError("fat Mach-O has an invalid number of slices")
        cursor = 8
        slices: list[Binary] = []
        for index in range(nfat):
            if fat64:
                if cursor + 32 > len(data):
                    raise FormatError("fat Mach-O slice table is truncated")
                _cputype, _cpsubtype = struct.unpack_from(">II", data, cursor)
                offset, size = struct.unpack_from(">QQ", data, cursor + 8)
                _align, _reserved = struct.unpack_from(">II", data, cursor + 24)
                cursor += 32
            else:
                if cursor + 20 > len(data):
                    raise FormatError("fat Mach-O slice table is truncated")
                _cputype, _cpsubtype, offset, size, _align = struct.unpack_from(
                    ">IIIII", data, cursor
                )
                cursor += 20
            if offset + size > len(data) or size == 0:
                raise FormatError(f"fat Mach-O slice {index} points outside the file")
            slice_data = data[offset : offset + size]
            try:
                loaded = _load_macho_thin(slice_data)
            except FormatError as exc:
                raise FormatError(
                    f"fat Mach-O slice {index} is not a valid Mach-O"
                ) from exc
            # _load_macho_thin returns a single Binary; wrap defensively.
            if isinstance(loaded, list):
                slices.extend(loaded)
            else:
                slices.append(loaded)
        if not slices:
            raise FormatError("fat Mach-O has no usable slices")
        return slices
    return [_load_macho_thin(data)]


def load(path: str) -> list[Binary]:
    """Read a file and return its Binary objects (more than one for fat Mach-O)."""
    try:
        with open(path, "rb") as handle:
            size = handle.seek(0, 2)
            if size > _MAX_FILE_SIZE:
                raise FormatError(
                    f"file is too large ({size} bytes); limit is {_MAX_FILE_SIZE}"
                )
            handle.seek(0)
            data = handle.read()
    except OSError as exc:
        raise FormatError(f"cannot read {path}: {exc}") from exc
    except MemoryError as exc:
        raise FormatError("file is too large to load into memory") from exc

    fmt = detect(data)
    try:
        if fmt == "ELF":
            return _load_elf(data)
        if fmt == "PE":
            return _load_pe(data)
        return _load_macho(data)
    except struct.error as exc:  # a header field points outside the file
        raise FormatError(f"malformed {fmt} file") from exc


def make_raw(data: bytes, arch: str, base: int = 0) -> Binary:
    """Wrap a code blob with no header. The user names the architecture."""
    if arch not in _ARCH_BITS:
        raise FormatError(f"unknown architecture {arch!r}")
    if isinstance(base, bool) or not isinstance(base, int):
        raise FormatError("raw base address must be an integer")
    if base < 0:
        raise FormatError("raw base address must not be negative")
    if not data:
        raise FormatError("raw input is empty")
    if len(data) > _MAX_FILE_SIZE:
        raise FormatError(
            f"file is too large ({len(data)} bytes); limit is {_MAX_FILE_SIZE}"
        )
    return Binary(
        "raw", arch, _ARCH_BITS[arch], "little", [Segment(base, 0, len(data))], data
    )
