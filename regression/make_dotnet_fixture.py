#!/usr/bin/env python3
"""Generate a tiny synthetic PE/CLI (.NET) assembly fixture for unit tests.

The assembly is intentionally hand-built (no .NET SDK or compiler required) and
contains a small metadata/IL surface that DotNetAssemblyPatcher understands:

  Fixture.PremiumGate.IsPremium()          bool   ldc.i4.0; ret
  Fixture.PremiumGate.PremiumPrice()       int    ldc.i4.0; ret (not bool)
  Fixture.AccountAccess.CanViewContent()   bool   fat body, ldstr "Premium subscription required"
  Fixture.AccountAccess.IsReady()          bool   ldc.i4.1; ret (neutral name/literal)

Only the two boolean gate methods should be reported as candidates. The fixture
also exercises a fat method header, a user-string (#US) literal lookup, type
mapping, and a non-boolean premium-named method that must be ignored.

Usage:
  python3 regression/make_dotnet_fixture.py [output.dll]
"""

import struct
import sys
from pathlib import Path

PAGE = 0x2000
RAW = 0x200
PE_OFFSET = 0x80
OPT_SIZE = 224

TABLE_MODULE = 0
TABLE_TYPEREF = 1
TABLE_TYPEDEF = 2
TABLE_METHODDEF = 6

US_LITERAL = "Premium subscription required"


def align(value, boundary):
    return (value + boundary - 1) & ~(boundary - 1)


def compressed_uint(value):
    if value < 0x80:
        return bytes([value])
    if value < 0x4000:
        return bytes([0x80 | (value >> 8), value & 0xFF])
    return bytes([
        0xC0 | ((value >> 24) & 0x1F),
        (value >> 16) & 0xFF,
        (value >> 8) & 0xFF,
        value & 0xFF,
    ])


def pack_u16(value):
    return struct.pack("<H", value)


def pack_u32(value):
    return struct.pack("<I", value)


class StringsHeap:
    def __init__(self):
        self.buf = bytearray(b"\0")
        self.offsets = {"": 0}

    def add(self, text):
        if text in self.offsets:
            return self.offsets[text]
        offset = len(self.buf)
        self.buf += text.encode("utf-8") + b"\0"
        self.offsets[text] = offset
        return offset


class BlobHeap:
    def __init__(self):
        self.buf = bytearray(b"\0")
        self.offsets = {}

    def add(self, data):
        if data in self.offsets:
            return self.offsets[data]
        offset = len(self.buf)
        self.buf += compressed_uint(len(data)) + data
        self.offsets[data] = offset
        return offset


class UserStringHeap:
    def __init__(self):
        self.buf = bytearray(b"\0")
        self.offsets = {}

    def add(self, text):
        if text in self.offsets:
            return self.offsets[text]
        offset = len(self.buf)
        encoded = text.encode("utf-16-le")
        # Length includes the trailing terminal flag byte.
        self.buf += compressed_uint(len(encoded) + 1) + encoded + b"\0"
        self.offsets[text] = offset
        return offset


def build_stream(name, data):
    raw_name = name.encode("ascii") + b"\0"
    padded = raw_name + bytes((-len(raw_name)) % 4)
    return padded, data


def build_tables(strings, blob, method_rvas):
    module_name = strings.add("Fixture.dll")
    object_name = strings.add("Object")
    system_ns = strings.add("System")
    module_type = strings.add("<Module>")
    premium_type = strings.add("PremiumGate")
    access_type = strings.add("AccountAccess")
    fixture_ns = strings.add("Fixture")

    bool_sig = blob.add(bytes([0x00, 0x00, 0x02]))  # DEFAULT, 0 params, bool
    int_sig = blob.add(bytes([0x00, 0x00, 0x08]))   # DEFAULT, 0 params, int32

    methods = [
        ("IsPremium", bool_sig, method_rvas[0]),
        ("PremiumPrice", int_sig, method_rvas[1]),
        ("CanViewContent", bool_sig, method_rvas[2]),
        ("IsReady", bool_sig, method_rvas[3]),
    ]

    valid = (
        (1 << TABLE_MODULE)
        | (1 << TABLE_TYPEREF)
        | (1 << TABLE_TYPEDEF)
        | (1 << TABLE_METHODDEF)
    )
    counts = {
        TABLE_MODULE: 1,
        TABLE_TYPEREF: 1,
        TABLE_TYPEDEF: 3,
        TABLE_METHODDEF: len(methods),
    }

    out = bytearray()
    out += pack_u32(0)                  # Reserved
    out += bytes([2, 0])                # Major/minor version
    out += bytes([0, 0])                # HeapSizes: 2-byte string/blob/guid indexes
    out += struct.pack("<Q", valid)     # Valid tables bitmask
    out += struct.pack("<Q", 0)         # Sorted tables bitmask
    for table in (TABLE_MODULE, TABLE_TYPEREF, TABLE_TYPEDEF, TABLE_METHODDEF):
        out += pack_u32(counts[table])

    # Module row: Generation, Name, Mvid, EncId, EncBaseId.
    out += pack_u16(0) + pack_u16(module_name) + pack_u16(1) + pack_u16(0) + pack_u16(0)

    # TypeRef row: ResolutionScope (0), Name, Namespace.
    out += pack_u16(0) + pack_u16(object_name) + pack_u16(system_ns)

    # TypeDef rows: Flags, Name, Namespace, Extends, FieldList, MethodList.
    # Row 0: <Module>, Row 1: Fixture.PremiumGate, Row 2: Fixture.AccountAccess.
    out += pack_u32(0) + pack_u16(module_type) + pack_u16(0) + pack_u16(0) + pack_u16(1) + pack_u16(1)
    out += pack_u32(0x00100001) + pack_u16(premium_type) + pack_u16(fixture_ns) + pack_u16(1) + pack_u16(1) + pack_u16(1)
    out += pack_u32(0x00100001) + pack_u16(access_type) + pack_u16(fixture_ns) + pack_u16(1) + pack_u16(1) + pack_u16(3)

    # MethodDef rows: RVA, ImplFlags, Flags, Name, Signature, ParamList.
    for name, sig, rva in methods:
        name_index = strings.add(name)
        out += struct.pack(
            "<IHHHHH",
            rva,
            0,          # IL, managed
            0x0096,     # Public | Static | HideBySig
            name_index,
            sig,
            1,          # no Param rows in this synthetic fixture
        )
    return bytes(out)


def tiny_method(code):
    if len(code) >= 64:
        raise ValueError("code too large for a tiny header")
    return bytes([(len(code) << 2) | 0x02]) + bytes(code)


def fat_method(code):
    # Fat header: flags=0x03 | size=3 (12 bytes), maxstack=8, code size, locals=0.
    return struct.pack("<HHII", 0x3003, 8, len(code), 0) + bytes(code)


def build_bodies():
    # Body order matches MethodDef row order: IsPremium, PremiumPrice,
    # CanViewContent, IsReady.
    literal_token = 0x70000001  # #US offset 1
    can_view_code = (
        b"\x72" + struct.pack("<I", literal_token)  # ldstr "Premium subscription required"
        + b"\x26"                                    # pop
        + b"\x16"                                    # ldc.i4.0
        + b"\x2a"                                    # ret
    )
    return [
        tiny_method(b"\x16\x2a"),                    # ldc.i4.0; ret
        tiny_method(b"\x16\x2a"),                    # non-boolean return type
        fat_method(can_view_code),                   # literal-only candidate
        tiny_method(b"\x17\x2a"),                    # ldc.i4.1; ret (already true, neutral)
    ]


def build_metadata(strings, blob, us, method_rvas):
    tables = build_tables(strings, blob, method_rvas)
    version = b"v4.0.30319\0"
    version += bytes((-len(version)) % 4)
    assert len(version) == 12

    # One deterministic GUID for Module.Mvid.
    guid = bytes(range(1, 17))
    streams = [
        build_stream("#~", tables),
        build_stream("#Strings", bytes(strings.buf)),
        build_stream("#US", bytes(us.buf)),
        build_stream("#GUID", guid),
        build_stream("#Blob", bytes(blob.buf)),
    ]

    root_header_len = 16 + len(version) + 4
    headers_len = sum(len(name) + 8 for name, _ in streams)
    data_offset = root_header_len + headers_len
    data_offset = align(data_offset, 4)

    directory = bytearray()
    payload = bytearray()
    cursor = data_offset
    for name, data in streams:
        directory += pack_u32(cursor) + pack_u32(len(data)) + name
        payload += data
        pad = (-len(data)) % 4
        payload += bytes(pad)
        cursor += len(data) + pad

    root = bytearray()
    root += pack_u32(0x424A5342)        # BSJB
    root += pack_u16(1) + pack_u16(1)   # metadata version 1.1
    root += pack_u32(0)                 # reserved
    root += pack_u32(len(version))      # version length
    root += version
    root += pack_u16(0)                 # flags
    root += pack_u16(len(streams))      # stream count
    root += directory
    assert len(root) == data_offset, (len(root), data_offset)
    root += payload
    # Keep the metadata size aligned to 4 bytes.
    root += bytes((-len(root)) % 4)
    return bytes(root)


def build_assembly():
    strings = StringsHeap()
    blob = BlobHeap()
    us = UserStringHeap()
    us.add(US_LITERAL)  # offset 1

    # First pass with placeholder RVAs to learn metadata length.
    metadata_stub = build_metadata(strings, blob, us, [0, 0, 0, 0])
    cli_offset = 0
    metadata_offset = 72
    assert metadata_offset == cli_offset + 72

    bodies_rel = align(metadata_offset + len(metadata_stub), 4)
    bodies = build_bodies()
    body_rel_offsets = []
    cursor = bodies_rel
    for body in bodies:
        cursor = align(cursor, 4)
        body_rel_offsets.append(cursor)
        cursor += len(body)
    section_size = cursor
    raw_size = align(section_size, RAW)
    method_rvas = [PAGE + off for off in body_rel_offsets]

    # Second pass with real RVAs; metadata length must not change.
    metadata = build_metadata(strings, blob, us, method_rvas)
    assert len(metadata) == len(metadata_stub)
    assert bodies_rel >= metadata_offset + len(metadata)

    # CLI header: cb, runtime versions, metadata RVA/size, flags, entry token.
    cli = bytearray(72)
    struct.pack_into("<IHH", cli, 0, 72, 2, 5)
    struct.pack_into("<II", cli, 8, PAGE + metadata_offset, len(metadata))
    struct.pack_into("<I", cli, 16, 0x00000001)  # COMIMAGE_FLAGS_ILONLY

    section = bytearray(raw_size)
    section[0:len(cli)] = cli
    section[metadata_offset:metadata_offset + len(metadata)] = metadata
    for off, body in zip(body_rel_offsets, bodies):
        section[off:off + len(body)] = body

    # DOS header with e_lfanew -> PE header at 0x80.
    headers = bytearray(RAW)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, PE_OFFSET)
    headers[PE_OFFSET:PE_OFFSET + 4] = b"PE\0\0"

    coff = PE_OFFSET + 4
    struct.pack_into("<HHIIIHH", headers, coff,
                     0x014C,   # IMAGE_FILE_MACHINE_I386
                     1,        # NumberOfSections
                     0,        # TimeDateStamp
                     0, 0,     # symbol table pointer/count
                     OPT_SIZE,
                     0x2102)   # EXECUTABLE_IMAGE | 32BIT_MACHINE | DLL

    opt = coff + 20
    struct.pack_into("<H", headers, opt, 0x10B)  # PE32 optional header
    struct.pack_into("<I", headers, opt + 28, 0x00400000)  # ImageBase
    struct.pack_into("<I", headers, opt + 32, PAGE)        # SectionAlignment
    struct.pack_into("<I", headers, opt + 36, RAW)         # FileAlignment
    struct.pack_into("<I", headers, opt + 56, PAGE * 2)    # SizeOfImage
    struct.pack_into("<I", headers, opt + 60, RAW)         # SizeOfHeaders
    struct.pack_into("<H", headers, opt + 68, 3)           # Subsystem: console
    struct.pack_into("<I", headers, opt + 92, 16)          # NumberOfRvaAndSizes
    struct.pack_into("<II", headers, opt + 96 + 14 * 8, PAGE, 72)  # CLI directory

    section_header = opt + OPT_SIZE
    headers[section_header:section_header + 8] = b".text\0\0\0"
    struct.pack_into(
        "<IIIIIIHHI",
        headers,
        section_header + 8,
        section_size,   # VirtualSize
        PAGE,           # VirtualAddress
        raw_size,       # SizeOfRawData
        RAW,            # PointerToRawData
        0, 0,           # reloc/line pointers
        0, 0,           # reloc/line counts
        0x60000020,     # CODE | EXECUTE | READ
    )

    return bytes(headers) + bytes(section)


def main():
    default = Path(__file__).resolve().parent.parent / (
        "app/src/test/resources/dotnet/gate-assembly.dll"
    )
    output = Path(sys.argv[1]) if len(sys.argv) > 1 else default
    output.parent.mkdir(parents=True, exist_ok=True)
    data = build_assembly()
    output.write_bytes(data)
    print(f"wrote {output} ({len(data)} bytes)")


if __name__ == "__main__":
    main()
