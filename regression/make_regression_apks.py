#!/usr/bin/env python3
"""Generate synthetic regression APKs for the asset/Hermes scanner.

These are plain zip files named .apk carrying assets/index.android.bundle
(and optionally assets/www/app.js). No Android SDK is required: the app's
AssetGateScanner only reads zip entries, and AppInfoReader falls back to
defaults for archives without a parseable manifest.

Fixtures:
  regression-hermes-v94.apk    Hermes v94, 16-byte function headers, one
                               overflow string, candidate-function xrefs.
  regression-hermes-v99.apk    Hermes v99, 12-byte function headers, UTF-16
                               string, identifier-kind gate string.
  regression-hermes-delta.apk  Same as v94 but with inverted (delta) magic.
  regression-plain-js.apk      Plain JavaScript bundle + www asset.

Usage:
  python3 regression/make_regression_apks.py [output-dir]
"""

import struct
import sys
import zipfile
from pathlib import Path

MAGIC = 0x1F1903C103BC1FC6
DELTA_MAGIC = (~MAGIC) & 0xFFFFFFFFFFFFFFFF


def bc_with_string_id(string_id, times=1):
    """Fake bytecode blob embedding a 32-bit LE string-id operand."""
    blob = b"\xab\xab\xab"
    for _ in range(times):
        blob += struct.pack("<I", string_id) + b"\xcd\xcd"
    return blob


def filler_bytecode(size=16):
    return bytes([0xEE]) * size


def build_hbc(version, func_header_size, strings, kinds, identifier_count,
              func_bytecode):
    """Build a minimal HBC file.

    strings: list of (is_utf16, data_bytes)
    kinds:   list of (is_identifier, run_count)  -- must sum to len(strings)
    func_bytecode: one bytes blob per function, placed after string storage.
    """
    assert sum(count for _, count in kinds) == len(strings)

    storage = b""
    small = []
    overflow = []
    for is_utf16, data in strings:
        offset = len(storage)
        storage += data
        length = len(data) // 2 if is_utf16 else len(data)
        if offset >= (1 << 23) or length >= 0xFF:
            index = len(overflow)
            overflow.append((offset, length))
            small.append((1 if is_utf16 else 0) | (index << 1) | (0xFF << 24))
        else:
            small.append((1 if is_utf16 else 0) | (offset << 1) | (length << 24))

    func_count = len(func_bytecode)
    kinds_off = 128 + func_count * func_header_size
    hashes_off = kinds_off + len(kinds) * 4
    small_off = hashes_off + identifier_count * 4
    overflow_off = small_off + len(strings) * 4
    storage_off = overflow_off + len(overflow) * 8
    bytecode_base = storage_off + len(storage)
    total_len = bytecode_base + sum(len(b) for b in func_bytecode) + 20

    header = bytearray(128)
    struct.pack_into("<Q", header, 0, MAGIC)
    struct.pack_into("<I", header, 8, version)
    struct.pack_into("<I", header, 32, total_len)   # fileLength incl. footer
    struct.pack_into("<I", header, 36, 0)           # globalCodeIndex
    struct.pack_into("<I", header, 40, func_count)
    struct.pack_into("<I", header, 44, len(kinds))
    struct.pack_into("<I", header, 48, identifier_count)
    struct.pack_into("<I", header, 52, len(strings))
    struct.pack_into("<I", header, 56, len(overflow))
    struct.pack_into("<I", header, 60, len(storage))

    funcs = bytearray()
    offset = bytecode_base
    for i, blob in enumerate(func_bytecode):
        word1 = (offset & 0x1FFFFFF) | (0 << 25)          # paramCount = 0
        word2 = (len(blob) & 0x7FFF) | ((i & 0x1FFFF) << 15)  # functionName = i
        hdr = struct.pack("<III", word1, word2, 0)
        if func_header_size == 16:
            hdr += bytes(4)  # environment/hiR/hiW caches + flags (overflowed=0)
        assert len(hdr) == func_header_size
        funcs += hdr
        offset += len(blob)

    data = bytearray(header)
    data += funcs
    for is_identifier, count in kinds:
        data += struct.pack("<I", ((1 << 31) if is_identifier else 0) | count)
    data += bytes(identifier_count * 4)  # identifier hashes (unused by parser)
    for value in small:
        data += struct.pack("<I", value & 0xFFFFFFFF)
    for off, length in overflow:
        data += struct.pack("<II", off, length)
    data += storage
    for blob in func_bytecode:
        data += blob
    data += bytes(20)  # footer placeholder (SHA-1; parser ignores it)
    assert len(data) == total_len
    return bytes(data)


def hermes_v94():
    strings = [
        (False, b"isPremium"),                              # id 0 (gate)
        (False, b"purchase"),                               # id 1 (context)
        (True, "café".encode("utf-16-le")),                 # id 2 (UTF-16)
        (False, b"isVip"),                                  # id 3 (gate)
        (False, b"x" * 300),                                # id 4 (overflow)
        (False, b"restorePurchases"),                       # id 5 (identifier)
    ]
    kinds = [(False, 5), (True, 1)]
    funcs = [
        bc_with_string_id(0, times=2),   # function 0: isPremium twice
        filler_bytecode(),               # function 1: no xref
        bc_with_string_id(3) + bc_with_string_id(0),  # function 2: isVip + isPremium
    ]
    return build_hbc(94, 16, strings, kinds, 1, funcs)


def hermes_v99():
    strings = [
        (False, b"hello"),                                  # id 0
        (False, b"isPremium"),                              # id 1 (gate)
        (True, "vip_member".encode("utf-16-le")),           # id 2 (UTF-16)
        (False, b"hasSubscription"),                        # id 3 (identifier gate)
    ]
    kinds = [(False, 3), (True, 1)]
    funcs = [
        bc_with_string_id(1, times=2),   # function 0: isPremium twice
        filler_bytecode(),               # function 1: no xref
    ]
    return build_hbc(99, 12, strings, kinds, 1, funcs)


def to_delta(hbc_bytes):
    data = bytearray(hbc_bytes)
    struct.pack_into("<Q", data, 0, DELTA_MAGIC)
    return bytes(data)


PLAIN_JS = """\
"use strict";
const state = { isPremium: false, isVip: false };
function showContent() {
  if (state.isPremium) { return "content unlocked"; }
  return "paywall";
}
Purchases.restorePurchases();
"""

WWW_JS = """\
localStorage.setItem("isPro", "false");
if (window.isPro) { enablePremiumFeatures(); }
"""


def write_apk(path, entries):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    print(f"wrote {path} ({path.stat().st_size} bytes)")


def main():
    out_dir = Path(sys.argv[1] if len(sys.argv) > 1 else "regression-apks")
    out_dir.mkdir(parents=True, exist_ok=True)

    v94 = hermes_v94()
    write_apk(out_dir / "regression-hermes-v94.apk",
              [("assets/index.android.bundle", v94)])
    write_apk(out_dir / "regression-hermes-v99.apk",
              [("assets/index.android.bundle", hermes_v99())])
    write_apk(out_dir / "regression-hermes-delta.apk",
              [("assets/index.android.bundle", to_delta(v94))])
    write_apk(out_dir / "regression-plain-js.apk",
              [("assets/index.android.bundle", PLAIN_JS.encode("utf-8")),
               ("assets/www/app.js", WWW_JS.encode("utf-8"))])

    print("\nExpected scan results (see RELEASE_CHECKLIST.md):")
    print("  v94:   HERMES BYTECODE isPremium #0 (candidates #0, #2), isVip #3 (candidate #2)")
    print("  v99:   HERMES BYTECODE isPremium #1 (candidates #0), hasSubscription #3")
    print("  delta: raw-fallback HERMES BYTECODE finding for isPremium")
    print("  plain: auto-patchable JS finding for isPremium (no Hermes badge)")


if __name__ == "__main__":
    main()
