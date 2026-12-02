#!/usr/bin/env python3
"""PE32+ header audit and Windows CheckSum computation/repair tool."""

import argparse
import os
import struct
import sys

IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x020B
IMAGE_SUBSYSTEM_WINDOWS_GUI = 2

DLL_CHAR_FLAGS = [
    (0x0020, "HIGH_ENTROPY_VA"),
    (0x0040, "DYNAMIC_BASE"),
    (0x0080, "FORCE_INTEGRITY"),
    (0x0100, "NX_COMPAT"),
    (0x0200, "NO_ISOLATION"),
    (0x0400, "NO_SEH"),
    (0x0800, "NO_BIND"),
    (0x1000, "APPCONTAINER"),
    (0x2000, "WDM_DRIVER"),
    (0x4000, "GUARD_CF"),
    (0x8000, "TERMINAL_SERVER_AWARE"),
]


def compute_pe_checksum(data: bytearray, checksum_offset: int) -> int:
    """Compute standard Microsoft CheckSumMappedFile 32-bit PE checksum."""
    total = 0
    length = len(data)

    # Process 16-bit little-endian words, skipping the 4-byte CheckSum field
    i = 0
    while i + 1 < length:
        if i == checksum_offset or i == checksum_offset + 2:
            word = 0
        else:
            word = data[i] | (data[i + 1] << 8)
        total += word
        total = (total & 0xFFFF) + (total >> 16)
        i += 2

    if i < length:
        if i != checksum_offset and i != checksum_offset + 2:
            total += data[i]
            total = (total & 0xFFFF) + (total >> 16)

    # Fold carry once more
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + length) & 0xFFFFFFFF


def parse_pe(data: bytearray) -> dict:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("Missing MZ DOS header")

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 + 240 > len(data):
        raise ValueError(f"Invalid e_lfanew: 0x{e_lfanew:x}")

    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("Missing PE\\0\\0 signature")

    coff_off = e_lfanew + 4
    machine, num_sections, timestamp, _, _, opt_hdr_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )

    opt_off = coff_off + 20
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC:
        raise ValueError(f"Expected PE32+ (0x20B), got 0x{magic:x}")

    major_os, minor_os, major_img, minor_img, major_sub, minor_sub = struct.unpack_from(
        "<HHHHHH", data, opt_off + 40
    )
    size_of_image, size_of_headers, checksum, subsystem, dll_char = struct.unpack_from(
        "<IIIHH", data, opt_off + 56
    )
    checksum_offset = opt_off + 64
    num_rva_sizes = struct.unpack_from("<I", data, opt_off + 108)[0]

    sec_dir_rva = 0
    sec_dir_size = 0
    if num_rva_sizes > 4:
        # DataDirectory[4] = Security Directory (offset 112 + 4*8 = 144 in PE32+ OptionalHeader)
        sec_dir_rva, sec_dir_size = struct.unpack_from("<II", data, opt_off + 144)

    computed = compute_pe_checksum(data, checksum_offset)

    return {
        "e_lfanew": e_lfanew,
        "machine": machine,
        "num_sections": num_sections,
        "timestamp": timestamp,
        "characteristics": characteristics,
        "magic": magic,
        "os_ver": (major_os, minor_os),
        "img_ver": (major_img, minor_img),
        "subsys_ver": (major_sub, minor_sub),
        "size_of_image": size_of_image,
        "size_of_headers": size_of_headers,
        "checksum_offset": checksum_offset,
        "checksum": checksum,
        "computed_checksum": computed,
        "subsystem": subsystem,
        "dll_char": dll_char,
        "sec_dir_offset": sec_dir_rva,
        "sec_dir_size": sec_dir_size,
        "file_size": len(data),
    }


def format_dll_chars(val: int) -> str:
    names = [name for bit, name in DLL_CHAR_FLAGS if val & bit]
    return " | ".join(names) if names else "NONE"


def verify_file(path: str, require_signed: bool = False) -> bool:
    with open(path, "rb") as f:
        data = bytearray(f.read())

    info = parse_pe(data)
    ok = True
    errors = []

    if info["machine"] != IMAGE_FILE_MACHINE_AMD64:
        ok = False
        errors.append(f"Machine 0x{info['machine']:04x} != AMD64 (0x8664)")
    if info["subsystem"] != IMAGE_SUBSYSTEM_WINDOWS_GUI:
        ok = False
        errors.append(f"Subsystem {info['subsystem']} != WINDOWS_GUI (2)")
    if info["subsys_ver"] < (6, 1):
        ok = False
        errors.append(f"SubsystemVersion {info['subsys_ver']} < (6, 1)")

    required_dll_flags = 0x0020 | 0x0040 | 0x0100 | 0x8000
    if (info["dll_char"] & required_dll_flags) != required_dll_flags:
        ok = False
        errors.append(f"Missing expected DllCharacteristics flags in 0x{info['dll_char']:04x}")

    if info["checksum"] == 0:
        ok = False
        errors.append("CheckSum is 0")
    elif info["checksum"] != info["computed_checksum"]:
        ok = False
        errors.append(
            f"CheckSum mismatch: header=0x{info['checksum']:08x}, computed=0x{info['computed_checksum']:08x}"
        )

    if require_signed and info["sec_dir_size"] == 0:
        ok = False
        errors.append("Security Directory (Authenticode signature) is empty")

    print(f"=== {os.path.basename(path)} ({info['file_size']} bytes) ===")
    print(f"  Format          : PE32+ (0x{info['magic']:x}), Machine=0x{info['machine']:04x} (AMD64)")
    print(f"  Subsystem       : WINDOWS_GUI ({info['subsystem']}), Version={info['subsys_ver'][0]}.{info['subsys_ver'][1]}")
    print(f"  DllChar         : 0x{info['dll_char']:04x} ({format_dll_chars(info['dll_char'])})")
    print(f"  CheckSum        : 0x{info['checksum']:08x} (computed 0x{info['computed_checksum']:08x})")
    print(f"  SecurityDir     : offset=0x{info['sec_dir_offset']:x}, size={info['sec_dir_size']} bytes")
    if errors:
        for e in errors:
            print(f"  [ERROR] {e}")
    else:
        print("  [PASS] All PE32+ header checks passed")
    return ok


def fix_file(path: str) -> None:
    with open(path, "rb") as f:
        data = bytearray(f.read())

    info = parse_pe(data)
    if info["sec_dir_size"] != 0:
        raise RuntimeError(f"Refusing to modify CheckSum on already-signed binary: {path}")

    struct.pack_into("<I", data, info["checksum_offset"], info["computed_checksum"])
    with open(path, "wb") as f:
        f.write(data)
    print(f"[FIX] {path}: wrote CheckSum 0x{info['computed_checksum']:08x}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Inspect and repair Windows PE32+ CheckSum.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--fix", action="store_true", help="Compute and write PE CheckSum")
    group.add_argument("--verify", action="store_true", help="Verify PE32+ headers and CheckSum")
    parser.add_argument("--require-signed", action="store_true", help="Require non-empty Security Directory")
    parser.add_argument("files", nargs="+", help="PE files to inspect/fix")
    args = parser.parse_args()

    all_ok = True
    for path in args.files:
        if args.fix:
            fix_file(path)
        else:
            if not verify_file(path, require_signed=args.require_signed):
                all_ok = False
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
