#!/usr/bin/env python3
"""PE32+ header audit, AV-hygiene checker, and Windows CheckSum computation/repair tool."""

import argparse
import os
import struct
import sys
import time

IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x020B
IMAGE_SUBSYSTEM_WINDOWS_GUI = 2
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000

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

PACKER_SECTION_NAMES = {".upx", "upx0", "upx1", "upx2", ".aspack", ".mpress", ".petite"}

ALLOWED_SYSTEM_DLLS = {
    "kernel32.dll",
    "user32.dll",
    "gdi32.dll",
    "gdiplus.dll",
    "advapi32.dll",
    "shell32.dll",
    "shlwapi.dll",
    "ole32.dll",
    "oleaut32.dll",
    "comctl32.dll",
    "comdlg32.dll",
    "ws2_32.dll",
    "iphlpapi.dll",
    "winhttp.dll",
    "dwmapi.dll",
    "uxtheme.dll",
    "crypt32.dll",
    "secur32.dll",
    "bcrypt.dll",
    "bcryptprimitives.dll",
    "cabinet.dll",
    "ntdll.dll",
    "msvcrt.dll",
    "ucrtbase.dll",
    "rpcrt4.dll",
    "netapi32.dll",
    "userenv.dll",
    "propsys.dll",
    "wtsapi32.dll",
    "powrprof.dll",
    "ncrypt.dll",
    "version.dll",
    "winmm.dll",
    "imm32.dll",
    "shcore.dll",
    "cfgmgr32.dll",
    "setupapi.dll",
    "credui.dll",
    "kernelbase.dll",
}

REQUIRED_VERSION_FIELDS = [
    "CompanyName",
    "FileDescription",
    "ProductName",
    "OriginalFilename",
]


def compute_pe_checksum(data: bytearray, checksum_offset: int) -> int:
    """Compute standard Microsoft CheckSumMappedFile 32-bit PE checksum."""
    total = 0
    length = len(data)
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

    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + length) & 0xFFFFFFFF


def rva_to_offset(sections: list[tuple[int, int, int, int, str, int]], rva: int) -> int:
    for va, vsize, rptr, rsize, _, _ in sections:
        span = max(vsize, rsize)
        if va <= rva < va + span:
            return rptr + (rva - va)
    raise ValueError(f"RVA 0x{rva:x} not mapped in any PE section")


def read_cstr(data: bytes | bytearray, off: int) -> str:
    end = data.find(b"\x00", off)
    if end == -1:
        return ""
    return bytes(data[off:end]).decode("ascii", errors="replace")


def parse_imports(data: bytearray, sections: list, import_rva: int, import_size: int) -> list[str]:
    if import_rva == 0 or import_size == 0:
        return []
    dlls = []
    try:
        off = rva_to_offset(sections, import_rva)
    except ValueError:
        return []
    while off + 20 <= len(data):
        oft, ts, fwd, name_rva, ft = struct.unpack_from("<IIIII", data, off)
        if oft == 0 and ts == 0 and fwd == 0 and name_rva == 0 and ft == 0:
            break
        try:
            name_off = rva_to_offset(sections, name_rva)
            name = read_cstr(data, name_off)
            if name:
                dlls.append(name)
        except ValueError:
            pass
        off += 20
    return dlls


def parse_resource_types(data: bytearray, sections: list, rsrc_rva: int) -> dict[int, bytes]:
    """Returns mapping of resource type ID -> raw bytes of first leaf (or concatenated for RT_VERSION)."""
    if rsrc_rva == 0:
        return {}
    try:
        rsrc_base = rva_to_offset(sections, rsrc_rva)
    except ValueError:
        return {}

    def read_dir(dir_off: int):
        if dir_off + 16 > len(data):
            return []
        _, _, _, _, num_named, num_ids = struct.unpack_from("<IIHHHH", data, dir_off)
        out = []
        ent = dir_off + 16
        for i in range(num_named + num_ids):
            if ent + i * 8 + 8 > len(data):
                break
            out.append(struct.unpack_from("<II", data, ent + i * 8))
        return out

    found: dict[int, bytes] = {}
    for type_id, type_off in read_dir(rsrc_base):
        if not (type_off & 0x80000000):
            continue
        id_dir = rsrc_base + (type_off & 0x7FFFFFFF)
        chunks = []
        for _res_id, lang_off in read_dir(id_dir):
            if not (lang_off & 0x80000000):
                continue
            lang_dir = rsrc_base + (lang_off & 0x7FFFFFFF)
            for _, de_off in read_dir(lang_dir):
                if de_off & 0x80000000:
                    continue
                abs_de = rsrc_base + de_off
                if abs_de + 16 > len(data):
                    continue
                d_rva, d_size, _, _ = struct.unpack_from("<IIII", data, abs_de)
                try:
                    raw_off = rva_to_offset(sections, d_rva)
                    chunks.append(bytes(data[raw_off:raw_off + d_size]))
                except ValueError:
                    pass
        if chunks:
            found[type_id] = b"".join(chunks)
    return found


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

    def data_dir(idx: int) -> tuple[int, int]:
        if num_rva_sizes > idx:
            return struct.unpack_from("<II", data, opt_off + 112 + idx * 8)
        return (0, 0)

    imp_rva, imp_size = data_dir(1)
    rsrc_rva, rsrc_size = data_dir(2)
    sec_dir_rva, sec_dir_size = data_dir(4)

    sec_off = opt_off + opt_hdr_size
    sections = []
    for i in range(num_sections):
        off = sec_off + i * 40
        raw_name = bytes(data[off:off + 8]).split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, va, rsize, rptr, _, _, _, _, schars = struct.unpack_from("<IIIIIIHHI", data, off + 8)
        sections.append((va, vsize, rptr, rsize, raw_name, schars))

    computed = compute_pe_checksum(data, checksum_offset)
    imports = parse_imports(data, sections, imp_rva, imp_size)
    res_types = parse_resource_types(data, sections, rsrc_rva)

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
        "sections": sections,
        "imports": imports,
        "res_types": res_types,
        "file_size": len(data),
    }


def format_dll_chars(val: int) -> str:
    names = [name for bit, name in DLL_CHAR_FLAGS if val & bit]
    return " | ".join(names) if names else "NONE"


def is_allowed_system_dll(dll_name: str) -> bool:
    low = dll_name.lower()
    if low in ALLOWED_SYSTEM_DLLS:
        return True
    if low.startswith("api-ms-win-") or low.startswith("ext-ms-win-"):
        return True
    return False


def verify_file(path: str, require_signed: bool = False) -> bool:
    with open(path, "rb") as f:
        data = bytearray(f.read())

    info = parse_pe(data)
    ok = True
    errors = []
    warnings = []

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

    now = int(time.time())
    if info["timestamp"] == 0:
        warnings.append("TimeDateStamp is 0 (reproducible build?)")
    elif info["timestamp"] < 1577836800 or info["timestamp"] > now + 86400:
        warnings.append(f"Unusual TimeDateStamp: {info['timestamp']}")

    # Section hygiene (AV false-positive triggers)
    for _, _, _, _, sname, schars in info["sections"]:
        if (schars & IMAGE_SCN_MEM_WRITE) and (schars & IMAGE_SCN_MEM_EXECUTE):
            ok = False
            errors.append(f"RWX section detected: {sname} (0x{schars:08x})")
        if sname.lower() in PACKER_SECTION_NAMES:
            ok = False
            errors.append(f"Packer-like section name detected: {sname}")

    # Resource hygiene: VERSIONINFO, MANIFEST, GROUP_ICON
    res = info["res_types"]
    if 16 not in res:
        ok = False
        errors.append("Missing RT_VERSION (16) resource")
    else:
        ver_blob = res[16]
        for field in REQUIRED_VERSION_FIELDS:
            if field.encode("utf-16le") not in ver_blob:
                ok = False
                errors.append(f"VERSIONINFO missing '{field}'")

    if 24 not in res:
        ok = False
        errors.append("Missing RT_MANIFEST (24) resource")
    if 14 not in res:
        ok = False
        errors.append("Missing RT_GROUP_ICON (14) resource")

    # Import hygiene: strictly Windows System32 DLLs, never static cldapi.dll
    for dll in info["imports"]:
        if dll.lower() == "cldapi.dll":
            ok = False
            errors.append("Static import of cldapi.dll detected (must be lazy-loaded)")
        elif not is_allowed_system_dll(dll):
            ok = False
            errors.append(f"Disallowed non-system DLL import: {dll}")

    # Host build path leak check
    for needle in (b"/home/", b"/Users/"):
        if needle in data:
            warnings.append(f"Host path string '{needle.decode()}' found inside binary")

    if require_signed and info["sec_dir_size"] == 0:
        ok = False
        errors.append("Security Directory (Authenticode signature) is empty")

    print(f"=== {os.path.basename(path)} ({info['file_size']} bytes) ===")
    print(f"  Format          : PE32+ (0x{info['magic']:x}), Machine=0x{info['machine']:04x} (AMD64)")
    print(f"  Subsystem       : WINDOWS_GUI ({info['subsystem']}), Version={info['subsys_ver'][0]}.{info['subsys_ver'][1]}")
    print(f"  DllChar         : 0x{info['dll_char']:04x} ({format_dll_chars(info['dll_char'])})")
    print(f"  CheckSum        : 0x{info['checksum']:08x} (computed 0x{info['computed_checksum']:08x})")
    print(f"  Resources       : types={sorted(res.keys())}")
    print(f"  Imports ({len(info['imports']):2d})    : {', '.join(info['imports'])}")
    print(f"  SecurityDir     : offset=0x{info['sec_dir_offset']:x}, size={info['sec_dir_size']} bytes")
    for w in warnings:
        print(f"  [WARN] {w}")
    if errors:
        for e in errors:
            print(f"  [ERROR] {e}")
    else:
        print("  [PASS] All PE32+ header & AV-hygiene checks passed")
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
    parser = argparse.ArgumentParser(description="Inspect and repair Windows PE32+ CheckSum & AV hygiene.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--fix", action="store_true", help="Compute and write PE CheckSum")
    group.add_argument("--verify", action="store_true", help="Verify PE32+ headers, resources, imports, and CheckSum")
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
