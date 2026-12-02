#!/usr/bin/env python3
"""Verify that RCDATA payloads inside the installer PE match the signed standalone EXEs."""

import hashlib
import os
import struct
import sys


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def extract_pe_rcdata(pe_path: str) -> dict[int, bytes]:
    with open(pe_path, "rb") as f:
        data = f.read()

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    coff_off = e_lfanew + 4
    _, num_sections, _, _, _, opt_hdr_size, _ = struct.unpack_from("<HHIIIHH", data, coff_off)
    opt_off = coff_off + 20
    # DataDirectory[2] = Resource Directory (offset 112 + 2*8 = 128 in PE32+)
    rsrc_rva, _ = struct.unpack_from("<II", data, opt_off + 128)
    sec_off = opt_off + opt_hdr_size

    sections = []
    for i in range(num_sections):
        off = sec_off + i * 40
        vsize, va, rsize, rptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append((va, vsize, rptr, rsize))

    def rva_to_off(rva: int) -> int:
        for va, vsize, rptr, rsize in sections:
            span = max(vsize, rsize)
            if va <= rva < va + span:
                return rptr + (rva - va)
        raise ValueError(f"RVA 0x{rva:x} not in any section")

    rsrc_base = rva_to_off(rsrc_rva)

    def read_dir(dir_off: int):
        _, _, _, _, num_named, num_ids = struct.unpack_from("<IIHHHH", data, dir_off)
        entries = []
        ent_off = dir_off + 16
        for i in range(num_named + num_ids):
            name_or_id, offset_to_data = struct.unpack_from("<II", data, ent_off + i * 8)
            entries.append((name_or_id, offset_to_data))
        return entries

    rcdata_map: dict[int, bytes] = {}
    for type_id, type_off in read_dir(rsrc_base):
        if type_id == 10 and (type_off & 0x80000000):  # RT_RCDATA
            id_dir = rsrc_base + (type_off & 0x7FFFFFFF)
            for res_id, lang_off in read_dir(id_dir):
                if lang_off & 0x80000000:
                    lang_dir = rsrc_base + (lang_off & 0x7FFFFFFF)
                    for _, data_entry_off in read_dir(lang_dir):
                        if not (data_entry_off & 0x80000000):
                            de_off = rsrc_base + data_entry_off
                            data_rva, data_size, _, _ = struct.unpack_from("<IIII", data, de_off)
                            raw_off = rva_to_off(data_rva)
                            rcdata_map[res_id] = data[raw_off:raw_off + data_size]
    return rcdata_map


def main() -> int:
    if len(sys.argv) != 4:
        print(f"Usage: {sys.argv[0]} <installer.exe> <app.exe> <uninstall.exe>")
        return 2

    installer_exe, app_exe, uninst_exe = sys.argv[1:4]
    rcdata = extract_pe_rcdata(installer_exe)

    expected = {
        201: app_exe,
        202: uninst_exe,
    }
    for rid, path in expected.items():
        if rid not in rcdata:
            print(f"[ERROR] Missing RCDATA ID {rid} in {installer_exe}")
            return 1
        with open(path, "rb") as f:
            file_bytes = f.read()
        h_emb = sha256_bytes(rcdata[rid])
        h_file = sha256_bytes(file_bytes)
        if h_emb != h_file:
            print(f"[ERROR] Payload mismatch for ID {rid} ({os.path.basename(path)})")
            return 1
        print(f"[OK] RCDATA {rid} ({os.path.basename(path)}, {len(file_bytes)} bytes) SHA-256={h_file}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
