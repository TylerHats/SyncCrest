#!/usr/bin/env python3
"""Verify that the MSZIP CAB RCDATA payload inside the installer PE matches the signed EXEs."""

import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile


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
    if len(sys.argv) < 4:
        print(f"Usage: {sys.argv[0]} <installer.exe> <payload1.exe> <payload2.exe> [...]")
        return 2

    installer_exe = sys.argv[1]
    expected_exes = sys.argv[2:]
    cabextract = shutil.which("cabextract")
    if not cabextract:
        print("[ERROR] cabextract is required to verify embedded CAB payload.", file=sys.stderr)
        return 1

    rcdata = extract_pe_rcdata(installer_exe)
    if 201 not in rcdata:
        print(f"[ERROR] Missing RCDATA ID 201 (payload CAB) in {installer_exe}")
        return 1
    if 202 in rcdata:
        print(f"[ERROR] Unexpected raw RCDATA ID 202 present in {installer_exe}")
        return 1

    cab_bytes = rcdata[201]
    if not cab_bytes.startswith(b"MSCF"):
        print(f"[ERROR] RCDATA ID 201 does not start with MSCF CAB signature (got {cab_bytes[:4]!r})")
        return 1

    print(f"[OK] RCDATA 201 is MSZIP CAB ({len(cab_bytes)} bytes, header=MSCF)")

    with tempfile.TemporaryDirectory(prefix="synccrest_verify_") as tmpdir:
        cab_path = os.path.join(tmpdir, "payload.cab")
        out_dir = os.path.join(tmpdir, "out")
        os.makedirs(out_dir, exist_ok=True)
        with open(cab_path, "wb") as f:
            f.write(cab_bytes)

        proc = subprocess.run([cabextract, "-q", "-d", out_dir, cab_path], capture_output=True, text=True)
        if proc.returncode != 0:
            print(f"[ERROR] cabextract failed: {proc.stdout} {proc.stderr}")
            return 1

        for expected_path in expected_exes:
            base = os.path.basename(expected_path)
            ext_path = os.path.join(out_dir, base)
            if not os.path.isfile(ext_path):
                print(f"[ERROR] CAB missing expected file: {base}")
                return 1
            with open(expected_path, "rb") as f1, open(ext_path, "rb") as f2:
                h_exp = sha256_bytes(f1.read())
                h_ext = sha256_bytes(f2.read())
            if h_exp != h_ext:
                print(f"[ERROR] Extracted {base} SHA-256 mismatch!")
                return 1
            print(f"[OK] CAB entry {base} ({os.path.getsize(expected_path)} bytes) SHA-256={h_exp}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
