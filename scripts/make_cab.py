#!/usr/bin/env python3
"""Create a single-folder MSZIP Microsoft Cabinet (.cab) archive without external tools."""

import os
import shutil
import struct
import subprocess
import sys
import time
import zlib


CHUNK_SIZE = 32768
MAX_MSZIP_BLOCK = 32780


def cab_csum(data: bytes, seed: int = 0) -> int:
    """Compute MS-CAB CFDATA checksum per [MS-CAB] 2.2.4."""
    csum = seed & 0xFFFFFFFF
    n = len(data)
    full = (n // 4) * 4
    for i in range(0, full, 4):
        ul = struct.unpack_from("<I", data, i)[0]
        csum ^= ul
    rem = n - full
    ul = 0
    if rem == 3:
        ul = (data[full] << 16) | (data[full + 1] << 8) | data[full + 2]
    elif rem == 2:
        ul = (data[full] << 8) | data[full + 1]
    elif rem == 1:
        ul = data[full]
    csum ^= ul
    return csum & 0xFFFFFFFF


def dos_date_time(mtime: float) -> tuple[int, int]:
    tm = time.localtime(mtime)
    year = max(1980, min(2107, tm.tm_year))
    dos_date = ((year - 1980) << 9) | (tm.tm_mon << 5) | tm.tm_mday
    dos_time = (tm.tm_hour << 11) | (tm.tm_min << 5) | (tm.tm_sec // 2)
    return dos_date, dos_time


def compress_mszip_chunk(chunk: bytes) -> bytes:
    comp = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-15)
    deflated = comp.compress(chunk) + comp.flush(zlib.Z_FINISH)
    block = b"CK" + deflated
    if len(block) > MAX_MSZIP_BLOCK:
        n = len(chunk)
        block = b"CK\x01" + struct.pack("<HH", n, n ^ 0xFFFF) + chunk
    return block


def build_cab(out_path: str, file_paths: list[str]) -> None:
    if not file_paths:
        raise ValueError("At least one input file is required")

    files_meta = []
    stream_parts = []
    uoff = 0

    for path in file_paths:
        base = os.path.basename(path)
        name_bytes = base.encode("ascii")
        if b"\x00" in name_bytes or b"/" in name_bytes or b"\\" in name_bytes:
            raise ValueError(f"Invalid CAB entry name: {base}")
        with open(path, "rb") as f:
            payload = f.read()
        st = os.stat(path)
        d_date, d_time = dos_date_time(st.st_mtime)
        files_meta.append((len(payload), uoff, d_date, d_time, name_bytes))
        stream_parts.append(payload)
        uoff += len(payload)

    if uoff >= 0x7FFF0000:
        raise ValueError("Cabinet uncompressed payload exceeds CAB size limit")

    full_stream = b"".join(stream_parts)
    cfdata_blocks = []
    for pos in range(0, len(full_stream), CHUNK_SIZE):
        chunk = full_stream[pos:pos + CHUNK_SIZE]
        ab = compress_mszip_chunk(chunk)
        hdr_tail = struct.pack("<HH", len(ab), len(chunk))
        csum = cab_csum(hdr_tail, cab_csum(ab, 0))
        cfdata_blocks.append(struct.pack("<IHH", csum, len(ab), len(chunk)) + ab)

    # CFFILE entries immediately follow CFHEADER (36) + CFFOLDER (8) = offset 44
    coff_files = 44
    cffile_bytes_list = []
    for cb_file, off_start, d_date, d_time, name_bytes in files_meta:
        # _A_ARCH = 0x20
        entry = struct.pack("<IIHHHH", cb_file, off_start, 0, d_date, d_time, 0x20) + name_bytes + b"\x00"
        cffile_bytes_list.append(entry)

    cffile_blob = b"".join(cffile_bytes_list)
    coff_cab_start = coff_files + len(cffile_blob)
    cfdata_blob = b"".join(cfdata_blocks)
    cb_cabinet = coff_cab_start + len(cfdata_blob)

    cfheader = struct.pack(
        "<4sIIIIIBBHHHHH",
        b"MSCF",
        0,                  # reserved1
        cb_cabinet,
        0,                  # reserved2
        coff_files,
        0,                  # reserved3
        3,                  # versionMinor
        1,                  # versionMajor
        1,                  # cFolders
        len(files_meta),    # cFiles
        0,                  # flags
        0x5343,             # setID ("SC")
        0,                  # iCabinet
    )
    cffolder = struct.pack("<IHH", coff_cab_start, len(cfdata_blocks), 1)  # typeCompress = 1 (MSZIP)

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "wb") as out:
        out.write(cfheader)
        out.write(cffolder)
        out.write(cffile_blob)
        out.write(cfdata_blob)

    cabextract = shutil.which("cabextract")
    if cabextract:
        res = subprocess.run([cabextract, "-t", out_path], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"cabextract verification failed:\n{res.stdout}\n{res.stderr}")


def main() -> int:
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} <output.cab> <file1> [<file2> ...]", file=sys.stderr)
        return 2

    out_cab = sys.argv[1]
    inputs = sys.argv[2:]
    build_cab(out_cab, inputs)
    cab_size = os.path.getsize(out_cab)
    print(f"[CAB] Built MSZIP {out_cab} ({cab_size} bytes from {len(inputs)} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
