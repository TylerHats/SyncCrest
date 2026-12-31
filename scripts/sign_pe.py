#!/usr/bin/env python3
"""Optional Authenticode signing helper using a remote osslsigncode/signing HTTP endpoint."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
import zipfile


def run_checked(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def sign_file(exe_path: str, base_url: str, expected_signer: str = "") -> None:
    exe_path = os.path.abspath(exe_path)
    if not os.path.isfile(exe_path):
        raise FileNotFoundError(f"File not found: {exe_path}")

    base_url = base_url.rstrip("/")
    batch_id = str(uuid.uuid4())
    basename = os.path.basename(exe_path)

    print(f"[SIGN] Uploading {basename} (batch_id={batch_id}) to {base_url}/sign ...")
    upload_res = run_checked([
        "curl", "-sS", "--fail-with-body", "--max-time", "120",
        "-F", f"file=@{exe_path}",
        "-F", f"batch_id={batch_id}",
        f"{base_url}/sign",
    ])

    try:
        payload = json.loads(upload_res.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Signing server returned non-JSON response: {upload_res.stdout}") from exc

    if payload.get("status") != "Success":
        raise RuntimeError(f"Signing failed for {basename}: {payload}")

    with tempfile.TemporaryDirectory(prefix="synccrest_sign_") as tmpdir:
        zip_path = os.path.join(tmpdir, "signed.zip")
        print(f"[SIGN] Downloading signed archive from {base_url}/download/{batch_id} ...")
        subprocess.run(
            ["curl", "-sS", "--fail", "--max-time", "120", "-o", zip_path, f"{base_url}/download/{batch_id}"],
            check=True,
        )

        with zipfile.ZipFile(zip_path, "r") as zf:
            members = zf.namelist()
            if not members:
                raise RuntimeError("Downloaded ZIP archive is empty")
            target_member = None
            for m in members:
                if os.path.basename(m).lower() == basename.lower():
                    target_member = m
                    break
            if target_member is None:
                if len(members) == 1:
                    target_member = members[0]
                else:
                    raise RuntimeError(f"Expected {basename} in ZIP, found {members}")

            _, ext = os.path.splitext(target_member)
            if not ext:
                _, ext = os.path.splitext(basename)
            extracted_path = os.path.join(tmpdir, f"signed_bin{ext}")
            with zf.open(target_member, "r") as src, open(extracted_path, "wb") as dst:
                shutil.copyfileobj(src, dst)

        verify_proc = subprocess.run(
            ["osslsigncode", "verify", "-in", extracted_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        print(verify_proc.stdout.strip())

        if "Number of signers:" not in verify_proc.stdout and "Signature verification:" not in verify_proc.stdout:
            raise RuntimeError(f"Unexpected osslsigncode output for {basename}")
        if expected_signer and expected_signer not in verify_proc.stdout:
            raise RuntimeError(f"Signed file {basename} does not match expected signer {expected_signer!r}")

        if "Failed" in verify_proc.stdout and "unable to get local issuer" not in verify_proc.stdout and "self-signed" not in verify_proc.stdout:
            raise RuntimeError(f"Authenticode verification failed for {basename}")

        tmp_dest = exe_path + ".signed.tmp"
        shutil.copyfile(extracted_path, tmp_dest)
        os.replace(tmp_dest, exe_path)
        print(f"[SIGN] Replaced {exe_path} with signed binary ({os.path.getsize(exe_path)} bytes).")


def main() -> int:
    parser = argparse.ArgumentParser(description="Sign PE executable(s) via remote signing HTTP API.")
    parser.add_argument("--url", default=os.environ.get("SIGN_URL", ""), help="Base URL of signing API (or set SIGN_URL)")
    parser.add_argument(
        "--expected-signer",
        default=os.environ.get("SIGN_EXPECTED_SUBJECT", ""),
        help="Optional substring expected in verified signer output",
    )
    parser.add_argument("files", nargs="+", help="Executable path(s) to sign in-place")
    args = parser.parse_args()

    if not args.url:
        print("Error: signing URL required via --url or SIGN_URL environment variable.", file=sys.stderr)
        return 2

    for f in args.files:
        sign_file(f, args.url, args.expected_signer)
    return 0


if __name__ == "__main__":
    sys.exit(main())
