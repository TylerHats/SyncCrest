#!/usr/bin/env python3
"""Verify that version metadata matches across headers, RC macros, and XML manifests."""

import os
import re
import sys


def read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def check_pattern(errors: list[str], path: str, label: str, pattern: str, expected_desc: str) -> None:
    text = read_text(path)
    if not re.search(pattern, text, flags=re.MULTILINE):
        errors.append(f"{path}: missing or mismatched {label} (expected {expected_desc})")


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <X.Y.Z>", file=sys.stderr)
        return 2

    ver = sys.argv[1].strip()
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", ver)
    if not m:
        print(f"Invalid version format '{ver}', expected MAJOR.MINOR.PATCH", file=sys.stderr)
        return 2

    maj, min_, pat = m.groups()
    ver4 = f"{ver}.0"
    comma4 = f"{maj},{min_},{pat},0"
    setup_name = f"SyncCrest-Setup-{ver}.exe"

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    app_info = os.path.join(root, "src", "common", "app_info.h")
    ver_rh = os.path.join(root, "src", "common", "version_common.rh")
    manifests = [
        os.path.join(root, "src", "app", "app.manifest"),
        os.path.join(root, "src", "service", "service.manifest"),
        os.path.join(root, "src", "installer", "installer.manifest"),
        os.path.join(root, "src", "uninstaller", "uninstall.manifest"),
    ]

    errors: list[str] = []

    check_pattern(errors, app_info, "APP_VERSION_STR", rf'APP_VERSION_STR\[\]\s*=\s*L"{re.escape(ver)}"\s*;', ver)
    check_pattern(errors, app_info, "APP_VERSION_FULL", rf'APP_VERSION_FULL\[\]\s*=\s*L"{re.escape(ver4)}"\s*;', ver4)
    check_pattern(errors, app_info, "APP_VERSION_MAJOR", rf'APP_VERSION_MAJOR\s*=\s*{maj}\s*;', maj)
    check_pattern(errors, app_info, "APP_VERSION_MINOR", rf'APP_VERSION_MINOR\s*=\s*{min_}\s*;', min_)
    check_pattern(errors, app_info, "APP_VERSION_PATCH", rf'APP_VERSION_PATCH\s*=\s*{pat}\s*;', pat)
    check_pattern(errors, app_info, "INSTALLER_EXE_NAME", rf'INSTALLER_EXE_NAME\[\]\s*=\s*L"{re.escape(setup_name)}"\s*;', setup_name)

    check_pattern(errors, ver_rh, "VER_FILEVERSION", rf'#define\s+VER_FILEVERSION\s+{re.escape(comma4)}\b', comma4)
    check_pattern(errors, ver_rh, "VER_FILEVERSION_STR", rf'#define\s+VER_FILEVERSION_STR\s+"{re.escape(ver4)}\\0"', f"{ver4}\\0")
    check_pattern(errors, ver_rh, "VER_PRODUCTVERSION", rf'#define\s+VER_PRODUCTVERSION\s+{re.escape(comma4)}\b', comma4)
    check_pattern(errors, ver_rh, "VER_PRODUCTVERSION_STR", rf'#define\s+VER_PRODUCTVERSION_STR\s+"{re.escape(ver)}\\0"', f"{ver}\\0")
    check_pattern(errors, ver_rh, "VER_SETUP_FILENAME_STR", rf'#define\s+VER_SETUP_FILENAME_STR\s+"{re.escape(setup_name)}\\0"', f"{setup_name}\\0")

    for mp in manifests:
        check_pattern(errors, mp, "assemblyIdentity version", rf'<assemblyIdentity\b[^>]*\bversion="{re.escape(ver4)}"', ver4)

    cargo_toml = os.path.join(root, "rust", "Cargo.toml")
    if os.path.isfile(cargo_toml):
        check_pattern(errors, cargo_toml, "workspace.package version", rf'^version\s*=\s*"{re.escape(ver)}"\s*$', ver)

    if errors:
        for e in errors:
            print(f"[VERSION ERROR] {e}", file=sys.stderr)
        return 1

    print(f"Version consistency check passed for {ver} ({ver4}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
