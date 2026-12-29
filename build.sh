#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

APP_VERSION="2.0.0"
SETUP_EXE="SyncCrest-Setup-${APP_VERSION}.exe"

BUILD_DIR="$ROOT_DIR/build"
DIST_DIR="$ROOT_DIR/dist"
mkdir -p "$BUILD_DIR" "$DIST_DIR"

CXX="x86_64-w64-mingw32-g++"
WINDRES="x86_64-w64-mingw32-windres"
OBJDUMP="x86_64-w64-mingw32-objdump"

SIGN_URL="${SIGN_URL:-}"
EXPECTED_SIGNER="${SIGN_EXPECTED_SUBJECT:-}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --sign-url)
      SIGN_URL="${2:-}"
      shift 2
      ;;
    --expected-signer)
      EXPECTED_SIGNER="${2:-}"
      shift 2
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

DO_SIGN=0
if [[ -n "$SIGN_URL" && "${SKIP_SIGN:-0}" != "1" ]]; then
  DO_SIGN=1
fi

COMMON_CXXFLAGS=(
  -std=c++17 -O2 -s -Wall -Wextra -Werror
  -municode -DUNICODE -D_UNICODE
  -D_WIN32_WINNT=0x0A00 -DWINVER=0x0A00
)

COMMON_LDFLAGS=(
  -mwindows -municode
  -static -static-libgcc -static-libstdc++
  -Wl,--nxcompat
  -Wl,--dynamicbase
  -Wl,--high-entropy-va
  -Wl,--tsaware
  -Wl,--major-subsystem-version,6
  -Wl,--minor-subsystem-version,1
  -Wl,--major-os-version,6
  -Wl,--minor-os-version,1
)

echo "=== [1/7] Checking version consistency & running host C++ logic unit tests ==="
python3 scripts/check_versions.py "$APP_VERSION"
g++ -std=c++17 -O2 -Wall -Wextra -Werror tests/test_logic.cpp -o "$BUILD_DIR/test_logic"
"$BUILD_DIR/test_logic"

echo "=== [2/7] Generating SyncCrest logo (assets/logo.png) and icon (assets/app.ico) ==="
python3 scripts/generate_icon.py

echo "=== [3/7] Compiling resources for App, Service, and Uninstaller ==="
"$WINDRES" -I "$ROOT_DIR/src/app" -I "$ROOT_DIR/src/common" \
  "$ROOT_DIR/src/app/app.rc" -O coff -o "$BUILD_DIR/app_res.o"
"$WINDRES" -I "$ROOT_DIR/src/service" -I "$ROOT_DIR/src/common" \
  "$ROOT_DIR/src/service/service.rc" -O coff -o "$BUILD_DIR/service_res.o"
"$WINDRES" -I "$ROOT_DIR/src/uninstaller" -I "$ROOT_DIR/src/common" \
  "$ROOT_DIR/src/uninstaller/uninstall.rc" -O coff -o "$BUILD_DIR/uninstall_res.o"

echo "=== [4/7] Building SyncCrest.exe, SyncCrestSvc.exe, and Uninstall.exe ==="
"$CXX" "${COMMON_CXXFLAGS[@]}" \
  src/app/main.cpp \
  src/app/settings.cpp \
  src/app/sync_monitor.cpp \
  src/app/renderer.cpp \
  src/app/settings_dialog.cpp \
  src/app/admin_settings_dialog.cpp \
  src/app/details_dialog.cpp \
  src/app/activity_dialog.cpp \
  src/app/update_checker.cpp \
  src/common/turnbuckle_client.cpp \
  src/common/rollback_manager.cpp \
  src/common/tls_schannel.cpp \
  src/server/server_config.cpp \
  src/server/server_gui.cpp \
  src/enhanced/cfapi_provider.cpp \
  src/enhanced/sync_client.cpp \
  src/enhanced/enhanced_monitor.cpp \
  src/enhanced/setup_wizard.cpp \
  "$BUILD_DIR/app_res.o" \
  "${COMMON_LDFLAGS[@]}" \
  -lgdiplus -lole32 -loleaut32 -lwbemuuid -luuid -lcomctl32 -lcomdlg32 -lshlwapi -lshell32 -ladvapi32 -luser32 -lgdi32 -lws2_32 -liphlpapi -lwinhttp -ldwmapi -luxtheme -lcrypt32 -lsecur32 -lbcrypt \
  -o "$DIST_DIR/SyncCrest.exe"

"$CXX" "${COMMON_CXXFLAGS[@]}" \
  src/service/service_main.cpp \
  src/app/settings.cpp \
  src/common/turnbuckle_client.cpp \
  src/common/rollback_manager.cpp \
  src/common/tls_schannel.cpp \
  src/server/server_config.cpp \
  src/server/server_indexer.cpp \
  src/server/sync_server.cpp \
  "$BUILD_DIR/service_res.o" \
  "${COMMON_LDFLAGS[@]}" \
  -lole32 -luuid -lshell32 -ladvapi32 -luser32 -lcrypt32 -lws2_32 -lsecur32 -lbcrypt \
  -o "$DIST_DIR/SyncCrestSvc.exe"

"$CXX" "${COMMON_CXXFLAGS[@]}" \
  src/uninstaller/uninstall_main.cpp \
  src/common/rollback_manager.cpp \
  "$BUILD_DIR/uninstall_res.o" \
  "${COMMON_LDFLAGS[@]}" \
  -lole32 -luuid -lcomctl32 -lshlwapi -lshell32 -ladvapi32 -luser32 -lgdi32 -ldwmapi -luxtheme \
  -o "$DIST_DIR/Uninstall.exe"

echo "=== [5/7] Computing PE32+ CheckSums (and signing if SIGN_URL set) ==="
python3 scripts/fix_pe_checksum.py --fix \
  "$DIST_DIR/SyncCrest.exe" \
  "$DIST_DIR/SyncCrestSvc.exe" \
  "$DIST_DIR/Uninstall.exe"

if [[ "$DO_SIGN" -eq 1 ]]; then
  SIGN_ARGS=(--url "$SIGN_URL")
  if [[ -n "$EXPECTED_SIGNER" ]]; then
    SIGN_ARGS+=(--expected-signer "$EXPECTED_SIGNER")
  fi
  python3 scripts/sign_pe.py "${SIGN_ARGS[@]}" \
    "$DIST_DIR/SyncCrest.exe" \
    "$DIST_DIR/SyncCrestSvc.exe" \
    "$DIST_DIR/Uninstall.exe"
else
  echo "[INFO] Unsigned build (set SIGN_URL or pass --sign-url to Authenticode-sign)."
fi

echo "=== [6/7] Building self-contained ${SETUP_EXE} (MSZIP CAB payload) ==="
python3 scripts/make_cab.py "$BUILD_DIR/payload.cab" \
  "$DIST_DIR/SyncCrest.exe" \
  "$DIST_DIR/SyncCrestSvc.exe" \
  "$DIST_DIR/Uninstall.exe"

"$WINDRES" -I "$ROOT_DIR/src/installer" -I "$ROOT_DIR/src/common" \
  "-DVER_SETUP_FILENAME_STR=\\\"${SETUP_EXE}\\\"" \
  "$ROOT_DIR/src/installer/installer.rc" -O coff -o "$BUILD_DIR/installer_res.o"

"$CXX" "${COMMON_CXXFLAGS[@]}" \
  src/installer/installer_main.cpp \
  "$BUILD_DIR/installer_res.o" \
  "${COMMON_LDFLAGS[@]}" \
  -lgdiplus -lole32 -loleaut32 -luuid -lcomctl32 -lshlwapi -lshell32 -ladvapi32 -luser32 -lgdi32 -ldwmapi -luxtheme -lcabinet -lcrypt32 \
  -o "$DIST_DIR/$SETUP_EXE"

python3 scripts/fix_pe_checksum.py --fix "$DIST_DIR/$SETUP_EXE"

if [[ "$DO_SIGN" -eq 1 ]]; then
  SIGN_ARGS=(--url "$SIGN_URL")
  if [[ -n "$EXPECTED_SIGNER" ]]; then
    SIGN_ARGS+=(--expected-signer "$EXPECTED_SIGNER")
  fi
  python3 scripts/sign_pe.py "${SIGN_ARGS[@]}" \
    "$DIST_DIR/$SETUP_EXE"
fi

echo "=== [7/7] Verifying PE headers, DLL imports, embedded payloads, and signatures ==="
if [[ "$DO_SIGN" -eq 1 ]]; then
  python3 scripts/fix_pe_checksum.py --verify --require-signed \
    "$DIST_DIR/SyncCrest.exe" \
    "$DIST_DIR/SyncCrestSvc.exe" \
    "$DIST_DIR/Uninstall.exe" \
    "$DIST_DIR/$SETUP_EXE"
else
  python3 scripts/fix_pe_checksum.py --verify \
    "$DIST_DIR/SyncCrest.exe" \
    "$DIST_DIR/SyncCrestSvc.exe" \
    "$DIST_DIR/Uninstall.exe" \
    "$DIST_DIR/$SETUP_EXE"
fi

python3 scripts/verify_payloads.py \
  "$DIST_DIR/$SETUP_EXE" \
  "$DIST_DIR/SyncCrest.exe" \
  "$DIST_DIR/SyncCrestSvc.exe" \
  "$DIST_DIR/Uninstall.exe"

if [[ "$DO_SIGN" -eq 1 ]]; then
  for exe in \
    "$DIST_DIR/SyncCrest.exe" \
    "$DIST_DIR/SyncCrestSvc.exe" \
    "$DIST_DIR/Uninstall.exe" \
    "$DIST_DIR/$SETUP_EXE"; do
    echo "--- Authenticode verify: $(basename "$exe") ---"
    osslsigncode verify -in "$exe" || true
  done
fi

for exe in \
  "$DIST_DIR/SyncCrest.exe" \
  "$DIST_DIR/SyncCrestSvc.exe" \
  "$DIST_DIR/Uninstall.exe" \
  "$DIST_DIR/$SETUP_EXE"; do
  echo "--- DLL imports for $(basename "$exe") ---"
  "$OBJDUMP" -p "$exe" | grep "DLL Name:"
done

ls -lh "$DIST_DIR"
echo "BUILD AND VERIFICATION SUCCEEDED!"
