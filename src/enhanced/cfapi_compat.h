#pragma once

// Minimal Windows 10 1709+ / Windows 11 Cloud Files API (cldapi.dll) ABI definitions
// for MinGW-w64 cross-compilation, loaded dynamically via LOAD_LIBRARY_SEARCH_SYSTEM32.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdint>
#include <string>

#include "../common/csc_helper.h"

namespace synccrest::enhanced {

enum CF_HYDRATION_POLICY_PRIMARY : USHORT {
    CF_HYDRATION_POLICY_PARTIAL = 0,
    CF_HYDRATION_POLICY_PROGRESSIVE = 1,
    CF_HYDRATION_POLICY_FULL = 2,
    CF_HYDRATION_POLICY_ALWAYS_FULL = 3
};

enum CF_HYDRATION_POLICY_MODIFIER : USHORT {
    CF_HYDRATION_MODIFIER_NONE = 0x0000,
    CF_HYDRATION_MODIFIER_VALIDATION_REQUIRED = 0x0001,
    CF_HYDRATION_MODIFIER_STREAMING_ALLOWED = 0x0002,
    CF_HYDRATION_MODIFIER_AUTO_DEHYDRATION_ALLOWED = 0x0004
};

enum CF_POPULATION_POLICY_PRIMARY : USHORT {
    CF_POPULATION_POLICY_PARTIAL = 0,
    CF_POPULATION_POLICY_FULL = 2,
    CF_POPULATION_POLICY_ALWAYS_FULL = 3
};

enum CF_INSYNC_POLICY : ULONG {
    CF_INSYNC_POLICY_NONE = 0x00000000,
    CF_INSYNC_POLICY_TRACK_FILE_CREATION_TIME = 0x00000001,
    CF_INSYNC_POLICY_TRACK_FILE_READONLY_ATTRIBUTE = 0x00000002,
    CF_INSYNC_POLICY_TRACK_FILE_HIDDEN_ATTRIBUTE = 0x00000004,
    CF_INSYNC_POLICY_TRACK_FILE_SYSTEM_ATTRIBUTE = 0x00000008,
    CF_INSYNC_POLICY_TRACK_DIRECTORY_CREATION_TIME = 0x00000010,
    CF_INSYNC_POLICY_TRACK_FILE_LAST_WRITE_TIME = 0x00000100,
    CF_INSYNC_POLICY_PRESERVE_INSYNC_FOR_SYNC_ENGINE = 0x80000000
};

enum CF_HARDLINK_POLICY : ULONG {
    CF_HARDLINK_POLICY_NONE = 0x00000000,
    CF_HARDLINK_POLICY_ALLOWED = 0x00000001
};

enum CF_PIN_STATE : int {
    CF_PIN_STATE_UNSPECIFIED = 0,
    CF_PIN_STATE_PINNED = 1,
    CF_PIN_STATE_UNPINNED = 2,
    CF_PIN_STATE_EXCLUDED = 3,
    CF_PIN_STATE_INHERIT = 4
};

enum CF_SET_PIN_FLAGS : ULONG {
    CF_SET_PIN_FLAG_NONE = 0x00000000,
    CF_SET_PIN_FLAG_RECURSE = 0x00000001,
    CF_SET_PIN_FLAG_RECURSE_ONLY = 0x00000002,
    CF_SET_PIN_FLAG_RECURSE_STOP_ON_ERROR = 0x00000004
};

enum CF_IN_SYNC_STATE : int {
    CF_IN_SYNC_STATE_NOT_IN_SYNC = 0,
    CF_IN_SYNC_STATE_IN_SYNC = 1
};

enum CF_SET_IN_SYNC_FLAGS : ULONG {
    CF_SET_IN_SYNC_FLAG_NONE = 0x00000000
};

enum CF_PLACEHOLDER_CREATE_FLAGS : ULONG {
    CF_PLACEHOLDER_CREATE_FLAG_NONE = 0x00000000,
    CF_PLACEHOLDER_CREATE_FLAG_DISABLE_ON_DEMAND_POPULATION = 0x00000001,
    CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC = 0x00000002,
    CF_PLACEHOLDER_CREATE_FLAG_SUPERSEDE = 0x00000004
};

struct CF_HYDRATION_POLICY {
    CF_HYDRATION_POLICY_PRIMARY Primary;
    CF_HYDRATION_POLICY_MODIFIER Modifier;
};

struct CF_POPULATION_POLICY {
    CF_POPULATION_POLICY_PRIMARY Primary;
    USHORT Modifier;
};

struct CF_PLACEHOLDER_MANAGEMENT_POLICY_COMPAT {
    ULONG Value;
};

struct CF_SYNC_POLICIES {
    ULONG StructSize;
    CF_HYDRATION_POLICY Hydration;
    CF_POPULATION_POLICY Population;
    CF_INSYNC_POLICY InSync;
    CF_HARDLINK_POLICY HardLink;
    CF_PLACEHOLDER_MANAGEMENT_POLICY_COMPAT PlaceholderManagement;
};

struct CF_SYNC_REGISTRATION {
    ULONG StructSize;
    LPCWSTR ProviderName;
    LPCWSTR ProviderVersion;
    LPCVOID SyncRootIdentity;
    DWORD SyncRootIdentityLength;
    LPCVOID FileIdentity;
    DWORD FileIdentityLength;
    GUID ProviderId;
};

struct CF_FS_METADATA {
    FILE_BASIC_INFO BasicInfo;
    LARGE_INTEGER FileSize;
};

struct CF_PLACEHOLDER_CREATE_INFO {
    LPCWSTR RelativeFileName;
    CF_FS_METADATA FsMetadata;
    LPCVOID FileIdentity;
    DWORD FileIdentityLength;
    CF_PLACEHOLDER_CREATE_FLAGS Flags;
    HRESULT Result;
    LONGLONG CreateUsn;
};

using CF_CONNECTION_KEY = LONGLONG;
using CF_TRANSFER_KEY = LARGE_INTEGER;
using CF_REQUEST_KEY = LARGE_INTEGER;

enum CF_OPERATION_TYPE : int {
    CF_OPERATION_TYPE_TRANSFER_DATA = 0
};

enum CF_OPERATION_TRANSFER_DATA_FLAGS : ULONG {
    CF_OPERATION_TRANSFER_DATA_FLAG_NONE = 0x00000000
};

struct CF_OPERATION_INFO {
    ULONG StructSize;
    CF_OPERATION_TYPE Type;
    CF_CONNECTION_KEY ConnectionKey;
    CF_TRANSFER_KEY TransferKey;
    LPCVOID CorrelationVector;
    LPVOID SyncStatus;
    CF_REQUEST_KEY RequestKey;
};

struct CF_OPERATION_PARAMETERS {
    ULONG ParamSize;
    struct {
        CF_OPERATION_TRANSFER_DATA_FLAGS Flags;
        LONG CompletionStatus;  // NTSTATUS: 0 = STATUS_SUCCESS, 0xC0000001 = STATUS_UNSUCCESSFUL
        LPCVOID Buffer;
        LARGE_INTEGER Offset;
        LARGE_INTEGER Length;
    } TransferData;
};

enum CF_CALLBACK_TYPE : UINT32 {
    CF_CALLBACK_TYPE_FETCH_DATA = 0,
    CF_CALLBACK_TYPE_NONE = 0xFFFFFFFF
};

enum CF_CONNECT_FLAGS : ULONG {
    CF_CONNECT_FLAG_NONE = 0x00000000,
    CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO = 0x00000002,
    CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH = 0x00000004
};

struct CF_CALLBACK_INFO {
    DWORD StructSize;
    CF_CONNECTION_KEY ConnectionKey;
    LPVOID CallbackContext;
    LPCWSTR VolumeGuidName;
    LPCWSTR VolumeDosName;
    DWORD VolumeSerialNumber;
    LARGE_INTEGER SyncRootFileId;
    LPCVOID SyncRootIdentity;
    DWORD SyncRootIdentityLength;
    LARGE_INTEGER FileId;
    LARGE_INTEGER FileSize;
    LPCVOID FileIdentity;
    DWORD FileIdentityLength;
    LPCWSTR NormalizedPath;
    CF_TRANSFER_KEY TransferKey;
    UCHAR PriorityHint;
    LPVOID CorrelationVector;
    LPVOID ProcessInfo;
    LARGE_INTEGER RequestKey;
};

struct CF_CALLBACK_PARAMETERS {
    ULONG ParamSize;
    struct {
        ULONG Flags;
        LARGE_INTEGER RequiredFileOffset;
        LARGE_INTEGER RequiredLength;
        LARGE_INTEGER OptionalFileOffset;
        LARGE_INTEGER OptionalLength;
        LARGE_INTEGER LastDehydrationTime;
        ULONG LastDehydrationReason;
    } FetchData;
};

using CF_CALLBACK = void(CALLBACK *)(const CF_CALLBACK_INFO *, const CF_CALLBACK_PARAMETERS *);

struct CF_CALLBACK_REGISTRATION {
    CF_CALLBACK_TYPE Type;
    CF_CALLBACK Callback;
};

constexpr CF_CALLBACK_REGISTRATION CF_CALLBACK_REGISTRATION_END = {CF_CALLBACK_TYPE_NONE, nullptr};

struct CfApiLoader {
    HMODULE mod = nullptr;
    HRESULT(WINAPI *pCfRegisterSyncRoot)(LPCWSTR, const CF_SYNC_REGISTRATION *, const CF_SYNC_POLICIES *, ULONG) = nullptr;
    HRESULT(WINAPI *pCfUnregisterSyncRoot)(LPCWSTR) = nullptr;
    HRESULT(WINAPI *pCfConnectSyncRoot)(LPCWSTR, const CF_CALLBACK_REGISTRATION *, LPCVOID, CF_CONNECT_FLAGS, CF_CONNECTION_KEY *) = nullptr;
    HRESULT(WINAPI *pCfDisconnectSyncRoot)(CF_CONNECTION_KEY) = nullptr;
    HRESULT(WINAPI *pCfCreatePlaceholders)(LPCWSTR, CF_PLACEHOLDER_CREATE_INFO *, DWORD, ULONG, DWORD *) = nullptr;
    HRESULT(WINAPI *pCfSetPinState)(HANDLE, CF_PIN_STATE, CF_SET_PIN_FLAGS, LPOVERLAPPED) = nullptr;
    HRESULT(WINAPI *pCfSetInSyncState)(HANDLE, CF_IN_SYNC_STATE, CF_SET_IN_SYNC_FLAGS, LONGLONG *) = nullptr;
    HRESULT(WINAPI *pCfDehydratePlaceholder)(HANDLE, LARGE_INTEGER, LARGE_INTEGER, ULONG, LPOVERLAPPED) = nullptr;
    HRESULT(WINAPI *pCfHydratePlaceholder)(HANDLE, LARGE_INTEGER, LARGE_INTEGER, ULONG, LPOVERLAPPED) = nullptr;
    HRESULT(WINAPI *pCfExecute)(const CF_OPERATION_INFO *, CF_OPERATION_PARAMETERS *) = nullptr;
    HRESULT(WINAPI *pCfReportProviderProgress)(CF_CONNECTION_KEY, CF_TRANSFER_KEY, LARGE_INTEGER, LARGE_INTEGER) = nullptr;

    bool Load() {
        if (mod) return pCfRegisterSyncRoot != nullptr;
        mod = LoadSystemLibrary(L"cldapi.dll");
        if (!mod) return false;
        ResolveProc(mod, "CfRegisterSyncRoot", pCfRegisterSyncRoot);
        ResolveProc(mod, "CfUnregisterSyncRoot", pCfUnregisterSyncRoot);
        ResolveProc(mod, "CfConnectSyncRoot", pCfConnectSyncRoot);
        ResolveProc(mod, "CfDisconnectSyncRoot", pCfDisconnectSyncRoot);
        ResolveProc(mod, "CfCreatePlaceholders", pCfCreatePlaceholders);
        ResolveProc(mod, "CfSetPinState", pCfSetPinState);
        ResolveProc(mod, "CfSetInSyncState", pCfSetInSyncState);
        ResolveProc(mod, "CfDehydratePlaceholder", pCfDehydratePlaceholder);
        ResolveProc(mod, "CfHydratePlaceholder", pCfHydratePlaceholder);
        ResolveProc(mod, "CfExecute", pCfExecute);
        ResolveProc(mod, "CfReportProviderProgress", pCfReportProviderProgress);
        return pCfRegisterSyncRoot != nullptr;
    }

    ~CfApiLoader() {
        if (mod) {
            FreeLibrary(mod);
            mod = nullptr;
        }
    }
};

}  // namespace synccrest::enhanced
