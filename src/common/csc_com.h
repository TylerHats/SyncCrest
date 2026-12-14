#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <cscobj.h>
#include <ocidl.h>
#include <objbase.h>

namespace synccrest {

// Sync control flags from Windows SDK cscobj.h
constexpr DWORD SC_SYNC_FILLSPARSE = 0x00000001u;
constexpr DWORD SC_SYNC_IN = 0x00000002u;
constexpr DWORD SC_SYNC_OUT = 0x00000004u;
constexpr DWORD SC_SYNC_PINNEWFILES = 0x00000008u;
constexpr DWORD SC_SYNC_PINLINKTARGETS = 0x00000010u;
constexpr DWORD SC_SYNC_PINFORUSER = 0x00000020u;
constexpr DWORD SC_SYNC_PINFORUSER_POLICY = 0x00000040u;
constexpr DWORD SC_SYNC_PINFORALL = 0x00000080u;
constexpr DWORD SC_SYNC_PINFORREDIR = 0x00000100u;
constexpr DWORD SC_SYNC_LOWPRIORITY = 0x00000200u;
constexpr DWORD SC_SYNC_ASYNCPROGRESS = 0x00000400u;
constexpr DWORD SC_SYNC_INTERACTIVE = 0x00000800u;
constexpr DWORD SC_SYNC_CONSOLE = 0x00001000u;
constexpr DWORD SC_SYNC_SKIPSUSPENDEDDIRS = 0x00002000u;
constexpr DWORD SC_SYNC_BACKGROUND = 0x00010000u;
constexpr DWORD SC_SYNC_NONEWFILESOUT = 0x00020000u;

// Item query flags from Windows SDK cscobj.h
constexpr DWORD SC_ITEM_QUERY_REMOTEINFO = 0x00000001u;
constexpr DWORD SC_ITEM_QUERY_CONNECTIONSTATE = 0x00000002u;
constexpr DWORD SC_ITEM_QUERY_LOCALDIRTYBYTECOUNT = 0x00000004u;
constexpr DWORD SC_ITEM_QUERY_REMOTEDIRTYBYTECOUNT = 0x00000008u;
constexpr DWORD SC_ITEM_QUERY_INCLUDETRANSPARENTCACHE = 0x00000010u;

// EnumItemsEx flags and item filter bitmasks from Windows SDK cscobj.h
constexpr DWORD SC_ENUM_FLAT = 0x00000001u;
constexpr DWORD SC_ENUM_FLAT_FILESONLY = 0x00000002u;

constexpr ULONGLONG SC_FILTER_MODIFIED_DATA = 0x00000001ULL;
constexpr ULONGLONG SC_FILTER_MODIFIED_ATTRIBUTES = 0x00000002ULL;
constexpr ULONGLONG SC_FILTER_MODIFIED = 0x00000004ULL;
constexpr ULONGLONG SC_FILTER_CREATED = 0x00000008ULL;
constexpr ULONGLONG SC_FILTER_DELETED = 0x00000010ULL;
constexpr ULONGLONG SC_FILTER_DIRTY = 0x00000020ULL;
constexpr ULONGLONG SC_FILTER_SPARSE = 0x00000040ULL;
constexpr ULONGLONG SC_FILTER_FILE = 0x00000080ULL;
constexpr ULONGLONG SC_FILTER_DIRECTORY = 0x00000100ULL;
constexpr ULONGLONG SC_FILTER_PINNED_USER = 0x00000200ULL;
constexpr ULONGLONG SC_FILTER_PINNED_OTHERS = 0x00000400ULL;
constexpr ULONGLONG SC_FILTER_PINNED_COMPUTER = 0x00000800ULL;
constexpr ULONGLONG SC_FILTER_PINNED = 0x00001000ULL;
constexpr ULONGLONG SC_FILTER_GHOST = 0x00002000ULL;
constexpr ULONGLONG SC_FILTER_SUSPENDED = 0x00004000ULL;
constexpr ULONGLONG SC_FILTER_OFFLINE = 0x00008000ULL;
constexpr ULONGLONG SC_FILTER_ONLINE = 0x00010000ULL;

// Item copy & item type constants from Windows SDK cscobj.h
constexpr DWORD SC_ITEM_COPY_LOCAL = 0u;
constexpr DWORD SC_ITEM_COPY_REMOTE = 1u;
constexpr DWORD SC_ITEM_COPY_ORIGINAL = 2u;

constexpr int SC_ITEM_TYPE_FILE = 0;
constexpr int SC_ITEM_TYPE_DIRECTORY = 1;
constexpr int SC_ITEM_TYPE_SHARE = 2;
constexpr int SC_ITEM_TYPE_SERVER = 3;

// {48C6BE7C-3871-43CC-B46F-1449A1BB2FF3}
constexpr CLSID CLSID_OfflineFilesCacheCompat = {
    0x48C6BE7C, 0x3871, 0x43CC, {0xB4, 0x6F, 0x14, 0x49, 0xA1, 0xBB, 0x2F, 0xF3}};

// {855D6203-7914-48B9-8D40-4C56F5ACFFC5}
constexpr IID IID_IOfflineFilesCacheCompat = {
    0x855D6203, 0x7914, 0x48B9, {0x8D, 0x40, 0x4C, 0x56, 0xF5, 0xAC, 0xFF, 0xC5}};

// {FAD63237-C55B-4911-9850-BCF96D4C979E}
constexpr IID IID_IOfflineFilesProgressCompat = {
    0xFAD63237, 0xC55B, 0x4911, {0x98, 0x50, 0xBC, 0xF9, 0x6D, 0x4C, 0x97, 0x9E}};

// {6931F49A-6FC7-4C1B-B265-56793FC451B7}
constexpr IID IID_IOfflineFilesSyncProgressCompat = {
    0x6931F49A, 0x6FC7, 0x4C1B, {0xB2, 0x65, 0x56, 0x79, 0x3F, 0xC4, 0x51, 0xB7}};

// {B6DD5092-C65C-46B6-97B8-FADD08E7E1BE}
constexpr IID IID_IOfflineFilesSyncConflictHandlerCompat = {
    0xB6DD5092, 0xC65C, 0x46B6, {0x97, 0xB8, 0xFA, 0xDD, 0x08, 0xE7, 0xE1, 0xBE}};

// {E25585C1-0CAA-4EB1-873B-1CAE5B77C314}
constexpr IID IID_IOfflineFilesEventsCompat = {
    0xE25585C1, 0x0CAA, 0x4EB1, {0x87, 0x3B, 0x1C, 0xAE, 0x5B, 0x77, 0xC3, 0x14}};

// {1EAD8F56-FF76-4FAA-A795-6F6EF792498B}
constexpr IID IID_IOfflineFilesEvents2Compat = {
    0x1EAD8F56, 0xFF76, 0x4FAA, {0xA7, 0x95, 0x6F, 0x6E, 0xF7, 0x92, 0x49, 0x8B}};

// {4A753DA6-E044-4F12-A718-5D14D079A906}
constexpr IID IID_IOfflineFilesItemCompat = {
    0x4A753DA6, 0xE044, 0x4F12, {0xA7, 0x18, 0x5D, 0x14, 0xD0, 0x79, 0xA9, 0x06}};

// {8DFADEAD-26C2-4EFF-8A72-6B50723D9A00}
constexpr IID IID_IOfflineFilesFileItemCompat = {
    0x8DFADEAD, 0x26C2, 0x4EFF, {0x8A, 0x72, 0x6B, 0x50, 0x72, 0x3D, 0x9A, 0x00}};

// {DA70E815-C361-4407-BC0B-0D7046E5F2CD}
constexpr IID IID_IEnumOfflineFilesItemsCompat = {
    0xDA70E815, 0xC361, 0x4407, {0xBC, 0x0B, 0x0D, 0x70, 0x46, 0xE5, 0xF2, 0xCD}};

// {3836F049-9413-45DD-BF46-B5AAA82DC310}
constexpr IID IID_IOfflineFilesItemContainerCompat = {
    0x3836F049, 0x9413, 0x45DD, {0xBF, 0x46, 0xB5, 0xAA, 0xA8, 0x2D, 0xC3, 0x10}};

// {5B2B0655-B3FD-497D-ADEB-BD156BC8355B}
constexpr IID IID_IOfflineFilesPinInfoCompat = {
    0x5B2B0655, 0xB3FD, 0x497D, {0xAD, 0xEB, 0xBD, 0x15, 0x6B, 0xC8, 0x35, 0x5B}};

// {A96E6FA4-E0D1-4C29-960B-EE508FE68C72}
constexpr IID IID_IOfflineFilesChangeInfoCompat = {
    0xA96E6FA4, 0xE0D1, 0x4C29, {0x96, 0x0B, 0xEE, 0x50, 0x8F, 0xE6, 0x8C, 0x72}};

// {0F50CE33-BAC9-4EAA-A11D-DA0E527D047D}
constexpr IID IID_IOfflineFilesDirtyInfoCompat = {
    0x0F50CE33, 0xBAC9, 0x4EAA, {0xA1, 0x1D, 0xDA, 0x0E, 0x52, 0x7D, 0x04, 0x7D}};

// {EFB23A09-A867-4BE8-83A6-86969A7D0856}
constexpr IID IID_IOfflineFilesConnectionInfoCompat = {
    0xEFB23A09, 0xA867, 0x4BE8, {0x83, 0xA6, 0x86, 0x96, 0x9A, 0x7D, 0x08, 0x56}};

// {BC1A163F-7BFD-4D88-9C66-96EA9A6A3D6B}
constexpr IID IID_IOfflineFilesFileSysInfoCompat = {
    0xBC1A163F, 0x7BFD, 0x4D88, {0x9C, 0x66, 0x96, 0xEA, 0x9A, 0x6A, 0x3D, 0x6B}};

// {F4B5A26C-DC05-4F20-ADA4-551F1077BE5C}
constexpr IID IID_IOfflineFilesItemFilterCompat = {
    0xF4B5A26C, 0xDC05, 0x4F20, {0xAD, 0xA4, 0x55, 0x1F, 0x10, 0x77, 0xBE, 0x5C}};

struct IOfflineFilesItemCompat : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE GetItemType(OFFLINEFILES_ITEM_TYPE *pItemType) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetPath(LPWSTR *ppszPath) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetParentItem(IOfflineFilesItemCompat **ppParent) = 0;
    virtual HRESULT STDMETHODCALLTYPE Refresh(DWORD dwQueryFlags) = 0;
    virtual HRESULT STDMETHODCALLTYPE IsMarkedForDeletion(BOOL *pbMarkedForDeletion) = 0;
};

struct IOfflineFilesFileItemCompat : public IOfflineFilesItemCompat {
    virtual HRESULT STDMETHODCALLTYPE IsSparse(BOOL *pbSparse) = 0;
    virtual HRESULT STDMETHODCALLTYPE IsEncrypted(BOOL *pbEncrypted) = 0;
};

struct IEnumOfflineFilesItemsCompat : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE Next(
        ULONG celt, IOfflineFilesItemCompat **rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT STDMETHODCALLTYPE Skip(ULONG celt) = 0;
    virtual HRESULT STDMETHODCALLTYPE Reset() = 0;
    virtual HRESULT STDMETHODCALLTYPE Clone(IEnumOfflineFilesItemsCompat **ppenum) = 0;
};

struct IOfflineFilesItemFilterCompat : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE GetFilterFlags(
        ULONGLONG *pullFlags, ULONGLONG *pullMask) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetTimeFilter(
        FILETIME *pftTime, BOOL *pbEvalTimeOfDay,
        OFFLINEFILES_ITEM_TIME *pTimeType, OFFLINEFILES_COMPARE *pCompare) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetPatternFilter(
        LPWSTR pszPattern, ULONG cchPattern) = 0;
};

struct IOfflineFilesItemContainerCompat : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE EnumItems(
        DWORD dwQueryFlags, IEnumOfflineFilesItemsCompat **ppenum) = 0;
    virtual HRESULT STDMETHODCALLTYPE EnumItemsEx(
        IOfflineFilesItemFilterCompat *pIncludeFileFilter,
        IOfflineFilesItemFilterCompat *pIncludeDirFilter,
        IOfflineFilesItemFilterCompat *pExcludeFileFilter,
        IOfflineFilesItemFilterCompat *pExcludeDirFilter,
        DWORD dwEnumFlags, DWORD dwQueryFlags,
        IEnumOfflineFilesItemsCompat **ppenum) = 0;
};

struct IOfflineFilesPinInfoCompat : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE IsPinned(BOOL *pbPinned) = 0;
    virtual HRESULT STDMETHODCALLTYPE IsPinnedForUser(
        BOOL *pbPinnedForUser, BOOL *pbInherit) = 0;
    virtual HRESULT STDMETHODCALLTYPE IsPinnedForUserByPolicy(
        BOOL *pbPinnedForUser, BOOL *pbInherit) = 0;
    virtual HRESULT STDMETHODCALLTYPE IsPinnedForComputer(
        BOOL *pbPinnedForComputer, BOOL *pbInherit) = 0;
    virtual HRESULT STDMETHODCALLTYPE IsPinnedForFolderRedirection(
        BOOL *pbPinnedForFolderRedirection, BOOL *pbInherit) = 0;
};

struct IOfflineFilesChangeInfoCompat : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE IsDirty(BOOL *pbDirty) = 0;
    virtual HRESULT STDMETHODCALLTYPE IsDeletedOffline(BOOL *pbDeletedOffline) = 0;
    virtual HRESULT STDMETHODCALLTYPE IsCreatedOffline(BOOL *pbCreatedOffline) = 0;
    virtual HRESULT STDMETHODCALLTYPE IsLocallyModifiedData(BOOL *pbLocallyModifiedData) = 0;
    virtual HRESULT STDMETHODCALLTYPE IsLocallyModifiedAttributes(
        BOOL *pbLocallyModifiedAttributes) = 0;
    virtual HRESULT STDMETHODCALLTYPE IsLocallyModifiedTime(BOOL *pbLocallyModifiedTime) = 0;
};

struct IOfflineFilesDirtyInfoCompat : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE LocalDirtyByteCount(
        LARGE_INTEGER *pLocalDirtyByteCount) = 0;
    virtual HRESULT STDMETHODCALLTYPE RemoteDirtyByteCount(
        LARGE_INTEGER *pRemoteDirtyByteCount) = 0;
};

struct IOfflineFilesConnectionInfoCompat : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE GetConnectState(
        DWORD *pConnectState, DWORD *pOfflineReason) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetConnectState(
        HWND hwndParent, DWORD ConnectState, DWORD dwFlags) = 0;
    virtual HRESULT STDMETHODCALLTYPE TransitionOnline(
        HWND hwndParent, DWORD dwFlags) = 0;
    virtual HRESULT STDMETHODCALLTYPE TransitionOffline(
        HWND hwndParent, DWORD dwFlags, BOOL bForceOpenFiles, BOOL *pbOpenFiles) = 0;
};

struct IOfflineFilesFileSysInfoCompat : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE GetAttributes(
        DWORD copy, DWORD *pdwAttributes) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetTimes(
        DWORD copy, FILETIME *pftCreationTime, FILETIME *pftLastAccessTime,
        FILETIME *pftLastWriteTime, FILETIME *pftChangeTime) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetFileSize(
        DWORD copy, LARGE_INTEGER *pSize) = 0;
};

struct IOfflineFilesProgressCompat : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE Begin(BOOL *pbAbort) = 0;
    virtual HRESULT STDMETHODCALLTYPE QueryAbort(BOOL *pbAbort) = 0;
    virtual HRESULT STDMETHODCALLTYPE End(HRESULT hrResult) = 0;
};

struct IOfflineFilesSyncProgressCompat : public IOfflineFilesProgressCompat {
    virtual HRESULT STDMETHODCALLTYPE SyncItemBegin(
        LPCWSTR pszFile, OFFLINEFILES_OP_RESPONSE *pResponse) = 0;
    virtual HRESULT STDMETHODCALLTYPE SyncItemResult(
        LPCWSTR pszFile, HRESULT hrResult, void *pItem,
        OFFLINEFILES_OP_RESPONSE *pResponse) = 0;
};

struct IOfflineFilesSyncConflictHandlerCompat : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE ResolveConflict(
        LPCWSTR pszPath, DWORD fStateKnown, OFFLINEFILES_SYNC_STATE state,
        DWORD fChangeDetails, OFFLINEFILES_SYNC_CONFLICT_RESOLVE *pConflictResolution,
        LPWSTR *ppszNewName) = 0;
};

struct IOfflineFilesCacheCompat : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE Synchronize(
        HWND hwndParent, const LPCWSTR *rgpszPaths, ULONG cPaths, BOOL bAsync,
        DWORD dwSyncControl, IOfflineFilesSyncConflictHandlerCompat *pISyncConflictHandler,
        IOfflineFilesSyncProgressCompat *pIProgress, const GUID *pSyncId) = 0;
    virtual HRESULT STDMETHODCALLTYPE DeleteItems(
        const LPCWSTR *rgpszPaths, ULONG cPaths, DWORD dwFlags, BOOL bAsync, void *pIProgress) = 0;
    virtual HRESULT STDMETHODCALLTYPE DeleteItemsForUser(
        LPCWSTR pszUser, const LPCWSTR *rgpszPaths, ULONG cPaths, DWORD dwFlags,
        BOOL bAsync, void *pIProgress) = 0;
    virtual HRESULT STDMETHODCALLTYPE Pin(
        HWND hwndParent, const LPCWSTR *rgpszPaths, ULONG cPaths, BOOL bDeep,
        BOOL bAsync, DWORD dwPinControlFlags, void *pIProgress) = 0;
    virtual HRESULT STDMETHODCALLTYPE Unpin(
        HWND hwndParent, const LPCWSTR *rgpszPaths, ULONG cPaths, BOOL bDeep,
        BOOL bAsync, DWORD dwPinControlFlags, void *pIProgress) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetEncryptionStatus(BOOL *pbEncrypted, BOOL *pbPartial) = 0;
    virtual HRESULT STDMETHODCALLTYPE Encrypt(
        HWND hwndParent, BOOL bEncrypt, DWORD dwEncryptionControlFlags,
        BOOL bAsync, void *pIProgress) = 0;
    virtual HRESULT STDMETHODCALLTYPE FindItem(
        LPCWSTR pszPath, DWORD dwQueryFlags, void **ppItem) = 0;
    virtual HRESULT STDMETHODCALLTYPE FindItemEx(
        LPCWSTR pszPath, void *pIncludeFileFilter, void *pIncludeDirFilter,
        void *pExcludeFileFilter, void *pExcludeDirFilter, DWORD dwQueryFlags,
        void **ppItem) = 0;
    virtual HRESULT STDMETHODCALLTYPE RenameItem(
        LPCWSTR pszPathOriginal, LPCWSTR pszPathNew, BOOL bReplaceIfExists) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetLocation(LPWSTR *ppszPath) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetDiskSpaceInformation(
        UINT64 *pcbVolumeTotal, UINT64 *pcbLimit, UINT64 *pcbUsed,
        UINT64 *pcbUnpinnedLimit, UINT64 *pcbUnpinnedUsed) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetDiskSpaceLimits(
        UINT64 cbLimit, UINT64 cbUnpinnedLimit) = 0;
    virtual HRESULT STDMETHODCALLTYPE ProcessAdminPinPolicy(void *p1, void *p2) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetSettingObject(LPCWSTR pszSettingName, void **ppSetting) = 0;
    virtual HRESULT STDMETHODCALLTYPE EnumSettingObjects(void **ppEnum) = 0;
    virtual HRESULT STDMETHODCALLTYPE IsPathCacheable(
        LPCWSTR pszPath, BOOL *pbCacheable, OFFLINEFILES_CACHING_MODE *pShareCachingMode) = 0;
};

struct IOfflineFilesEventsCompat : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE CacheMoved(LPCWSTR pszOldPath, LPCWSTR pszNewPath) = 0;
    virtual HRESULT STDMETHODCALLTYPE CacheIsFull() = 0;
    virtual HRESULT STDMETHODCALLTYPE CacheIsCorrupted() = 0;
    virtual HRESULT STDMETHODCALLTYPE Enabled(BOOL bEnabled) = 0;
    virtual HRESULT STDMETHODCALLTYPE EncryptionChanged(
        BOOL bWasEncrypted, BOOL bWasPartial, BOOL bIsEncrypted, BOOL bIsPartial) = 0;
    virtual HRESULT STDMETHODCALLTYPE SyncBegin(const GUID *rSyncId) = 0;
    virtual HRESULT STDMETHODCALLTYPE SyncFileResult(
        const GUID *rSyncId, LPCWSTR pszFile, HRESULT hrResult) = 0;
    virtual HRESULT STDMETHODCALLTYPE SyncConflictRecAdded(
        LPCWSTR pszConflictPath, const FILETIME *pftConflictDateTime,
        OFFLINEFILES_SYNC_STATE ConflictSyncState) = 0;
    virtual HRESULT STDMETHODCALLTYPE SyncConflictRecUpdated(
        LPCWSTR pszConflictPath, const FILETIME *pftConflictDateTime,
        OFFLINEFILES_SYNC_STATE ConflictSyncState) = 0;
    virtual HRESULT STDMETHODCALLTYPE SyncConflictRecRemoved(
        LPCWSTR pszConflictPath, const FILETIME *pftConflictDateTime,
        OFFLINEFILES_SYNC_STATE ConflictSyncState) = 0;
    virtual HRESULT STDMETHODCALLTYPE SyncEnd(const GUID *rSyncId, HRESULT hrResult) = 0;
    virtual HRESULT STDMETHODCALLTYPE NetTransportArrived() = 0;
    virtual HRESULT STDMETHODCALLTYPE NoNetTransports() = 0;
    virtual HRESULT STDMETHODCALLTYPE ItemDisconnected(
        LPCWSTR pszPath, OFFLINEFILES_ITEM_TYPE ItemType) = 0;
    virtual HRESULT STDMETHODCALLTYPE ItemReconnected(
        LPCWSTR pszPath, OFFLINEFILES_ITEM_TYPE ItemType) = 0;
    virtual HRESULT STDMETHODCALLTYPE ItemAvailableOffline(
        LPCWSTR pszPath, OFFLINEFILES_ITEM_TYPE ItemType) = 0;
    virtual HRESULT STDMETHODCALLTYPE ItemNotAvailableOffline(
        LPCWSTR pszPath, OFFLINEFILES_ITEM_TYPE ItemType) = 0;
    virtual HRESULT STDMETHODCALLTYPE ItemPinned(
        LPCWSTR pszPath, OFFLINEFILES_ITEM_TYPE ItemType) = 0;
    virtual HRESULT STDMETHODCALLTYPE ItemNotPinned(
        LPCWSTR pszPath, OFFLINEFILES_ITEM_TYPE ItemType) = 0;
    virtual HRESULT STDMETHODCALLTYPE ItemModified(
        LPCWSTR pszPath, OFFLINEFILES_ITEM_TYPE ItemType,
        BOOL bModifiedData, BOOL bModifiedAttributes) = 0;
    virtual HRESULT STDMETHODCALLTYPE ItemAddedToCache(
        LPCWSTR pszPath, OFFLINEFILES_ITEM_TYPE ItemType) = 0;
    virtual HRESULT STDMETHODCALLTYPE ItemDeletedFromCache(
        LPCWSTR pszPath, OFFLINEFILES_ITEM_TYPE ItemType) = 0;
    virtual HRESULT STDMETHODCALLTYPE ItemRenamed(
        LPCWSTR pszPathOld, LPCWSTR pszPathNew, OFFLINEFILES_ITEM_TYPE ItemType) = 0;
    virtual HRESULT STDMETHODCALLTYPE DataLost() = 0;
    virtual HRESULT STDMETHODCALLTYPE Ping() = 0;
};

struct IOfflineFilesEvents2Compat : public IOfflineFilesEventsCompat {
    virtual HRESULT STDMETHODCALLTYPE ItemReconnectBegin() = 0;
    virtual HRESULT STDMETHODCALLTYPE ItemReconnectEnd() = 0;
    virtual HRESULT STDMETHODCALLTYPE CacheEvictBegin() = 0;
    virtual HRESULT STDMETHODCALLTYPE CacheEvictEnd() = 0;
    virtual HRESULT STDMETHODCALLTYPE BackgroundSyncBegin(DWORD dwSyncControlFlags) = 0;
    virtual HRESULT STDMETHODCALLTYPE BackgroundSyncEnd(DWORD dwSyncControlFlags) = 0;
    virtual HRESULT STDMETHODCALLTYPE PolicyChangeDetected() = 0;
    virtual HRESULT STDMETHODCALLTYPE PreferenceChangeDetected() = 0;
    virtual HRESULT STDMETHODCALLTYPE SettingsChangesApplied() = 0;
};

// Windows Sync Center (SyncMgr) handler & control definitions from Windows SDK SyncMgr.h
constexpr wchar_t OFFLINE_FILES_SYNCMGR_HANDLER_ID[] =
    L"{750FDF10-2A26-11D1-A3EA-080036587F03}";

// {1A1F4206-0688-4E7F-BE03-D82EC69DF9A5}
constexpr CLSID CLSID_SyncMgrControl = {
    0x1A1F4206, 0x0688, 0x4E7F, {0xBE, 0x03, 0xD8, 0x2E, 0xC6, 0x9D, 0xF9, 0xA5}};

// {9B63616C-36B2-46BC-959F-C1593952D19B}
constexpr IID IID_ISyncMgrControlCompat = {
    0x9B63616C, 0x36B2, 0x46BC, {0x95, 0x9F, 0xC1, 0x59, 0x39, 0x52, 0xD1, 0x9B}};

// {2B90F17E-5A3E-4B33-BB7F-1BC48056B94D}
constexpr IID IID_ISyncMgrSyncResultCompat = {
    0x2B90F17E, 0x5A3E, 0x4B33, {0xBB, 0x7F, 0x1B, 0xC4, 0x80, 0x56, 0xB9, 0x4D}};

// SYNCMGR_SYNC_CONTROL_FLAGS
constexpr DWORD SC_SYNCMGR_SCF_NONE = 0u;
constexpr DWORD SC_SYNCMGR_SCF_IGNORE_IF_ALREADY_SYNCING = 0x1u;

// SYNCMGR_CONTROL_FLAGS
constexpr DWORD SC_SYNCMGR_CF_NONE = 0u;
constexpr DWORD SC_SYNCMGR_CF_NOWAIT = 0u;
constexpr DWORD SC_SYNCMGR_CF_WAIT = 0x1u;
constexpr DWORD SC_SYNCMGR_CF_NOUI = 0x2u;

// SYNCMGR_PROGRESS_STATUS
constexpr DWORD SC_SYNCMGR_PS_UPDATING = 1u;
constexpr DWORD SC_SYNCMGR_PS_UPDATING_INDETERMINATE = 2u;
constexpr DWORD SC_SYNCMGR_PS_SUCCEEDED = 3u;
constexpr DWORD SC_SYNCMGR_PS_FAILED = 4u;
constexpr DWORD SC_SYNCMGR_PS_CANCELED = 5u;
constexpr DWORD SC_SYNCMGR_PS_DISCONNECTED = 6u;

struct ISyncMgrSyncResultCompat : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE Result(
        DWORD nStatus, UINT cError, UINT cConflicts) = 0;
};

struct ISyncMgrControlCompat : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE StartHandlerSync(
        LPCWSTR pszHandlerID, HWND hwndOwner, IUnknown *punk,
        DWORD nSyncControlFlags, ISyncMgrSyncResultCompat *pResult) = 0;
    virtual HRESULT STDMETHODCALLTYPE StartItemSync(
        LPCWSTR pszHandlerID, LPCWSTR *ppszItemIDs, ULONG cItems,
        HWND hwndOwner, IUnknown *punk, DWORD nSyncControlFlags,
        ISyncMgrSyncResultCompat *pResult) = 0;
    virtual HRESULT STDMETHODCALLTYPE StartSyncAll(HWND hwndOwner) = 0;
    virtual HRESULT STDMETHODCALLTYPE StopHandlerSync(LPCWSTR pszHandlerID) = 0;
    virtual HRESULT STDMETHODCALLTYPE StopItemSync(
        LPCWSTR pszHandlerID, LPCWSTR *ppszItemIDs, ULONG cItems) = 0;
    virtual HRESULT STDMETHODCALLTYPE StopSyncAll() = 0;
    virtual HRESULT STDMETHODCALLTYPE UpdateHandlerCollection(
        REFCLSID rclsidCollectionID, DWORD nControlFlags) = 0;
    virtual HRESULT STDMETHODCALLTYPE UpdateHandler(
        LPCWSTR pszHandlerID, DWORD nControlFlags) = 0;
    virtual HRESULT STDMETHODCALLTYPE UpdateItem(
        LPCWSTR pszHandlerID, LPCWSTR pszItemID, DWORD nControlFlags) = 0;
    virtual HRESULT STDMETHODCALLTYPE UpdateEvents(
        LPCWSTR pszHandlerID, LPCWSTR pszItemID, DWORD nControlFlags) = 0;
    virtual HRESULT STDMETHODCALLTYPE UpdateConflict(
        LPCWSTR pszHandlerID, LPCWSTR pszItemID, IUnknown *pConflict,
        DWORD nReason) = 0;
    virtual HRESULT STDMETHODCALLTYPE UpdateConflicts(
        LPCWSTR pszHandlerID, LPCWSTR pszItemID, DWORD nControlFlags) = 0;
    virtual HRESULT STDMETHODCALLTYPE ActivateHandler(
        BOOL fActivate, LPCWSTR pszHandlerID, HWND hwndOwner, DWORD nControlFlags) = 0;
    virtual HRESULT STDMETHODCALLTYPE EnableHandler(
        BOOL fEnable, LPCWSTR pszHandlerID, HWND hwndOwner, DWORD nControlFlags) = 0;
    virtual HRESULT STDMETHODCALLTYPE EnableItem(
        BOOL fEnable, LPCWSTR pszHandlerID, LPCWSTR pszItemID,
        HWND hwndOwner, DWORD nControlFlags) = 0;
};

}  // namespace synccrest
