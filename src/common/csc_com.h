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

}  // namespace synccrest
