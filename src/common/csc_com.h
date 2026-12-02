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
