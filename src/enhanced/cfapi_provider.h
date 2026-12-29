#pragma once

#include <windows.h>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "cfapi_compat.h"

namespace synccrest::enhanced {

class CfApiProvider {
public:
    using FetchDataCallback = std::function<bool(const std::string &identityUtf8,
                                                 uint64_t offset, uint64_t length,
                                                 std::vector<uint8_t> &outData)>;

    CfApiProvider();
    ~CfApiProvider();

    bool IsAvailable();
    bool RegisterSyncRoot(const std::wstring &rootPath, const std::wstring &displayName,
                          std::wstring &outSyncRootId, HRESULT *outHr = nullptr);
    bool UnregisterSyncRoot(const std::wstring &rootPath, const std::wstring &syncRootId);
    bool ConnectSyncRoot(const std::wstring &rootPath, FetchDataCallback onFetch);
    void DisconnectSyncRoot();

    bool CreatePlaceholderFile(const std::wstring &baseDir,
                               const std::wstring &relativeName,
                               uint64_t fileSize,
                               int64_t mtimeUnixMs,
                               bool isDir,
                               const std::string &identityUtf8);

    bool SetPinState(const std::wstring &path, bool pinned, bool recurse = true);
    bool MarkInSync(const std::wstring &path);
    bool DehydrateFile(const std::wstring &path);

    // Tracks user-pinned locations under the sync root, deduplicated by parent folder.
    void SetRootPath(const std::wstring &rootPath);
    std::vector<std::wstring> GetDeduplicatedPinnedPaths() const;
    void RecordPinnedPath(const std::wstring &path);
    void RemovePinnedPath(const std::wstring &path);

private:
    static void CALLBACK OnFetchDataThunk(const CF_CALLBACK_INFO *info,
                                          const CF_CALLBACK_PARAMETERS *params);

    CfApiLoader api_;
    CF_CONNECTION_KEY connKey_ = 0;
    FetchDataCallback fetchCb_;
    std::wstring rootPath_;
    std::vector<std::wstring> pinnedPaths_;
    mutable CRITICAL_SECTION cs_{};
};

}  // namespace synccrest::enhanced
