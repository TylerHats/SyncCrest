#pragma once

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cwctype>
#include <string>

namespace synccrest {

enum class SyncVisualState {
    Synced = 0,
    CatchingUp,
    Uploading,
    OfflineWaiting,
    Conflict,
    Paused,
    NoShares,
    CscDisabled
};

enum class ConnectMode {
    Unknown = 0,
    Online,
    SlowLink,
    Offline
};

struct SyncRawMetrics {
    bool cscEnabled = false;
    bool cscActive = false;
    int totalItems = 0;
    int dirtyCount = 0;
    int sparseCount = 0;
    int conflictCount = 0;
    int64_t localDirtyBytes = 0;
    int64_t remoteDirtyBytes = 0;
    bool serverReachable = false;
    ConnectMode connectMode = ConnectMode::Unknown;
    bool syncRunning = false;
    bool manualSyncRunning = false;
    bool awaitingInitialCatchUp = false;
    bool isPaused = false;
    int syncItemsCompleted = 0;
    int syncItemsTotal = 0;
    double syncElapsedSec = 0.0;
    bool showCount = true;
};

struct PeakTracker {
    int peakDirtyCount = 0;
    int64_t peakLocalDirtyBytes = 0;
    int peakSparseCount = 0;
    int64_t peakRemoteDirtyBytes = 0;

    void ResetUpload() {
        peakDirtyCount = 0;
        peakLocalDirtyBytes = 0;
    }

    void ResetDownload() {
        peakSparseCount = 0;
        peakRemoteDirtyBytes = 0;
    }

    void ResetAll() {
        ResetUpload();
        ResetDownload();
    }
};

struct VisualComputation {
    SyncVisualState state = SyncVisualState::Synced;
    float leftFill = 1.0f;   // 0.0 (top-middle) -> 1.0 (left end)
    float rightFill = 1.0f;  // 0.0 (top-middle) -> 1.0 (right end)
    bool hasConflicts = false;
    std::wstring statusText;
};

inline float ClampFloat(float v, float lo, float hi) {
    return (std::max)(lo, (std::min)(hi, v));
}

inline std::wstring NormalizeUncPath(const std::wstring &raw) {
    std::wstring p = raw;
    while (!p.empty() && std::iswspace(p.front())) {
        p.erase(p.begin());
    }
    while (!p.empty() && std::iswspace(p.back())) {
        p.pop_back();
    }
    for (auto &ch : p) {
        if (ch == L'/') {
            ch = L'\\';
        }
    }
    while (p.size() > 2 && p.back() == L'\\') {
        p.pop_back();
    }
    return p;
}

inline bool EqualsInsensitive(const std::wstring &a, const std::wstring &b) {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::towlower(a[i]) != std::towlower(b[i])) {
            return false;
        }
    }
    return true;
}

inline bool IsUncPathUnderPrefix(const std::wstring &itemPathRaw, const std::wstring &prefixRaw) {
    std::wstring prefix = NormalizeUncPath(prefixRaw);
    if (prefix.empty()) {
        return true;
    }
    std::wstring item = NormalizeUncPath(itemPathRaw);
    if (item.size() < prefix.size()) {
        return false;
    }
    for (size_t i = 0; i < prefix.size(); ++i) {
        if (std::towlower(item[i]) != std::towlower(prefix[i])) {
            return false;
        }
    }
    return item.size() == prefix.size() || item[prefix.size()] == L'\\';
}

inline std::wstring ExtractUncHost(const std::wstring &uncPathRaw) {
    std::wstring p = NormalizeUncPath(uncPathRaw);
    if (p.size() < 3 || p[0] != L'\\' || p[1] != L'\\') {
        return L"";
    }
    size_t pos = p.find(L'\\', 2);
    if (pos == std::wstring::npos) {
        return p.substr(2);
    }
    return p.substr(2, pos - 2);
}

inline std::wstring ExtractUncShareRoot(const std::wstring &uncPathRaw) {
    std::wstring p = NormalizeUncPath(uncPathRaw);
    if (p.size() < 5 || p[0] != L'\\' || p[1] != L'\\') {
        return L"";
    }
    size_t srvEnd = p.find(L'\\', 2);
    if (srvEnd == std::wstring::npos || srvEnd + 1 >= p.size()) {
        return L"";
    }
    size_t shareEnd = p.find(L'\\', srvEnd + 1);
    if (shareEnd == std::wstring::npos) {
        return p;
    }
    return p.substr(0, shareEnd);
}

inline float ComputeUploadRightFill(const SyncRawMetrics &m, PeakTracker &peaks) {
    if (m.dirtyCount > peaks.peakDirtyCount) {
        peaks.peakDirtyCount = m.dirtyCount;
    }
    if (m.localDirtyBytes > peaks.peakLocalDirtyBytes) {
        peaks.peakLocalDirtyBytes = m.localDirtyBytes;
    }

    double ratioRemaining = 1.0;
    if (peaks.peakLocalDirtyBytes > 0 && m.localDirtyBytes > 0) {
        ratioRemaining = static_cast<double>(m.localDirtyBytes) /
                         static_cast<double>(peaks.peakLocalDirtyBytes);
    } else {
        ratioRemaining = static_cast<double>((std::max)(1, m.dirtyCount)) /
                         static_cast<double>((std::max)(1, peaks.peakDirtyCount));
    }

    float right = static_cast<float>(1.0 - ratioRemaining);
    if (m.syncRunning && m.syncItemsTotal > 0 && m.syncItemsCompleted > 0) {
        float itemFrac = static_cast<float>(m.syncItemsCompleted) /
                         static_cast<float>(m.syncItemsTotal);
        right = (std::max)(right, itemFrac);
    }
    // Keep a clear incomplete gap on the right side until 0 dirty items remain
    return ClampFloat(right, 0.15f, 0.85f);
}

inline VisualComputation ComputeVisualMetrics(const SyncRawMetrics &m, PeakTracker &peaks) {
    VisualComputation out;

    if (!m.cscEnabled || !m.cscActive) {
        peaks.ResetAll();
        out.state = SyncVisualState::CscDisabled;
        out.leftFill = 1.0f;
        out.rightFill = 1.0f;
        out.hasConflicts = false;
        out.statusText = L"Offline Files Off";
        return out;
    }

    out.hasConflicts = (m.conflictCount > 0);

    // 0. USER-PAUSED STATE
    if (m.isPaused) {
        if (m.dirtyCount > 0 || m.localDirtyBytes > 0) {
            out.rightFill = ComputeUploadRightFill(m, peaks);
            int displayCount = m.dirtyCount > 0 ? m.dirtyCount : 1;
            out.statusText = m.showCount ? (L"Paused (" + std::to_wstring(displayCount) + L")")
                                         : L"Paused";
        } else {
            peaks.ResetUpload();
            out.rightFill = 1.0f;
            out.statusText = L"Paused";
        }
        out.state = SyncVisualState::Paused;
        out.leftFill = 1.0f;
        return out;
    }

    // 1. UPLOADING / PENDING LOCAL CHANGES (RED)
    if (m.dirtyCount > 0 || m.localDirtyBytes > 0) {
        peaks.ResetDownload();
        out.state = SyncVisualState::Uploading;
        out.leftFill = 1.0f;
        out.rightFill = ComputeUploadRightFill(m, peaks);

        int displayCount = m.dirtyCount > 0 ? m.dirtyCount : 1;
        if (m.serverReachable) {
            out.statusText = m.showCount ? (L"Uploading (" + std::to_wstring(displayCount) + L")")
                                         : L"Uploading";
        } else {
            out.statusText = m.showCount ? (L"Offline (" + std::to_wstring(displayCount) + L")")
                                         : L"Pending Upload";
        }
        return out;
    }

    peaks.ResetUpload();

    // 2. CATCHING UP / DOWNLOADING FROM SERVER (YELLOW)
    const bool needsDownloadWork =
        m.syncRunning || m.awaitingInitialCatchUp || m.remoteDirtyBytes > 0 || m.sparseCount > 0;
    if (needsDownloadWork) {
        if (!m.serverReachable && !m.syncRunning) {
            out.state = SyncVisualState::OfflineWaiting;
            out.leftFill = 0.14f;
            out.rightFill = 1.0f;
            out.statusText = L"Waiting for VPN";
            return out;
        }

        if (m.remoteDirtyBytes > peaks.peakRemoteDirtyBytes) {
            peaks.peakRemoteDirtyBytes = m.remoteDirtyBytes;
        }
        if (m.sparseCount > peaks.peakSparseCount) {
            peaks.peakSparseCount = m.sparseCount;
        }

        float left = 0.15f;
        if (peaks.peakRemoteDirtyBytes > 0 && m.remoteDirtyBytes > 0) {
            double rem = static_cast<double>(m.remoteDirtyBytes) /
                         static_cast<double>(peaks.peakRemoteDirtyBytes);
            left = ClampFloat(static_cast<float>(1.0 - rem), 0.12f, 0.90f);
        } else if (peaks.peakSparseCount > 0 && m.sparseCount > 0) {
            double rem = static_cast<double>(m.sparseCount) /
                         static_cast<double>(peaks.peakSparseCount);
            left = ClampFloat(static_cast<float>(1.0 - rem), 0.12f, 0.90f);
        } else if (m.syncRunning && m.syncItemsTotal > 0 && m.syncItemsCompleted > 0) {
            float itemFrac = static_cast<float>(m.syncItemsCompleted) /
                             static_cast<float>(m.syncItemsTotal);
            left = ClampFloat(itemFrac, 0.15f, 0.90f);
        } else if (m.syncRunning) {
            double elapsed = (std::max)(0.0, m.syncElapsedSec);
            left = static_cast<float>(0.15 + 0.73 * (1.0 - std::exp(-elapsed / 5.5)));
            left = ClampFloat(left, 0.15f, 0.88f);
        } else {
            left = 0.14f;
        }

        out.state = SyncVisualState::CatchingUp;
        out.leftFill = left;
        out.rightFill = 1.0f;
        out.statusText = m.manualSyncRunning ? L"Syncing..." : L"Catching up...";
        return out;
    }

    peaks.ResetDownload();

    // 3. NO CACHED ITEMS DETECTED
    if (m.totalItems == 0) {
        out.state = SyncVisualState::NoShares;
        out.leftFill = 1.0f;
        out.rightFill = 1.0f;
        out.statusText = L"No Offline Files";
        return out;
    }

    // 4. CONFLICTS NEEDING RESOLUTION
    if (m.conflictCount > 0) {
        out.state = SyncVisualState::Conflict;
        out.leftFill = 1.0f;
        out.rightFill = 1.0f;
        out.statusText = m.showCount ? (L"Conflict (" + std::to_wstring(m.conflictCount) + L")")
                                     : L"Sync Conflict";
        return out;
    }

    // 5. FULLY IN SYNC (GREEN)
    out.state = SyncVisualState::Synced;
    out.leftFill = 1.0f;
    out.rightFill = 1.0f;
    if (!m.serverReachable && m.connectMode == ConnectMode::Offline) {
        out.statusText = L"Synced (Offline)";
    } else {
        out.statusText = L"Synced";
    }
    return out;
}

}  // namespace synccrest
