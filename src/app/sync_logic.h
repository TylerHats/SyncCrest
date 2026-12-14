#pragma once

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cwchar>
#include <cwctype>
#include <string>
#include <vector>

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
    int syncDirection = 0;  // 0=none, 1=upload, 2=download
    int64_t estimatedInFlightBytes = 0;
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

    int64_t effectiveDirtyBytes = m.localDirtyBytes;
    if (m.localDirtyBytes > 0 && m.estimatedInFlightBytes > 0) {
        int64_t minRemaining = (std::max<int64_t>)(1, m.localDirtyBytes / 12);
        effectiveDirtyBytes = (std::max)(minRemaining, m.localDirtyBytes - m.estimatedInFlightBytes);
    }

    double ratioRemaining = 1.0;
    if (peaks.peakLocalDirtyBytes > 0 && effectiveDirtyBytes > 0) {
        ratioRemaining = static_cast<double>(effectiveDirtyBytes) /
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
    const bool activeUploadSync = (m.syncRunning && m.syncDirection == 1);
    if (m.dirtyCount > 0 || m.localDirtyBytes > 0 || activeUploadSync) {
        peaks.ResetDownload();
        out.state = SyncVisualState::Uploading;
        out.leftFill = 1.0f;
        out.rightFill = (m.dirtyCount > 0 || m.localDirtyBytes > 0)
                            ? ComputeUploadRightFill(m, peaks)
                            : 0.85f;

        if (m.dirtyCount > 0 || m.localDirtyBytes > 0) {
            int displayCount = m.dirtyCount > 0 ? m.dirtyCount : 1;
            if (m.serverReachable || activeUploadSync) {
                out.statusText = m.showCount ? (L"Uploading (" + std::to_wstring(displayCount) + L")")
                                             : L"Uploading";
            } else {
                out.statusText = m.showCount ? (L"Offline (" + std::to_wstring(displayCount) + L")")
                                             : L"Pending Upload";
            }
        } else {
            out.statusText = L"Finishing upload...";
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

        int64_t effectiveRemoteDirty = m.remoteDirtyBytes;
        if (m.remoteDirtyBytes > 0 && m.estimatedInFlightBytes > 0) {
            int64_t minRem = (std::max<int64_t>)(1, m.remoteDirtyBytes / 12);
            effectiveRemoteDirty = (std::max)(minRem, m.remoteDirtyBytes - m.estimatedInFlightBytes);
        }

        float left = 0.15f;
        if (peaks.peakRemoteDirtyBytes > 0 && effectiveRemoteDirty > 0) {
            double rem = static_cast<double>(effectiveRemoteDirty) /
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
        int pendingDlCount = 0;
        if (m.sparseCount > 0) {
            pendingDlCount = m.sparseCount;
        } else if (m.syncRunning && m.syncItemsTotal > m.syncItemsCompleted) {
            pendingDlCount = m.syncItemsTotal - m.syncItemsCompleted;
        } else if (m.syncRunning && m.syncItemsTotal > 0) {
            pendingDlCount = m.syncItemsTotal;
        }
        if (m.showCount && pendingDlCount > 0) {
            out.statusText = (m.manualSyncRunning ? L"Syncing (" : L"Catching up (") +
                             std::to_wstring(pendingDlCount) + L")";
        } else if (m.showCount && m.syncRunning && m.syncItemsCompleted > 0) {
            out.statusText = (m.manualSyncRunning ? L"Syncing (" : L"Catching up (") +
                             std::to_wstring(m.syncItemsCompleted) + L" done)";
        } else {
            out.statusText = m.manualSyncRunning ? L"Syncing..." : L"Catching up...";
        }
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

inline const wchar_t *DescribeConflictSyncState(int syncState) {
    switch (syncState) {
        case 11:
        case 15:
        case 17:
        case 25:
        case 29:
        case 46:
        case 49:
            return L"Deleted on Server";
        case 34:
        case 35:
        case 36:
        case 37:
        case 50:
        case 51:
        case 52:
        case 53:
            return L"Deleted Locally";
        case 1:
        case 3:
        case 4:
        case 8:
        case 10:
        case 13:
        case 14:
        case 18:
        case 19:
        case 22:
        case 23:
        case 24:
        case 26:
        case 27:
        case 31:
        case 33:
            return L"File vs Folder";
        case 6:
        case 7:
        case 9:
        case 12:
        case 20:
        case 21:
        case 28:
        case 30:
        case 32:
        case 39:
        case 44:
            return L"Modified Both";
        default:
            return L"Version Conflict";
    }
}

inline bool IsConflictSafeForKeepLatest(int syncState) {
    switch (syncState) {
        case 11:
        case 15:
        case 17:
        case 25:
        case 29:
        case 46:
        case 49:
        case 34:
        case 35:
        case 36:
        case 37:
        case 50:
        case 51:
        case 52:
        case 53:
        case 1:
        case 3:
        case 4:
        case 8:
        case 10:
        case 13:
        case 14:
        case 18:
        case 19:
        case 22:
        case 23:
        case 24:
        case 26:
        case 27:
        case 31:
        case 33:
            return false;
        default:
            return true;
    }
}

struct TransferEstimate {
    double bytesPerSec = 0.0;
    double etaSeconds = -1.0;
};

struct TransferRateEstimator {
    bool initialized = false;
    int direction = 0;  // 0=none, 1=upload, 2=download
    int64_t prevBytes = 0;
    int64_t prevTransferredBytes = 0;
    uint64_t prevTickMs = 0;
    double ewmaBytesPerSec = 0.0;

    void Reset() {
        initialized = false;
        direction = 0;
        prevBytes = 0;
        prevTransferredBytes = 0;
        prevTickMs = 0;
        ewmaBytesPerSec = 0.0;
    }

    void AccumulateRateSample(int64_t deltaBytes, double dtSec) {
        if (deltaBytes > 0 && dtSec > 0.0) {
            double inst = static_cast<double>(deltaBytes) / dtSec;
            ewmaBytesPerSec =
                (ewmaBytesPerSec <= 0.0) ? inst : (0.35 * inst + 0.65 * ewmaBytesPerSec);
        }
    }

    double ComputeEta(int64_t remainingBytes, int itemsCompleted, int itemsTotal,
                      double elapsedSec) const {
        if (remainingBytes > 0 && ewmaBytesPerSec > 512.0) {
            return static_cast<double>(remainingBytes) / ewmaBytesPerSec;
        }
        if (itemsTotal > itemsCompleted && itemsCompleted > 0 && elapsedSec >= 0.4) {
            double secPerItem = elapsedSec / static_cast<double>(itemsCompleted);
            return static_cast<double>(itemsTotal - itemsCompleted) * secPerItem;
        }
        return -1.0;
    }

    TransferEstimate Update(int dir, int64_t remainingBytes, uint64_t nowTickMs) {
        if (dir == 0 || remainingBytes <= 0) {
            Reset();
            return TransferEstimate{};
        }

        if (!initialized || dir != direction) {
            initialized = true;
            direction = dir;
            prevBytes = remainingBytes;
            prevTransferredBytes = 0;
            prevTickMs = nowTickMs;
            ewmaBytesPerSec = 0.0;
            return TransferEstimate{};
        }

        if (nowTickMs <= prevTickMs) {
            return {ewmaBytesPerSec,
                    (ewmaBytesPerSec > 512.0) ? (remainingBytes / ewmaBytesPerSec) : -1.0};
        }

        double dt = static_cast<double>(nowTickMs - prevTickMs) / 1000.0;
        if (dt >= 0.4) {
            int64_t delta = prevBytes - remainingBytes;
            AccumulateRateSample(delta, dt);
            prevBytes = remainingBytes;
            prevTickMs = nowTickMs;
        }

        double eta = (ewmaBytesPerSec > 512.0) ? (remainingBytes / ewmaBytesPerSec) : -1.0;
        return {ewmaBytesPerSec, eta};
    }

    TransferEstimate UpdateWithProgress(int dir, int64_t remainingBytes,
                                        int64_t transferredBytesTotal, uint64_t nowTickMs,
                                        int itemsCompleted = 0, int itemsTotal = 0,
                                        double elapsedSec = 0.0,
                                        double liveSmbBytesPerSec = 0.0) {
        if (dir == 0 ||
            (remainingBytes <= 0 && transferredBytesTotal <= 0 && itemsTotal <= 0 &&
             liveSmbBytesPerSec <= 0.0)) {
            Reset();
            return TransferEstimate{};
        }

        if (!initialized || dir != direction) {
            initialized = true;
            direction = dir;
            prevBytes = remainingBytes;
            prevTransferredBytes = transferredBytesTotal;
            prevTickMs = nowTickMs;
            ewmaBytesPerSec = (liveSmbBytesPerSec > 512.0) ? liveSmbBytesPerSec : 0.0;
            return {ewmaBytesPerSec,
                    ComputeEta(remainingBytes, itemsCompleted, itemsTotal, elapsedSec)};
        }

        if (nowTickMs > prevTickMs) {
            double dt = static_cast<double>(nowTickMs - prevTickMs) / 1000.0;
            if (dt >= 0.25) {
                int64_t deltaRem = (prevBytes > 0 && remainingBytes >= 0 &&
                                    prevBytes > remainingBytes)
                                       ? (prevBytes - remainingBytes)
                                       : 0;
                int64_t deltaXfer = (transferredBytesTotal > prevTransferredBytes)
                                        ? (transferredBytesTotal - prevTransferredBytes)
                                        : 0;
                int64_t delta = (std::max)(deltaRem, deltaXfer);
                if (liveSmbBytesPerSec > 512.0) {
                    ewmaBytesPerSec = (ewmaBytesPerSec <= 0.0)
                                          ? liveSmbBytesPerSec
                                          : (0.45 * liveSmbBytesPerSec + 0.55 * ewmaBytesPerSec);
                } else {
                    AccumulateRateSample(delta, dt);
                }
                prevBytes = remainingBytes;
                prevTransferredBytes = transferredBytesTotal;
                prevTickMs = nowTickMs;
            }
        }

        return {ewmaBytesPerSec,
                ComputeEta(remainingBytes, itemsCompleted, itemsTotal, elapsedSec)};
    }
};

inline std::wstring FormatTransferSpeedMbps(double bytesPerSec) {
    if (!std::isfinite(bytesPerSec) || bytesPerSec <= 0.0) {
        return L"";
    }
    double mbps = bytesPerSec / (1024.0 * 1024.0);
    wchar_t buf[32]{};
    const size_t cap = sizeof(buf) / sizeof(buf[0]);
    if (mbps < 0.05) {
        return L"<0.1 MB/s";
    }
    if (mbps >= 100.0) {
        std::swprintf(buf, cap, L"%.0f MB/s", mbps);
    } else {
        std::swprintf(buf, cap, L"%.1f MB/s", mbps);
    }
    return buf;
}

inline std::wstring FormatDynamicEta(double etaSeconds) {
    if (!std::isfinite(etaSeconds) || etaSeconds < 0.0) {
        return L"";
    }
    long long totalSec = static_cast<long long>(std::llround(etaSeconds));
    if (totalSec < 1) totalSec = 1;

    wchar_t buf[48]{};
    const size_t cap = sizeof(buf) / sizeof(buf[0]);
    if (totalSec < 60) {
        std::swprintf(buf, cap, L"%llds", totalSec);
    } else if (totalSec < 3600) {
        long long m = totalSec / 60;
        long long s = totalSec % 60;
        if (s == 0) {
            std::swprintf(buf, cap, L"%lldm", m);
        } else {
            std::swprintf(buf, cap, L"%lldm %llds", m, s);
        }
    } else {
        long long h = totalSec / 3600;
        long long m = (totalSec % 3600) / 60;
        long long s = totalSec % 60;
        if (h < 10 && s > 0) {
            std::swprintf(buf, cap, L"%lldh %lldm %llds", h, m, s);
        } else {
            std::swprintf(buf, cap, L"%lldh %lldm", h, m);
        }
    }
    return buf;
}

inline std::wstring BuildTransferTagText(bool showSpeed, bool showEta, double bytesPerSec,
                                         double etaSeconds) {
    std::wstring sp = showSpeed ? FormatTransferSpeedMbps(bytesPerSec) : L"";
    std::wstring eta = showEta ? FormatDynamicEta(etaSeconds) : L"";
    if (!sp.empty() && !eta.empty()) {
        return sp + L" \u2022 " + eta;
    }
    if (!sp.empty()) {
        return sp;
    }
    if (!eta.empty()) {
        return L"ETA " + eta;
    }
    return L"";
}

inline std::vector<std::wstring> CollapseRedundantUncRoots(
    const std::vector<std::wstring> &paths) {
    std::vector<std::wstring> unique;
    unique.reserve(paths.size());
    for (const auto &raw : paths) {
        std::wstring norm = NormalizeUncPath(raw);
        if (norm.size() < 5 || norm[0] != L'\\' || norm[1] != L'\\') {
            continue;
        }
        bool dup = false;
        for (const auto &existing : unique) {
            if (EqualsInsensitive(existing, norm)) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            unique.push_back(std::move(norm));
        }
    }

    std::stable_sort(unique.begin(), unique.end(),
                     [](const std::wstring &a, const std::wstring &b) {
                         return a.size() < b.size();
                     });

    std::vector<std::wstring> out;
    out.reserve(unique.size());
    for (const auto &candidate : unique) {
        bool covered = false;
        for (const auto &kept : out) {
            if (IsUncPathUnderPrefix(candidate, kept)) {
                covered = true;
                break;
            }
        }
        if (!covered) {
            out.push_back(candidate);
        }
    }
    return out;
}

inline bool ShouldIgnoreWatchFileName(const std::wstring &relPath) {
    if (relPath.empty()) {
        return false;
    }
    size_t slash = relPath.find_last_of(L"\\/");
    std::wstring name = (slash == std::wstring::npos) ? relPath : relPath.substr(slash + 1);
    if (name.empty()) {
        return false;
    }
    if (name.size() >= 2 && name[0] == L'~' && name[1] == L'$') {
        return true;
    }

    std::wstring lower;
    lower.reserve(name.size());
    for (wchar_t ch : name) {
        lower.push_back(static_cast<wchar_t>(std::towlower(ch)));
    }

    if (lower == L"desktop.ini" || lower == L"thumbs.db") {
        return true;
    }

    auto hasSuffix = [&](const wchar_t *suffix, size_t suffixLen) {
        return lower.size() >= suffixLen &&
               lower.compare(lower.size() - suffixLen, suffixLen, suffix) == 0;
    };
    if (hasSuffix(L".tmp", 4) || hasSuffix(L".part", 5) || hasSuffix(L".crdownload", 11)) {
        return true;
    }
    return false;
}

inline bool ParseSlowLinkLatencyMs(const std::wstring &rawValue, int &outLatencyMs) {
    if (rawValue.empty()) {
        return false;
    }
    std::wstring lower;
    lower.reserve(rawValue.size());
    for (wchar_t ch : rawValue) {
        lower.push_back(static_cast<wchar_t>(std::towlower(ch)));
    }

    const std::wstring key = L"latency";
    size_t pos = 0;
    while ((pos = lower.find(key, pos)) != std::wstring::npos) {
        bool leftOk = (pos == 0) ||
                      (!std::iswalnum(lower[pos - 1]) && lower[pos - 1] != L'_');
        size_t after = pos + key.size();
        if (leftOk) {
            while (after < lower.size() && std::iswspace(lower[after])) {
                ++after;
            }
            if (after < lower.size() && lower[after] == L'=') {
                ++after;
                while (after < lower.size() && std::iswspace(lower[after])) {
                    ++after;
                }
                if (after < lower.size() && std::iswdigit(lower[after])) {
                    long long val = 0;
                    while (after < lower.size() && std::iswdigit(lower[after])) {
                        val = val * 10 + (lower[after] - L'0');
                        if (val > 600000LL) {
                            val = 600000LL;
                        }
                        ++after;
                    }
                    if (val >= 1) {
                        outLatencyMs = static_cast<int>(val);
                        return true;
                    }
                    return false;
                }
            }
        }
        pos += key.size();
    }
    return false;
}

inline std::wstring FormatSlowLinkLatencyValue(int latencyMs) {
    int clamped = (std::max)(1, latencyMs);
    return L"Latency=" + std::to_wstring(clamped);
}

inline std::wstring FormatSmbRttStatus(const std::wstring &host, bool reachable, double rttMs) {
    if (host.empty()) {
        return L"No SMB share host detected";
    }
    if (!reachable) {
        return host + L": Unreachable (timeout)";
    }
    double clamped = (std::isfinite(rttMs) && rttMs >= 0.0) ? rttMs : 0.0;
    long long ms = static_cast<long long>(std::llround(clamped));
    const wchar_t *tier = L"High Latency / Relay";
    if (clamped < 15.0) {
        tier = L"LAN / Direct";
    } else if (clamped <= 35.0) {
        tier = L"Fast / Online";
    } else if (clamped <= 90.0) {
        tier = L"VPN / Slow-Link";
    }

    wchar_t buf[256]{};
    const size_t cap = sizeof(buf) / sizeof(buf[0]);
    std::swprintf(buf, cap, L"%ls: %lld ms (%ls)", host.c_str(), ms, tier);
    return buf;
}

inline std::wstring FormatSyncErrorFriendly(uint32_t err) {
    if (err == 0u) {
        return L"";
    }
    switch (err) {
        case 0x80070005u:
        case 5u:
            return L"Access denied (0x80070005)";
        case 0x80070057u:
        case 87u:
            return L"Invalid sync parameter (0x80070057)";
        case 0x80070035u:
        case 53u:
            return L"Network path not found (0x80070035)";
        case 0x800704CFu:
        case 1231u:
            return L"Network unreachable (0x800704CF)";
        case 0x80070020u:
        case 32u:
            return L"File in use by another app (0x80070020)";
        case 0x800710FEu:
        case 4350u:
            return L"Share currently offline (0x800710FE)";
        case 0x800704C7u:
        case 1223u:
        case 0x80004004u:
            return L"Sync cancelled (0x800704C7)";
        default: {
            wchar_t buf[64]{};
            const size_t cap = sizeof(buf) / sizeof(buf[0]);
            std::swprintf(buf, cap, L"Error 0x%08X", static_cast<unsigned>(err));
            return buf;
        }
    }
}

inline bool ParseSemVer(const std::wstring &tag, int &major, int &minor, int &patch) {
    major = 0;
    minor = 0;
    patch = 0;
    size_t i = 0;
    while (i < tag.size() && std::iswspace(tag[i])) {
        ++i;
    }
    if (i < tag.size() && (tag[i] == L'v' || tag[i] == L'V')) {
        ++i;
    }
    size_t end = tag.size();
    while (end > i && std::iswspace(tag[end - 1])) {
        --end;
    }
    if (i >= end) {
        return false;
    }

    int parts[3]{0, 0, 0};
    for (int partIdx = 0; partIdx < 3; ++partIdx) {
        if (i >= end || !std::iswdigit(tag[i])) {
            return false;
        }
        long long val = 0;
        while (i < end && std::iswdigit(tag[i])) {
            val = val * 10 + (tag[i] - L'0');
            if (val > 999999LL) {
                return false;
            }
            ++i;
        }
        parts[partIdx] = static_cast<int>(val);
        if (partIdx < 2) {
            if (i >= end || tag[i] != L'.') {
                return false;
            }
            ++i;
        }
    }

    if (i < end && tag[i] != L'-' && tag[i] != L'+') {
        return false;
    }

    major = parts[0];
    minor = parts[1];
    patch = parts[2];
    return true;
}

inline int CompareSemVer(const std::wstring &a, const std::wstring &b) {
    int aMaj = 0, aMin = 0, aPat = 0;
    int bMaj = 0, bMin = 0, bPat = 0;
    if (!ParseSemVer(a, aMaj, aMin, aPat) || !ParseSemVer(b, bMaj, bMin, bPat)) {
        return 0;
    }
    if (aMaj != bMaj) return (aMaj < bMaj) ? -1 : 1;
    if (aMin != bMin) return (aMin < bMin) ? -1 : 1;
    if (aPat != bPat) return (aPat < bPat) ? -1 : 1;
    return 0;
}

inline bool ExtractTopLevelJsonStringField(const std::string &json, const char *fieldName,
                                           std::string &outVal) {
    outVal.clear();
    if (!fieldName || !*fieldName) {
        return false;
    }
    const size_t n = json.size();
    int depth = 0;
    size_t i = 0;

    auto skipWs = [&]() {
        while (i < n && (json[i] == ' ' || json[i] == '\t' || json[i] == '\r' || json[i] == '\n')) {
            ++i;
        }
    };
    auto readString = [&](std::string &out) -> bool {
        if (i >= n || json[i] != '"') return false;
        ++i;
        out.clear();
        while (i < n) {
            char ch = json[i++];
            if (ch == '"') {
                return true;
            }
            if (ch == '\\' && i < n) {
                char esc = json[i++];
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    default: out.push_back(esc); break;
                }
            } else {
                out.push_back(ch);
            }
        }
        return false;
    };

    while (i < n) {
        skipWs();
        if (i >= n) break;
        char ch = json[i];
        if (ch == '{' || ch == '[') {
            ++depth;
            ++i;
        } else if (ch == '}' || ch == ']') {
            --depth;
            ++i;
        } else if (ch == '"') {
            std::string str;
            if (!readString(str)) {
                return false;
            }
            if (depth == 1) {
                size_t saved = i;
                skipWs();
                if (i < n && json[i] == ':' && str == fieldName) {
                    ++i;
                    skipWs();
                    if (i < n && json[i] == '"') {
                        return readString(outVal);
                    }
                    return false;
                }
                i = saved;
            }
        } else {
            ++i;
        }
    }
    return false;
}

inline bool ParseGitHubLatestReleaseJson(const std::string &json, std::wstring &outTag,
                                         std::wstring &outUrl) {
    outTag.clear();
    outUrl.clear();

    std::string rawTag;
    if (!ExtractTopLevelJsonStringField(json, "tag_name", rawTag) || rawTag.empty()) {
        return false;
    }
    for (unsigned char ch : rawTag) {
        if (ch >= 0x80) return false;
        outTag.push_back(static_cast<wchar_t>(ch));
    }

    int maj = 0, min_ = 0, pat = 0;
    if (!ParseSemVer(outTag, maj, min_, pat)) {
        outTag.clear();
        return false;
    }

    const std::wstring trustedPrefix = L"https://github.com/TylerHats/SyncCrest/";
    const std::wstring fallbackUrl = L"https://github.com/TylerHats/SyncCrest/releases";
    std::string rawUrl;
    if (ExtractTopLevelJsonStringField(json, "html_url", rawUrl) && !rawUrl.empty()) {
        std::wstring candUrl;
        bool asciiOk = true;
        for (unsigned char ch : rawUrl) {
            if (ch < 0x21 || ch >= 0x7F) {
                asciiOk = false;
                break;
            }
            candUrl.push_back(static_cast<wchar_t>(ch));
        }
        if (asciiOk && candUrl.size() > trustedPrefix.size() &&
            candUrl.compare(0, trustedPrefix.size(), trustedPrefix) == 0) {
            outUrl = std::move(candUrl);
            return true;
        }
    }

    outUrl = fallbackUrl;
    return true;
}

struct SyncActivityRecord {
    std::wstring timeText;
    std::wstring trigger;
    uint64_t durationMs = 0;
    uint32_t errorCode = 0;
    bool cancelled = false;
    std::wstring detail;
};

inline std::wstring FormatDurationCompact(uint64_t durationMs) {
    wchar_t buf[48]{};
    const size_t cap = sizeof(buf) / sizeof(buf[0]);
    if (durationMs < 1000ULL) {
        std::swprintf(buf, cap, L"%llu ms", static_cast<unsigned long long>(durationMs));
        return buf;
    }
    if (durationMs < 60000ULL) {
        double secs = static_cast<double>(durationMs) / 1000.0;
        std::swprintf(buf, cap, L"%.1f s", secs);
        return buf;
    }
    uint64_t totalSec = (durationMs + 500ULL) / 1000ULL;
    uint64_t mins = totalSec / 60ULL;
    uint64_t secs = totalSec % 60ULL;
    if (secs == 0ULL) {
        std::swprintf(buf, cap, L"%llum", static_cast<unsigned long long>(mins));
    } else {
        std::swprintf(buf, cap, L"%llum %llus", static_cast<unsigned long long>(mins),
                      static_cast<unsigned long long>(secs));
    }
    return buf;
}

inline std::wstring FormatActivityOutcome(uint32_t errorCode, bool cancelled) {
    if (cancelled) {
        return L"Cancelled";
    }
    if (errorCode == 0u) {
        return L"OK";
    }
    return FormatSyncErrorFriendly(errorCode);
}

inline std::wstring FormatActivityLine(const SyncActivityRecord &rec) {
    std::wstring line;
    if (!rec.timeText.empty()) {
        line += L"[" + rec.timeText + L"] ";
    }
    line += rec.trigger.empty() ? L"Sync" : rec.trigger;
    line += L" | " + FormatDurationCompact(rec.durationMs);
    line += L" | " + FormatActivityOutcome(rec.errorCode, rec.cancelled);
    if (!rec.detail.empty()) {
        line += L" | " + rec.detail;
    }
    return line;
}

}  // namespace synccrest
