#include <cassert>
#include <cmath>
#include <iostream>

#include "../src/app/sync_logic.h"
#include "../src/core/json_lite.h"
#include "../src/core/lz4_codec.h"
#include "../src/core/pin_dedup.h"
#include "../src/core/protocol.h"
#include "../src/core/tunnel_tuner.h"
#include "../src/core/turnbuckle_protocol.h"

using namespace synccrest;
using namespace synccrest::core;

static void TestPathHelpers() {
    assert(NormalizeUncPath(L"  //100.64.0.1/RedirectedFolders/alice/  ") ==
           L"\\\\100.64.0.1\\RedirectedFolders\\alice");
    assert(ExtractUncHost(L"\\\\100.64.0.1\\RedirectedFolders\\alice\\Desktop") ==
           L"100.64.0.1");
    assert(ExtractUncShareRoot(L"\\\\100.64.0.1\\RedirectedFolders\\alice\\Desktop") ==
           L"\\\\100.64.0.1\\RedirectedFolders");

    assert(IsUncPathUnderPrefix(L"\\\\Srv\\Share\\Users\\Alice\\Doc.docx",
                                L"\\\\srv\\share\\users\\alice"));
    assert(!IsUncPathUnderPrefix(L"\\\\Srv\\Share\\Users\\Alice2\\Doc.docx",
                                 L"\\\\srv\\share\\users\\alice"));
    assert(IsUncPathUnderPrefix(L"\\\\Srv\\Share\\Users\\Alice", L""));
}

static void TestCscDisabledAndNoShares() {
    PeakTracker peaks;
    SyncRawMetrics m{};
    m.cscEnabled = false;
    m.cscActive = false;

    auto res = ComputeVisualMetrics(m, peaks);
    assert(res.state == SyncVisualState::CscDisabled);
    assert(res.statusText == L"Offline Files Off");
    assert(!res.hasConflicts);

    m.cscEnabled = true;
    m.cscActive = true;
    m.totalItems = 0;
    res = ComputeVisualMetrics(m, peaks);
    assert(res.state == SyncVisualState::NoShares);
    assert(res.statusText == L"No Offline Files");
}

static void TestUploadingRedArcBehavior() {
    PeakTracker peaks;
    SyncRawMetrics m{};
    m.cscEnabled = true;
    m.cscActive = true;
    m.totalItems = 25;
    m.serverReachable = true;
    m.connectMode = ConnectMode::SlowLink;

    m.dirtyCount = 10;
    auto r1 = ComputeVisualMetrics(m, peaks);
    assert(r1.state == SyncVisualState::Uploading);
    assert(std::fabs(r1.leftFill - 1.0f) < 1e-4f);
    assert(std::fabs(r1.rightFill - 0.15f) < 1e-4f);
    assert(r1.statusText == L"Uploading (10)");

    m.dirtyCount = 5;
    auto r2 = ComputeVisualMetrics(m, peaks);
    assert(r2.state == SyncVisualState::Uploading);
    assert(std::fabs(r2.leftFill - 1.0f) < 1e-4f);
    assert(std::fabs(r2.rightFill - 0.50f) < 1e-4f);

    m.dirtyCount = 1;
    auto r3 = ComputeVisualMetrics(m, peaks);
    assert(r3.state == SyncVisualState::Uploading);
    assert(std::fabs(r3.rightFill - 0.85f) < 1e-4f);

    m.serverReachable = false;
    m.dirtyCount = 3;
    auto r4 = ComputeVisualMetrics(m, peaks);
    assert(r4.state == SyncVisualState::Uploading);
    assert(r4.statusText == L"Offline (3)");

    m.serverReachable = true;
    m.dirtyCount = 0;
    auto r5 = ComputeVisualMetrics(m, peaks);
    assert(r5.state == SyncVisualState::Synced);
    assert(std::fabs(r5.leftFill - 1.0f) < 1e-4f);
    assert(std::fabs(r5.rightFill - 1.0f) < 1e-4f);
    assert(r5.statusText == L"Synced");
}

static void TestCatchingUpYellowArcBehavior() {
    PeakTracker peaks;
    SyncRawMetrics m{};
    m.cscEnabled = true;
    m.cscActive = true;
    m.totalItems = 10;
    m.awaitingInitialCatchUp = true;
    m.serverReachable = false;

    auto w1 = ComputeVisualMetrics(m, peaks);
    assert(w1.state == SyncVisualState::OfflineWaiting);
    assert(std::fabs(w1.rightFill - 1.0f) < 1e-4f);
    assert(w1.leftFill > 0.05f && w1.leftFill < 0.25f);
    assert(w1.statusText == L"Waiting for VPN");

    m.serverReachable = true;
    m.syncRunning = true;
    m.syncElapsedSec = 0.0;
    auto y1 = ComputeVisualMetrics(m, peaks);
    assert(y1.state == SyncVisualState::CatchingUp);
    assert(std::fabs(y1.rightFill - 1.0f) < 1e-4f);

    m.syncElapsedSec = 6.0;
    auto y2 = ComputeVisualMetrics(m, peaks);
    assert(y2.state == SyncVisualState::CatchingUp);
    assert(y2.leftFill > y1.leftFill);
    assert(y2.leftFill <= 0.88f + 1e-4f);

    // COM item progress blending while downloading
    m.syncItemsTotal = 10;
    m.syncItemsCompleted = 6;
    auto y3 = ComputeVisualMetrics(m, peaks);
    assert(y3.state == SyncVisualState::CatchingUp);
    assert(std::fabs(y3.leftFill - 0.60f) < 1e-4f);

    m.syncRunning = false;
    m.awaitingInitialCatchUp = false;
    m.syncItemsTotal = 0;
    m.syncItemsCompleted = 0;
    auto done = ComputeVisualMetrics(m, peaks);
    assert(done.state == SyncVisualState::Synced);
    assert(std::fabs(done.leftFill - 1.0f) < 1e-4f);
    assert(std::fabs(done.rightFill - 1.0f) < 1e-4f);
}

static void TestByteBasedUploadAndDownloadProgress() {
    PeakTracker peaks;
    SyncRawMetrics m{};
    m.cscEnabled = true;
    m.cscActive = true;
    m.totalItems = 4;
    m.serverReachable = true;

    m.dirtyCount = 1;
    m.localDirtyBytes = 1000;
    auto u1 = ComputeVisualMetrics(m, peaks);
    assert(std::fabs(u1.rightFill - 0.15f) < 1e-4f);

    m.localDirtyBytes = 300;
    auto u2 = ComputeVisualMetrics(m, peaks);
    assert(std::fabs(u2.rightFill - 0.70f) < 1e-4f);

    m.dirtyCount = 0;
    m.localDirtyBytes = 0;
    m.remoteDirtyBytes = 2000;
    auto d1 = ComputeVisualMetrics(m, peaks);
    assert(d1.state == SyncVisualState::CatchingUp);
    assert(std::fabs(d1.leftFill - 0.12f) < 1e-4f);
    assert(std::fabs(d1.rightFill - 1.0f) < 1e-4f);

    m.remoteDirtyBytes = 500;
    auto d2 = ComputeVisualMetrics(m, peaks);
    assert(d2.state == SyncVisualState::CatchingUp);
    assert(std::fabs(d2.leftFill - 0.75f) < 1e-4f);
}

static void TestPausedAndConflictCues() {
    PeakTracker peaks;
    SyncRawMetrics m{};
    m.cscEnabled = true;
    m.cscActive = true;
    m.totalItems = 12;
    m.serverReachable = true;
    m.isPaused = true;

    auto p1 = ComputeVisualMetrics(m, peaks);
    assert(p1.state == SyncVisualState::Paused);
    assert(std::fabs(p1.leftFill - 1.0f) < 1e-4f);
    assert(std::fabs(p1.rightFill - 1.0f) < 1e-4f);
    assert(p1.statusText == L"Paused");
    assert(!p1.hasConflicts);

    m.dirtyCount = 4;
    m.conflictCount = 2;
    auto p2 = ComputeVisualMetrics(m, peaks);
    assert(p2.state == SyncVisualState::Paused);
    assert(p2.hasConflicts);
    assert(p2.statusText == L"Paused (4)");
    assert(p2.rightFill >= 0.15f && p2.rightFill <= 0.85f);

    m.isPaused = false;
    auto u1 = ComputeVisualMetrics(m, peaks);
    assert(u1.state == SyncVisualState::Uploading);
    assert(u1.hasConflicts);

    m.dirtyCount = 0;
    auto c1 = ComputeVisualMetrics(m, peaks);
    assert(c1.state == SyncVisualState::Conflict);
    assert(c1.hasConflicts);
    assert(c1.statusText == L"Conflict (2)");

    m.showCount = false;
    auto c2 = ComputeVisualMetrics(m, peaks);
    assert(c2.state == SyncVisualState::Conflict);
    assert(c2.statusText == L"Sync Conflict");
}

static void TestTransferRateAndDynamicEta() {
    TransferRateEstimator est;
    // Initial sample establishes baseline with no speed/ETA yet
    auto e0 = est.Update(1, 100LL * 1024 * 1024, 1000);
    assert(e0.bytesPerSec == 0.0);
    assert(e0.etaSeconds < 0.0);

    // 10 MB transferred in 1.0s -> 10 MB/s, ~9s remaining
    auto e1 = est.Update(1, 90LL * 1024 * 1024, 2000);
    assert(e1.bytesPerSec > 9.5 * 1024 * 1024 && e1.bytesPerSec < 10.5 * 1024 * 1024);
    assert(e1.etaSeconds > 8.5 && e1.etaSeconds < 9.5);

    assert(FormatTransferSpeedMbps(12.4 * 1024 * 1024) == L"12.4 MB/s");
    assert(FormatTransferSpeedMbps(10240.0) == L"<0.1 MB/s");
    assert(FormatDynamicEta(42.0) == L"42s");
    assert(FormatDynamicEta(252.0) == L"4m 12s");
    assert(FormatDynamicEta(300.0) == L"5m");
    assert(FormatDynamicEta(4325.0) == L"1h 12m 5s");
    assert(FormatDynamicEta(43200.0) == L"12h 0m");

    assert(BuildTransferTagText(false, false, 10e6, 30.0).empty());
    assert(BuildTransferTagText(true, false, 10.0 * 1024 * 1024, 30.0) == L"10.0 MB/s");
    assert(BuildTransferTagText(false, true, 10.0 * 1024 * 1024, 95.0) == L"ETA 1m 35s");
    assert(BuildTransferTagText(true, true, 10.0 * 1024 * 1024, 42.0) == L"10.0 MB/s \u2022 42s");

    // Direction change or reset clears state
    est.Reset();
    auto e2 = est.Update(2, 50LL * 1024 * 1024, 3000);
    assert(e2.bytesPerSec == 0.0);
}

static void TestConflictSubtypesAndSafety() {
    assert(std::wstring(DescribeConflictSyncState(12)) == L"Modified Both");
    assert(std::wstring(DescribeConflictSyncState(15)) == L"Deleted on Server");
    assert(std::wstring(DescribeConflictSyncState(36)) == L"Deleted Locally");
    assert(std::wstring(DescribeConflictSyncState(1)) == L"File vs Folder");
    assert(IsConflictSafeForKeepLatest(12) == true);
    assert(IsConflictSafeForKeepLatest(15) == false);
    assert(IsConflictSafeForKeepLatest(36) == false);
    assert(IsConflictSafeForKeepLatest(1) == false);
}

static void TestCollapseRedundantUncRoots() {
    std::vector<std::wstring> in1 = {
        L"\\\\srv\\share\\Users\\Alice\\Docs\\",
        L"//SRV/Share/users/alice",
        L"\\\\srv\\share\\Users\\Alice2",
        L"  \\\\srv\\share\\Users\\Alice\\Desktop  ",
        L"C:\\not\\unc\\ignored",
    };
    auto out1 = CollapseRedundantUncRoots(in1);
    assert(out1.size() == 2);
    assert(EqualsInsensitive(out1[0], L"\\\\srv\\share\\Users\\Alice"));
    assert(EqualsInsensitive(out1[1], L"\\\\srv\\share\\Users\\Alice2"));

    std::vector<std::wstring> in2 = {
        L"\\\\srv\\share\\Users\\Alice",
        L"\\\\srv\\share",
        L"\\\\SRV\\SHARE\\",
    };
    auto out2 = CollapseRedundantUncRoots(in2);
    assert(out2.size() == 1);
    assert(EqualsInsensitive(out2[0], L"\\\\srv\\share"));
}

static void TestWatchFilterAndPolicyHelpers() {
    assert(ShouldIgnoreWatchFileName(L"Docs\\~$Quarterly.xlsx"));
    assert(ShouldIgnoreWatchFileName(L"~$Report.docx"));
    assert(ShouldIgnoreWatchFileName(L"sub\\save123.TMP"));
    assert(ShouldIgnoreWatchFileName(L"download.part"));
    assert(ShouldIgnoreWatchFileName(L"installer.crdownload"));
    assert(ShouldIgnoreWatchFileName(L"Desktop\\DESKTOP.INI"));
    assert(ShouldIgnoreWatchFileName(L"Photos\\Thumbs.db"));
    assert(!ShouldIgnoreWatchFileName(L"Docs\\Quarterly.xlsx"));
    assert(!ShouldIgnoreWatchFileName(L"temp.txt"));

    int lat = 0;
    assert(ParseSlowLinkLatencyMs(L"Latency=1", lat) && lat == 1);
    assert(ParseSlowLinkLatencyMs(L"Throughput=3000, latency = 150", lat) && lat == 150);
    assert(ParseSlowLinkLatencyMs(L"LATENCY=80, Throughput=1000", lat) && lat == 80);
    assert(!ParseSlowLinkLatencyMs(L"Throughput=3000", lat));
    assert(!ParseSlowLinkLatencyMs(L"MyLatency=45", lat));
    assert(!ParseSlowLinkLatencyMs(L"Latency=0", lat));
    assert(!ParseSlowLinkLatencyMs(L"Latency=-5", lat));

    assert(FormatSlowLinkLatencyValue(1) == L"Latency=1");
    assert(FormatSlowLinkLatencyValue(150) == L"Latency=150");
    assert(FormatSlowLinkLatencyValue(0) == L"Latency=1");
}

static void TestRttAndSyncErrorFormatting() {
    assert(FormatSmbRttStatus(L"", false, 0.0) == L"No SMB share host detected");
    assert(FormatSmbRttStatus(L"100.64.0.10", false, 0.0) ==
           L"100.64.0.10: Unreachable (timeout)");
    assert(FormatSmbRttStatus(L"100.64.0.10", true, 3.4) ==
           L"100.64.0.10: 3 ms (LAN / Direct)");
    assert(FormatSmbRttStatus(L"100.64.0.10", true, 22.6) ==
           L"100.64.0.10: 23 ms (Fast / Online)");
    assert(FormatSmbRttStatus(L"100.64.0.10", true, 64.2) ==
           L"100.64.0.10: 64 ms (VPN / Slow-Link)");
    assert(FormatSmbRttStatus(L"100.64.0.10", true, 142.8) ==
           L"100.64.0.10: 143 ms (High Latency / Relay)");

    assert(FormatSyncErrorFriendly(0u).empty());
    assert(FormatSyncErrorFriendly(0x80070005u) == L"Access denied (0x80070005)");
    assert(FormatSyncErrorFriendly(0x80070057u) == L"Invalid sync parameter (0x80070057)");
    assert(FormatSyncErrorFriendly(0x80070035u) == L"Network path not found (0x80070035)");
    assert(FormatSyncErrorFriendly(0x800704CFu) == L"Network unreachable (0x800704CF)");
    assert(FormatSyncErrorFriendly(0x80070020u) == L"File in use by another app (0x80070020)");
    assert(FormatSyncErrorFriendly(0x800710FEu) == L"Share currently offline (0x800710FE)");
    assert(FormatSyncErrorFriendly(0x800704C7u) == L"Sync cancelled (0x800704C7)");
    assert(FormatSyncErrorFriendly(0x80070002u) == L"Error 0x80070002");
}

static void TestSemVerAndReleaseParsing() {
    int maj = -1, min_ = -1, pat = -1;
    assert(ParseSemVer(L"v1.3.0", maj, min_, pat) && maj == 1 && min_ == 3 && pat == 0);
    assert(ParseSemVer(L"1.2.10", maj, min_, pat) && maj == 1 && min_ == 2 && pat == 10);
    assert(ParseSemVer(L"V2.0.1-beta.1+build7", maj, min_, pat) && maj == 2 && min_ == 0 && pat == 1);
    assert(!ParseSemVer(L"", maj, min_, pat));
    assert(!ParseSemVer(L"v1.3", maj, min_, pat));
    assert(!ParseSemVer(L"v1.3.0abc", maj, min_, pat));

    assert(CompareSemVer(L"1.2.0", L"v1.3.0") < 0);
    assert(CompareSemVer(L"v1.3.0", L"1.2.9") > 0);
    assert(CompareSemVer(L"v1.3.0", L"1.3.0") == 0);
    assert(CompareSemVer(L"invalid", L"1.3.0") == 0);

    std::wstring tag, url;
    const std::string validJson =
        R"({"url":"https://api.github.com/...", "body":"\"tag_name\":\"v9.9.9\"", "tag_name":"v1.3.0", "html_url":"https:\/\/github.com\/TylerHats\/SyncCrest\/releases\/tag\/v1.3.0"})";
    assert(ParseGitHubLatestReleaseJson(validJson, tag, url));
    assert(tag == L"v1.3.0");
    assert(url == L"https://github.com/TylerHats/SyncCrest/releases/tag/v1.3.0");

    const std::string spoofedUrlJson =
        R"({"tag_name":"v1.4.0", "html_url":"https://evil.example.com/SyncCrest/v1.4.0"})";
    assert(ParseGitHubLatestReleaseJson(spoofedUrlJson, tag, url));
    assert(tag == L"v1.4.0");
    assert(url == L"https://github.com/TylerHats/SyncCrest/releases");

    assert(!ParseGitHubLatestReleaseJson(R"({"html_url":"https://github.com/TylerHats/SyncCrest/releases/tag/v1.3.0"})", tag, url));
    assert(!ParseGitHubLatestReleaseJson(R"({"tag_name":"not-a-ver"})", tag, url));
}

static void TestDurationAndActivityFormatting() {
    assert(FormatDurationCompact(0) == L"0 ms");
    assert(FormatDurationCompact(250) == L"250 ms");
    assert(FormatDurationCompact(1420) == L"1.4 s");
    assert(FormatDurationCompact(72000) == L"1m 12s");
    assert(FormatDurationCompact(120000) == L"2m");

    SyncActivityRecord okRec{L"21:45:02", L"Instant Upload", 1350, 0, false, L"3 paths"};
    assert(FormatActivityLine(okRec) == L"[21:45:02] Instant Upload | 1.4 s | OK | 3 paths");

    SyncActivityRecord cancelRec{L"21:46:10", L"Manual Sync", 400, 0x800704C7u, true, L""};
    assert(FormatActivityLine(cancelRec) == L"[21:46:10] Manual Sync | 400 ms | Cancelled");

    SyncActivityRecord errRec{L"21:47:00", L"VPN / Reconnect", 5000, 0x800704CFu, false, L"Retry"};
    assert(FormatActivityLine(errRec) == L"[21:47:00] VPN / Reconnect | 5.0 s | Network unreachable (0x800704CF) | Retry");
}

static void TestCatchingUpCountsAndProgressRate() {
    PeakTracker peaks;
    SyncRawMetrics m{};
    m.cscEnabled = true;
    m.cscActive = true;
    m.totalItems = 12;
    m.serverReachable = true;
    m.showCount = true;

    m.sparseCount = 3;
    auto c1 = ComputeVisualMetrics(m, peaks);
    assert(c1.state == SyncVisualState::CatchingUp);
    assert(c1.statusText == L"Catching up (3)");

    m.sparseCount = 0;
    m.syncRunning = true;
    m.manualSyncRunning = true;
    m.syncItemsTotal = 6;
    m.syncItemsCompleted = 2;
    auto c2 = ComputeVisualMetrics(m, peaks);
    assert(c2.state == SyncVisualState::CatchingUp);
    assert(c2.statusText == L"Syncing (4)");

    m.showCount = false;
    auto c3 = ComputeVisualMetrics(m, peaks);
    assert(c3.statusText == L"Syncing...");

    m.showCount = true;
    m.manualSyncRunning = false;
    m.syncItemsTotal = 0;
    m.syncItemsCompleted = 0;
    auto c4 = ComputeVisualMetrics(m, peaks);
    assert(c4.statusText == L"Catching up...");

    // Processed count shown when CSC leaves itemsTotal unset (total <= completed)
    m.syncItemsTotal = 0;
    m.syncItemsCompleted = 3;
    auto c5 = ComputeVisualMetrics(m, peaks);
    assert(c5.state == SyncVisualState::CatchingUp);
    assert(c5.statusText == L"Catching up (3 done)");

    // Active upload with 0 dirty items left stays Uploading (never flashes CatchingUp)
    SyncRawMetrics u{};
    u.cscEnabled = true;
    u.cscActive = true;
    u.totalItems = 10;
    u.serverReachable = true;
    u.syncRunning = true;
    u.syncDirection = 1;
    auto uFin = ComputeVisualMetrics(u, peaks);
    assert(uFin.state == SyncVisualState::Uploading);
    assert(uFin.statusText == L"Finishing upload...");

    // Single-file in-flight bytes advance upload rightFill smoothly
    PeakTracker uPeaks;
    SyncRawMetrics u1{};
    u1.cscEnabled = true;
    u1.cscActive = true;
    u1.totalItems = 10;
    u1.serverReachable = true;
    u1.dirtyCount = 1;
    u1.localDirtyBytes = 10LL * 1024 * 1024;
    auto uf0 = ComputeVisualMetrics(u1, uPeaks);
    u1.estimatedInFlightBytes = 5LL * 1024 * 1024;
    auto uf1 = ComputeVisualMetrics(u1, uPeaks);
    assert(uf1.rightFill > uf0.rightFill);
    assert(std::fabs(uf1.rightFill - 0.5f) < 1e-3f);

    // Live SMB PDH throughput yields instant rate + countdown ETA mid-file
    TransferRateEstimator liveEst;
    auto l0 = liveEst.UpdateWithProgress(1, 20LL * 1024 * 1024, 0, 1000, 0, 1, 0.0,
                                           2.0 * 1024 * 1024);
    assert(l0.bytesPerSec > 1.9 * 1024 * 1024 && l0.bytesPerSec < 2.1 * 1024 * 1024);
    assert(l0.etaSeconds > 9.9 && l0.etaSeconds < 10.1);
    auto l1 = liveEst.UpdateWithProgress(1, 16LL * 1024 * 1024, 0, 2000, 0, 1, 1.0,
                                           2.0 * 1024 * 1024);
    assert(l1.etaSeconds > 7.9 && l1.etaSeconds < 8.1);

    // Progress estimator when CSC leaves remainingBytes == 0 during pulls
    TransferRateEstimator est;
    auto p0 = est.UpdateWithProgress(2, 0, 0, 1000, 0, 4, 0.0);
    assert(p0.bytesPerSec == 0.0);
    assert(p0.etaSeconds < 0.0);

    // 4 MB transferred in 1.0s, 1 of 4 items done in 1.0s -> ~4 MB/s, ~3s ETA
    auto p1 = est.UpdateWithProgress(2, 0, 4LL * 1024 * 1024, 2000, 1, 4, 1.0);
    assert(p1.bytesPerSec > 3.9 * 1024 * 1024 && p1.bytesPerSec < 4.1 * 1024 * 1024);
    assert(p1.etaSeconds > 2.9 && p1.etaSeconds < 3.1);

    // Hybrid remainingBytes + transferredBytesTotal
    est.Reset();
    auto h0 = est.UpdateWithProgress(2, 10LL * 1024 * 1024, 0, 1000, 0, 2, 0.0);
    assert(h0.bytesPerSec == 0.0);
    auto h1 = est.UpdateWithProgress(2, 8LL * 1024 * 1024, 2LL * 1024 * 1024, 2000, 1, 2, 1.0);
    assert(h1.bytesPerSec > 1.9 * 1024 * 1024 && h1.bytesPerSec < 2.1 * 1024 * 1024);
    assert(h1.etaSeconds > 3.9 && h1.etaSeconds < 4.1);
}

static void TestJsonLite() {
    std::string raw = R"({"ok":true,"n":42,"neg":-7,"pi":3.14,"s":"hello \"world\"\n\u0041","arr":[1,2,{"k":"v"}]})";
    JsonValue v;
    std::string err;
    assert(ParseJson(raw, v, &err));
    assert(v.IsObject());
    assert(v.GetBool("ok") == true);
    assert(v.GetInt("n") == 42);
    assert(v.GetInt("neg") == -7);
    assert(std::fabs(v.GetDouble("pi") - 3.14) < 1e-6);
    assert(v.GetString("s") == "hello \"world\"\nA");
    const JsonValue *arr = v.Get("arr");
    assert(arr && arr->IsArray() && arr->arrayVal.size() == 3);
    assert(arr->arrayVal[2].GetString("k") == "v");

    std::string ser = SerializeJson(v, false);
    JsonValue roundtrip;
    assert(ParseJson(ser, roundtrip));
    assert(roundtrip.GetInt("n") == 42);
    assert(roundtrip.GetString("s") == "hello \"world\"\nA");

    // Deep nesting guard
    std::string deep(200, '[');
    deep.append(200, ']');
    JsonValue bad;
    assert(!ParseJson(deep, bad, &err));
    // Trailing garbage rejected
    assert(!ParseJson("{\"a\":1} garbage", bad));
    // Malformed strings / commas / unicode escapes rejected
    assert(!ParseJson("{\"a\":\"unterminated", bad));
    assert(!ParseJson("{\"a\":1,}", bad));
    assert(!ParseJson("[1,2,]", bad));
    assert(!ParseJson("{\"a\":\"\\uZZZZ\"}", bad));
}

static void TestLz4Codec() {
    std::string text;
    for (int i = 0; i < 200; ++i) {
        text += "SyncCrest high-speed delta stream line ";
        text += std::to_string(i % 7);
        text += "\n";
    }
    std::vector<uint8_t> comp, decomp;
    assert(Lz4CompressBlock(reinterpret_cast<const uint8_t *>(text.data()), text.size(), comp));
    assert(ShouldSendCompressed(text.size(), comp.size()));
    assert(comp.size() < text.size() / 2);
    assert(Lz4DecompressBlock(comp.data(), comp.size(), text.size(), decomp));
    assert(decomp.size() == text.size());
    assert(std::memcmp(decomp.data(), text.data(), text.size()) == 0);

    // Tiny buffer roundtrip
    const char *tiny = "abc";
    assert(Lz4CompressBlock(reinterpret_cast<const uint8_t *>(tiny), 3, comp));
    assert(!ShouldSendCompressed(3, comp.size()));
    assert(Lz4DecompressBlock(comp.data(), comp.size(), 3, decomp));
    assert(decomp.size() == 3 && std::memcmp(decomp.data(), tiny, 3) == 0);

    // Empty buffer
    assert(Lz4CompressBlock(nullptr, 0, comp));
    assert(comp.empty());
    assert(Lz4DecompressBlock(nullptr, 0, 0, decomp));

    // Incompressible pseudo-random buffer roundtrip (16 KB)
    std::vector<uint8_t> randBuf(16384);
    uint32_t rng = 0x12345678u;
    for (auto &b : randBuf) {
        rng = rng * 1664525u + 1013904223u;
        b = static_cast<uint8_t>(rng >> 24);
    }
    assert(Lz4CompressBlock(randBuf.data(), randBuf.size(), comp));
    assert(!ShouldSendCompressed(randBuf.size(), comp.size()));
    assert(Lz4DecompressBlock(comp.data(), comp.size(), randBuf.size(), decomp));
    assert(decomp == randBuf);

    // Skip-compression heuristics
    assert(ShouldSkipCompression("archive.ZIP"));
    assert(ShouldSkipCompression("video.mp4"));
    assert(ShouldSkipCompression("report.docx"));
    assert(!ShouldSkipCompression("notes.txt"));
    assert(!ShouldSkipCompression("data.csv"));

    // Malformed compressed input safety checks
    const uint8_t truncLit[] = {0xF0};  // 15 + extra byte literal length missing
    assert(!Lz4DecompressBlock(truncLit, sizeof(truncLit), 64, decomp));
    const uint8_t zeroOff[] = {0x10, 'A', 0x00, 0x00};  // offset == 0 invalid
    assert(!Lz4DecompressBlock(zeroOff, sizeof(zeroOff), 64, decomp));
    const uint8_t badOff[] = {0x10, 'A', 0x05, 0x00};  // offset > output pos
    assert(!Lz4DecompressBlock(badOff, sizeof(badOff), 64, decomp));
    const uint8_t overrun[] = {0x50, 'A', 'B', 'C', 'D', 'E'};  // 5 bytes into max 2
    assert(!Lz4DecompressBlock(overrun, sizeof(overrun), 2, decomp));
}

static void TestTunnelTuner() {
    // Relayed / metered
    TunnelMetrics relay{120.0, 2.0 * 1024 * 1024, true, true, true, 0.0};
    TunnelProfile pr = ComputeTunnelProfile(relay);
    assert(pr.chunkSizeBytes == 256u * 1024u);
    assert(pr.maxConcurrentStreams == 3u);
    assert(pr.enableCompression == true);

    // High-latency VPN
    TunnelMetrics hiVpn{85.0, 10.0 * 1024 * 1024, true, false, false, 0.0};
    TunnelProfile ph = ComputeTunnelProfile(hiVpn);
    assert(ph.chunkSizeBytes == 512u * 1024u);
    assert(ph.maxConcurrentStreams == 8u);
    assert(ph.enableCompression == true);

    // Fast LAN
    TunnelMetrics lan{1.5, 120.0 * 1024 * 1024, false, false, false, 0.0};
    TunnelProfile pl = ComputeTunnelProfile(lan);
    assert(pl.chunkSizeBytes == 4u * 1024u * 1024u);
    assert(pl.maxConcurrentStreams == 8u);
    assert(pl.enableCompression == false);

    // Manual override with clamping
    TunnelManualOverrides ov{TunnelTuningMode::Manual, 99999, 99, false};
    TunnelProfile pm = ComputeTunnelProfile(relay, ov);
    assert(pm.chunkSizeBytes == 8192u * 1024u);
    assert(pm.maxConcurrentStreams == 16u);
    assert(pm.enableCompression == false);
}

static void TestPinDedup() {
    std::vector<std::wstring> pins = {
        L"C:\\Users\\alex\\SyncCrest\\Documents\\Work\\Report.docx",
        L"C:/Users/alex/SyncCrest/Documents/",
        L"C:\\Users\\alex\\SyncCrest\\Documents2\\Keep.txt",
        L"c:\\users\\alex\\synccrest\\documents\\sub",
        L"C:\\Users\\alex\\SyncCrest\\Pictures\\Trip"
    };
    auto dedup = DeduplicatePinnedPaths(pins);
    assert(dedup.size() == 3);
    assert(dedup[0] == L"C:\\Users\\alex\\SyncCrest\\Documents");
    assert(dedup[1] == L"C:\\Users\\alex\\SyncCrest\\Pictures\\Trip");
    assert(dedup[2] == L"C:\\Users\\alex\\SyncCrest\\Documents2\\Keep.txt");

    std::vector<std::wstring> edge = {L"", L"   ", L"C:\\A\\", L"c:/a/sub", L"C:\\A2\\file.txt"};
    auto edgeDedup = DeduplicatePinnedPaths(edge);
    assert(edgeDedup.size() == 2);
    assert(edgeDedup[0] == L"C:\\A");
    assert(edgeDedup[1] == L"C:\\A2\\file.txt");
}

static void TestProtocolFraming() {
    JsonValue j = JsonValue::MakeObject();
    j["shareId"] = "home";
    j["cursor"] = static_cast<int64_t>(12345);
    std::string big(1024, 'A');
    j["pad"] = big;

    WireFrame f = BuildJsonFrame(FrameType::TreeDelta, 77, j, FLAG_END_STREAM, true);
    assert((f.header.flags & FLAG_LZ4) != 0);
    assert((f.header.flags & FLAG_END_STREAM) != 0);

    std::vector<uint8_t> bytes = SerializeWireFrame(f);
    assert(bytes.size() == kFrameHeaderSize + f.payload.size());
    FrameHeader decodedHdr;
    assert(DecodeFrameHeader(bytes.data(), decodedHdr));
    assert(decodedHdr.type == FrameType::TreeDelta);
    assert(decodedHdr.streamId == 77u);
    assert(decodedHdr.payloadLen == f.payload.size());

    JsonValue outJ;
    assert(DecodeJsonFrame(f, outJ));
    assert(outJ.GetString("shareId") == "home");
    assert(outJ.GetInt("cursor") == 12345);

    // Path traversal & NTFS reserved device name checks
    assert(IsSafeRelativePath("Documents/report.docx"));
    assert(IsSafeRelativePath("sub\\file.txt"));
    assert(!IsSafeRelativePath(""));
    assert(!IsSafeRelativePath("../secret"));
    assert(!IsSafeRelativePath("a/../../b"));
    assert(!IsSafeRelativePath("/etc/passwd"));
    assert(!IsSafeRelativePath("C:foo"));
    assert(!IsSafeRelativePath("a\\b:ads"));
    assert(!IsSafeRelativePath("CON"));
    assert(!IsSafeRelativePath("dir/nul.txt"));
    assert(!IsSafeRelativePath("COM1"));
    assert(!IsSafeRelativePath("lpt9.log"));
    assert(!IsSafeRelativePath("folder/badname."));
    assert(!IsSafeRelativePath("folder/badname "));
    assert(!IsSafeRelativePath("a/b*c.txt"));
    assert(!IsSafeRelativePath("a/b?c.txt"));
    assert(!IsSafeRelativePath(std::string("a\x01b.txt", 7)));

    // Header validation & LZ4 bomb protection
    FrameHeader badHdr{};
    std::vector<uint8_t> badMagic(kFrameHeaderSize, 0);
    assert(!DecodeFrameHeader(badMagic.data(), badHdr));

    FrameHeader hugeHdr{};
    hugeHdr.type = FrameType::ChunkData;
    hugeHdr.flags = 0;
    hugeHdr.streamId = 1;
    hugeHdr.payloadLen = kMaxFramePayload + 1u;
    uint8_t hugeHdrBytes[kFrameHeaderSize]{};
    EncodeFrameHeader(hugeHdr, hugeHdrBytes);
    assert(!DecodeFrameHeader(hugeHdrBytes, badHdr));

    WireFrame bombFrame;
    bombFrame.header.type = FrameType::ChunkData;
    bombFrame.header.flags = FLAG_LZ4;
    uint32_t hugeRaw = kMaxFramePayload + 1024u;
    bombFrame.payload.resize(8, 0);
    WriteLe32(bombFrame.payload.data(), hugeRaw);
    std::vector<uint8_t> unwrapped;
    assert(!UnwrapFramePayload(bombFrame, unwrapped));

    WireFrame shortLz4;
    shortLz4.header.type = FrameType::ChunkData;
    shortLz4.header.flags = FLAG_LZ4;
    shortLz4.payload = {1, 2};
    assert(!UnwrapFramePayload(shortLz4, unwrapped));
}

static void TestTurnBuckleProtocol() {
    std::string hello = BuildTbHelloRequest(1, "SyncCrest", "2.0.0");
    assert(!hello.empty() && hello.back() == '\n');
    JsonValue hj;
    assert(ParseJson(hello.substr(0, hello.size() - 1), hj));
    assert(hj.GetString("type") == "hello");
    assert(hj.GetInt("protocol_version") == 1);

    std::string eventLine =
        R"({"type":"event","event":"state_changed","state":"connected","profile_name":"Corp","transport_mode":"relay","rtt_ms":95.2,"is_metered":true,"routes":["10.0.0.0/8","100.64.0.0/10"]})";
    TbParsedMessage msg;
    assert(ParseTbMessageLine(eventLine, msg));
    assert(msg.kind == TbMsgKind::Event);
    assert(msg.eventName == "state_changed");

    TurnBuckleSnapshot snap;
    ApplyTbStatusFields(msg.raw, snap);
    assert(snap.IsConnected());
    assert(snap.IsRelayed());
    assert(snap.isMetered);
    assert(snap.profileName == "Corp");
    assert(snap.routes.size() == 2);

    std::string targetLine =
        R"({"id":5,"type":"target_status","host":"fileserver","port":9443,"routed":true,"reachable":true,"rtt_ms":24.0,"reason":""})";
    assert(ParseTbMessageLine(targetLine, msg));
    assert(msg.kind == TbMsgKind::TargetStatus);
    TurnBuckleTargetStatus ts = ParseTbTargetStatus(msg.raw);
    assert(ts.routedByTunnel && ts.reachable && ts.port == 9443);
}

int main() {
    TestPathHelpers();
    TestCscDisabledAndNoShares();
    TestUploadingRedArcBehavior();
    TestCatchingUpYellowArcBehavior();
    TestByteBasedUploadAndDownloadProgress();
    TestPausedAndConflictCues();
    TestTransferRateAndDynamicEta();
    TestCatchingUpCountsAndProgressRate();
    TestConflictSubtypesAndSafety();
    TestCollapseRedundantUncRoots();
    TestWatchFilterAndPolicyHelpers();
    TestRttAndSyncErrorFormatting();
    TestSemVerAndReleaseParsing();
    TestDurationAndActivityFormatting();
    TestJsonLite();
    TestLz4Codec();
    TestTunnelTuner();
    TestPinDedup();
    TestProtocolFraming();
    TestTurnBuckleProtocol();
    std::cout << "All sync_logic & core unit tests passed!" << std::endl;
    return 0;
}
