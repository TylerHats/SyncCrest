#include <cassert>
#include <cmath>
#include <iostream>

#include "../src/app/sync_logic.h"

using namespace synccrest;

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

int main() {
    TestPathHelpers();
    TestCscDisabledAndNoShares();
    TestUploadingRedArcBehavior();
    TestCatchingUpYellowArcBehavior();
    TestByteBasedUploadAndDownloadProgress();
    TestPausedAndConflictCues();
    std::cout << "All sync_logic unit tests passed!" << std::endl;
    return 0;
}
