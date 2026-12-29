#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <sddl.h>
#include <shellapi.h>

#include <cstdio>
#include <string>
#include <vector>

#include "../app/settings.h"
#include "../common/app_info.h"
#include "../common/csc_helper.h"
#include "../common/svc_ipc.h"
#include "../common/turnbuckle_client.h"
#include "../core/json_lite.h"
#include "../server/server_config.h"
#include "../server/sync_server.h"

namespace synccrest {

namespace {

SERVICE_STATUS g_svcStatus{};
SERVICE_STATUS_HANDLE g_svcStatusHandle = nullptr;
HANDLE g_stopEvent = nullptr;
HANDLE g_pipeThread = nullptr;
TurnBuckleClient g_tbClient;
server::SyncServer g_syncServer;
CRITICAL_SECTION g_stateCs{};
core::TurnBuckleSnapshot g_latestTb;
int g_operatingMode = MODE_CSC;

std::string WideToUtf8Svc(const std::wstring &s) {
    if (s.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()),
                                nullptr, 0, nullptr, nullptr);
    if (n <= 0) return "";
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()),
                        &out[0], n, nullptr, nullptr);
    return out;
}

void ReportServiceState(DWORD state, DWORD win32ExitCode = NO_ERROR, DWORD waitHint = 0) {
    static DWORD checkPoint = 1;
    g_svcStatus.dwCurrentState = state;
    g_svcStatus.dwWin32ExitCode = win32ExitCode;
    g_svcStatus.dwWaitHint = waitHint;
    if (state == SERVICE_START_PENDING) {
        g_svcStatus.dwControlsAccepted = 0;
    } else {
        g_svcStatus.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    }
    if (state == SERVICE_RUNNING || state == SERVICE_STOPPED) {
        g_svcStatus.dwCheckPoint = 0;
    } else {
        g_svcStatus.dwCheckPoint = checkPoint++;
    }
    if (g_svcStatusHandle) {
        SetServiceStatus(g_svcStatusHandle, &g_svcStatus);
    }
}

DWORD WINAPI ServiceCtrlHandlerEx(DWORD control, DWORD /*eventType*/, LPVOID /*eventData*/,
                                  LPVOID /*context*/) {
    switch (control) {
        case SERVICE_CONTROL_STOP:
        case SERVICE_CONTROL_SHUTDOWN:
            ReportServiceState(SERVICE_STOP_PENDING, NO_ERROR, 5000);
            if (g_stopEvent) SetEvent(g_stopEvent);
            return NO_ERROR;
        case SERVICE_CONTROL_INTERROGATE:
            return NO_ERROR;
        default:
            return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

bool IsPipeClientAdmin(HANDLE pipe) {
    if (!ImpersonateNamedPipeClient(pipe)) {
        return false;
    }
    BOOL isAdmin = FALSE;
    BOOL isSystem = FALSE;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID adminSid = nullptr;
    PSID sysSid = nullptr;
    if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminSid)) {
        CheckTokenMembership(nullptr, adminSid, &isAdmin);
        FreeSid(adminSid);
    }
    if (AllocateAndInitializeSid(&ntAuth, 1, SECURITY_LOCAL_SYSTEM_RID,
                                 0, 0, 0, 0, 0, 0, 0, &sysSid)) {
        CheckTokenMembership(nullptr, sysSid, &isSystem);
        FreeSid(sysSid);
    }
    RevertToSelf();
    return (isAdmin != FALSE) || (isSystem != FALSE);
}

std::string HandlePipeCommand(const std::string &line, bool callerIsAdmin) {
    core::JsonValue req;
    core::JsonValue resp = core::JsonValue::MakeObject();
    if (!core::ParseJson(line, req) || !req.IsObject()) {
        resp["ok"] = false;
        resp["error"] = "invalid_json";
        return core::SerializeJson(resp, false) + "\n";
    }

    std::string cmd = req.GetString("cmd");
    resp["ok"] = true;

    if (cmd == "get_service_status") {
        AdminSettings adm = LoadAdminSettings();
        core::TurnBuckleSnapshot tb;
        EnterCriticalSection(&g_stateCs);
        tb = g_latestTb;
        LeaveCriticalSection(&g_stateCs);

        resp["version"] = WideToUtf8Svc(APP_VERSION_STR);
        resp["operating_mode"] = adm.operatingMode;
        resp["server_headless"] = adm.serverHeadless;
        resp["turnbuckle_state"] = core::TurnBuckleStateToString(tb.state);
        resp["turnbuckle_profile"] = tb.profileName;
        resp["turnbuckle_transport"] = tb.transportMode;
        resp["turnbuckle_rtt_ms"] = tb.rttMs;
        resp["turnbuckle_metered"] = tb.isMetered;
    } else if (cmd == "get_turnbuckle_status") {
        core::TurnBuckleSnapshot tb;
        EnterCriticalSection(&g_stateCs);
        tb = g_latestTb;
        LeaveCriticalSection(&g_stateCs);
        resp["state"] = core::TurnBuckleStateToString(tb.state);
        resp["profile_name"] = tb.profileName;
        resp["transport_mode"] = tb.transportMode;
        resp["rtt_ms"] = tb.rttMs;
        resp["is_metered"] = tb.isMetered;
    } else if (cmd == "reload_server_config") {
        if (!callerIsAdmin) {
            resp["ok"] = false;
            resp["error"] = "access_denied";
            return core::SerializeJson(resp, false) + "\n";
        }
        AdminSettings adm = LoadAdminSettings();
        g_operatingMode = adm.operatingMode;
        g_tbClient.UpdateConfig(adm.turnBuckleEnabled, adm.turnBucklePipeName);
        if (adm.operatingMode == synccrest::MODE_SERVER) {
            server::ServerConfig sc = server::LoadServerConfig();
            if (g_syncServer.IsRunning()) {
                g_syncServer.ReloadConfig(sc);
            } else {
                std::string srvErr;
                g_syncServer.Start(sc, srvErr);
            }
        } else if (g_syncServer.IsRunning()) {
            g_syncServer.Stop();
        }
        resp["reloaded"] = true;
    } else if (cmd == "trigger_reindex") {
        if (!callerIsAdmin) {
            resp["ok"] = false;
            resp["error"] = "access_denied";
            return core::SerializeJson(resp, false) + "\n";
        }
        g_syncServer.TriggerReindex();
        resp["reindexing"] = true;
    } else if (cmd == "get_server_metrics") {
        server::ServerMetrics m = g_syncServer.GetMetrics();
        resp["running"] = g_syncServer.IsRunning();
        resp["listen_port"] = m.listenPort;
        resp["tls_fingerprint"] = m.tlsFingerprint;
        resp["connected_clients"] = m.connectedClients;
        resp["bytes_sent"] = static_cast<int64_t>(m.bytesSent);
        resp["bytes_recv"] = static_cast<int64_t>(m.bytesRecv);
    } else {
        resp["ok"] = false;
        resp["error"] = "unknown_cmd";
    }
    return core::SerializeJson(resp, false) + "\n";
}

bool OverlappedPipeRead(HANDLE pipe, void *buf, DWORD len, DWORD &outRead,
                        HANDLE stopEvt, DWORD timeoutMs) {
    outRead = 0;
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) return false;
    BOOL ok = ReadFile(pipe, buf, len, &outRead, &ov);
    if (!ok) {
        if (GetLastError() == ERROR_IO_PENDING) {
            HANDLE waits[2] = {ov.hEvent, stopEvt};
            DWORD w = WaitForMultipleObjects(2, waits, FALSE, timeoutMs);
            if (w != WAIT_OBJECT_0) {
                CancelIo(pipe);
                DWORD dummy = 0;
                GetOverlappedResult(pipe, &ov, &dummy, TRUE);
                CloseHandle(ov.hEvent);
                return false;
            }
            if (!GetOverlappedResult(pipe, &ov, &outRead, FALSE)) {
                CloseHandle(ov.hEvent);
                return false;
            }
        } else {
            CloseHandle(ov.hEvent);
            return false;
        }
    }
    CloseHandle(ov.hEvent);
    return outRead > 0;
}

bool OverlappedPipeWrite(HANDLE pipe, const void *buf, DWORD len,
                         HANDLE stopEvt, DWORD timeoutMs) {
    DWORD sent = 0;
    const auto *p = static_cast<const BYTE *>(buf);
    while (sent < len) {
        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov.hEvent) return false;
        DWORD wr = 0;
        BOOL ok = WriteFile(pipe, p + sent, len - sent, &wr, &ov);
        if (!ok) {
            if (GetLastError() == ERROR_IO_PENDING) {
                HANDLE waits[2] = {ov.hEvent, stopEvt};
                DWORD w = WaitForMultipleObjects(2, waits, FALSE, timeoutMs);
                if (w != WAIT_OBJECT_0) {
                    CancelIo(pipe);
                    DWORD dummy = 0;
                    GetOverlappedResult(pipe, &ov, &dummy, TRUE);
                    CloseHandle(ov.hEvent);
                    return false;
                }
                if (!GetOverlappedResult(pipe, &ov, &wr, FALSE)) {
                    CloseHandle(ov.hEvent);
                    return false;
                }
            } else {
                CloseHandle(ov.hEvent);
                return false;
            }
        }
        CloseHandle(ov.hEvent);
        if (wr == 0) return false;
        sent += wr;
    }
    return true;
}

DWORD WINAPI PipeServerThreadProc(LPVOID /*param*/) {
    // Allow SYSTEM & Admins full control, Authenticated Users read/write for status queries.
    PSECURITY_DESCRIPTOR sd = nullptr;
    ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)",
        SDDL_REVISION_1, &sd, nullptr);
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    while (WaitForSingleObject(g_stopEvent, 0) != WAIT_OBJECT_0) {
        HANDLE pipe = CreateNamedPipeW(
            SVC_PIPE_NAME,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            65536, 65536, 0,
            sd ? &sa : nullptr);
        if (pipe == INVALID_HANDLE_VALUE) {
            WaitForSingleObject(g_stopEvent, 500);
            continue;
        }

        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        BOOL connected = ConnectNamedPipe(pipe, &ov);
        if (!connected) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                HANDLE waits[2] = {ov.hEvent, g_stopEvent};
                DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
                if (w != WAIT_OBJECT_0) {
                    CancelIo(pipe);
                    DWORD dummy = 0;
                    GetOverlappedResult(pipe, &ov, &dummy, TRUE);
                    CloseHandle(ov.hEvent);
                    CloseHandle(pipe);
                    break;
                }
            } else if (err != ERROR_PIPE_CONNECTED) {
                CloseHandle(ov.hEvent);
                CloseHandle(pipe);
                continue;
            }
        }
        CloseHandle(ov.hEvent);

        std::string req;
        char buf[4096]{};
        DWORD rd = 0;
        while (OverlappedPipeRead(pipe, buf, sizeof(buf), rd, g_stopEvent, 3000)) {
            req.append(buf, rd);
            if (req.find('\n') != std::string::npos || req.size() > 65536u) {
                break;
            }
        }
        size_t nl = req.find('\n');
        if (nl != std::string::npos) req.resize(nl);
        if (!req.empty()) {
            bool callerAdmin = IsPipeClientAdmin(pipe);
            std::string reply = HandlePipeCommand(req, callerAdmin);
            OverlappedPipeWrite(pipe, reply.data(), static_cast<DWORD>(reply.size()),
                                g_stopEvent, 3000);
        }
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }

    if (sd) LocalFree(sd);
    return 0;
}

VOID WINAPI ServiceMain(DWORD /*argc*/, LPWSTR * /*argv*/) {
    InitializeCriticalSection(&g_stateCs);
    g_svcStatusHandle = RegisterServiceCtrlHandlerExW(SVC_NAME, ServiceCtrlHandlerEx, nullptr);
    if (!g_svcStatusHandle) {
        DeleteCriticalSection(&g_stateCs);
        return;
    }

    g_svcStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    ReportServiceState(SERVICE_START_PENDING, NO_ERROR, 3000);

    g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_stopEvent) {
        ReportServiceState(SERVICE_STOPPED, GetLastError());
        DeleteCriticalSection(&g_stateCs);
        return;
    }

    AdminSettings adm = LoadAdminSettings();
    g_operatingMode = adm.operatingMode;

    g_tbClient.Start(
        adm.turnBuckleEnabled, adm.turnBucklePipeName,
        [](const core::TurnBuckleSnapshot &tb) {
            EnterCriticalSection(&g_stateCs);
            g_latestTb = tb;
            LeaveCriticalSection(&g_stateCs);
        });

    if (g_operatingMode == MODE_SERVER) {
        std::string srvErr;
        g_syncServer.Start(server::LoadServerConfig(), srvErr);
    }

    g_pipeThread = CreateThread(nullptr, 0, PipeServerThreadProc, nullptr, 0, nullptr);
    ReportServiceState(SERVICE_RUNNING);

    WaitForSingleObject(g_stopEvent, INFINITE);

    g_syncServer.Stop();
    g_tbClient.Stop();
    if (g_pipeThread) {
        WaitForSingleObject(g_pipeThread, 3000);
        CloseHandle(g_pipeThread);
        g_pipeThread = nullptr;
    }
    CloseHandle(g_stopEvent);
    g_stopEvent = nullptr;
    DeleteCriticalSection(&g_stateCs);
    ReportServiceState(SERVICE_STOPPED);
}

int PrintServiceStatusCli() {
    core::JsonValue req = core::JsonValue::MakeObject();
    req["cmd"] = "get_service_status";
    core::JsonValue resp;
    if (!SendSvcIpcRequest(req, resp)) {
        std::printf("{\"running\":false,\"error\":\"service_pipe_unreachable\"}\n");
        return 1;
    }
    std::string out = core::SerializeJson(resp, true);
    std::printf("%s\n", out.c_str());
    return 0;
}

}  // namespace

}  // namespace synccrest

int WINAPI wWinMain(HINSTANCE, HINSTANCE, LPWSTR, int) {
    synccrest::HardenProcessDllSearchPath();

    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    bool wantStatus = false;
    bool wantConsole = false;
    for (int i = 1; i < argc; ++i) {
        if (_wcsicmp(argv[i], L"--status") == 0) wantStatus = true;
        if (_wcsicmp(argv[i], L"--console") == 0) wantConsole = true;
    }
    if (argv) LocalFree(argv);

    if (wantStatus) {
        return synccrest::PrintServiceStatusCli();
    }

    if (wantConsole) {
        InitializeCriticalSection(&synccrest::g_stateCs);
        synccrest::g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        synccrest::AdminSettings adm = synccrest::LoadAdminSettings();
        synccrest::g_tbClient.Start(
            adm.turnBuckleEnabled, adm.turnBucklePipeName,
            [](const synccrest::core::TurnBuckleSnapshot &tb) {
                EnterCriticalSection(&synccrest::g_stateCs);
                synccrest::g_latestTb = tb;
                LeaveCriticalSection(&synccrest::g_stateCs);
            });
        if (adm.operatingMode == synccrest::MODE_SERVER) {
            std::string srvErr;
            synccrest::g_syncServer.Start(synccrest::server::LoadServerConfig(), srvErr);
        }
        synccrest::g_pipeThread =
            CreateThread(nullptr, 0, synccrest::PipeServerThreadProc, nullptr, 0, nullptr);
        WaitForSingleObject(synccrest::g_stopEvent, INFINITE);
        synccrest::g_syncServer.Stop();
        synccrest::g_tbClient.Stop();
        if (synccrest::g_pipeThread) {
            WaitForSingleObject(synccrest::g_pipeThread, 3000);
            CloseHandle(synccrest::g_pipeThread);
        }
        CloseHandle(synccrest::g_stopEvent);
        DeleteCriticalSection(&synccrest::g_stateCs);
        return 0;
    }

    SERVICE_TABLE_ENTRYW table[2] = {
        {const_cast<LPWSTR>(synccrest::SVC_NAME), synccrest::ServiceMain},
        {nullptr, nullptr}
    };
    if (!StartServiceCtrlDispatcherW(table)) {
        return static_cast<int>(GetLastError());
    }
    return 0;
}
