#pragma once

#include <windows.h>
#include <string>

#include "app_info.h"
#include "../core/json_lite.h"

namespace synccrest {

inline bool SendSvcIpcRequest(const core::JsonValue &req, core::JsonValue &outResp,
                              DWORD timeoutMs = 2500) {
    std::string wire = core::SerializeJson(req, false) + "\n";

    HANDLE pipe = CreateFileW(SVC_PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                              OPEN_EXISTING, 0, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_PIPE_BUSY) {
            if (!WaitNamedPipeW(SVC_PIPE_NAME, timeoutMs)) return false;
            pipe = CreateFileW(SVC_PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                               OPEN_EXISTING, 0, nullptr);
        }
        if (pipe == INVALID_HANDLE_VALUE) return false;
    }

    DWORD written = 0;
    BOOL ok = WriteFile(pipe, wire.data(), static_cast<DWORD>(wire.size()), &written, nullptr);
    if (!ok || written != static_cast<DWORD>(wire.size())) {
        CloseHandle(pipe);
        return false;
    }

    std::string resp;
    char buf[4096]{};
    DWORD start = GetTickCount();
    while (GetTickCount() - start < timeoutMs) {
        DWORD readBytes = 0;
        if (!ReadFile(pipe, buf, sizeof(buf), &readBytes, nullptr) || readBytes == 0) {
            break;
        }
        resp.append(buf, readBytes);
        size_t nl = resp.find('\n');
        if (nl != std::string::npos) {
            resp.resize(nl);
            break;
        }
        if (resp.size() > 1024u * 1024u) {
            CloseHandle(pipe);
            return false;
        }
    }
    CloseHandle(pipe);

    if (resp.empty()) return false;
    return core::ParseJson(resp, outResp) && outResp.IsObject();
}

}  // namespace synccrest
