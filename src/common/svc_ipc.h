#pragma once

#include <windows.h>
#include <algorithm>
#include <string>

#include "app_info.h"
#include "../core/json_lite.h"

namespace synccrest {

inline bool SendSvcIpcRequest(const core::JsonValue &req, core::JsonValue &outResp,
                              DWORD timeoutMs = 2500) {
    std::string wire = core::SerializeJson(req, false) + "\n";

    HANDLE pipe = CreateFileW(SVC_PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                              OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_PIPE_BUSY) {
            if (!WaitNamedPipeW(SVC_PIPE_NAME, timeoutMs)) return false;
            pipe = CreateFileW(SVC_PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                               OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
        }
        if (pipe == INVALID_HANDLE_VALUE) return false;
    }

    auto writeAllOv = [&](const char *data, size_t len) -> bool {
        size_t sent = 0;
        ULONGLONG start = GetTickCount64();
        while (sent < len) {
            ULONGLONG el = GetTickCount64() - start;
            if (el >= timeoutMs) return false;
            DWORD rem = static_cast<DWORD>(timeoutMs - el);
            OVERLAPPED ov{};
            ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!ov.hEvent) return false;
            DWORD written = 0;
            DWORD chunk = static_cast<DWORD>((std::min<size_t>)(len - sent, 65536u));
            BOOL ok = WriteFile(pipe, data + sent, chunk, &written, &ov);
            if (!ok) {
                if (GetLastError() == ERROR_IO_PENDING) {
                    DWORD w = WaitForSingleObject(ov.hEvent, rem);
                    if (w != WAIT_OBJECT_0) {
                        CancelIo(pipe);
                        DWORD dummy = 0;
                        GetOverlappedResult(pipe, &ov, &dummy, TRUE);
                        CloseHandle(ov.hEvent);
                        return false;
                    }
                    if (!GetOverlappedResult(pipe, &ov, &written, FALSE)) {
                        CloseHandle(ov.hEvent);
                        return false;
                    }
                } else {
                    CloseHandle(ov.hEvent);
                    return false;
                }
            }
            CloseHandle(ov.hEvent);
            if (written == 0) return false;
            sent += written;
        }
        return true;
    };

    if (!writeAllOv(wire.data(), wire.size())) {
        CloseHandle(pipe);
        return false;
    }

    std::string resp;
    char buf[4096]{};
    ULONGLONG start = GetTickCount64();
    while (GetTickCount64() - start < timeoutMs) {
        DWORD rem = static_cast<DWORD>(timeoutMs - (GetTickCount64() - start));
        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov.hEvent) break;
        DWORD readBytes = 0;
        BOOL ok = ReadFile(pipe, buf, sizeof(buf), &readBytes, &ov);
        if (!ok) {
            if (GetLastError() == ERROR_IO_PENDING) {
                DWORD w = WaitForSingleObject(ov.hEvent, rem);
                if (w != WAIT_OBJECT_0) {
                    CancelIo(pipe);
                    DWORD dummy = 0;
                    GetOverlappedResult(pipe, &ov, &dummy, TRUE);
                    CloseHandle(ov.hEvent);
                    break;
                }
                if (!GetOverlappedResult(pipe, &ov, &readBytes, FALSE)) {
                    CloseHandle(ov.hEvent);
                    break;
                }
            } else {
                CloseHandle(ov.hEvent);
                break;
            }
        }
        CloseHandle(ov.hEvent);
        if (readBytes == 0) break;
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
