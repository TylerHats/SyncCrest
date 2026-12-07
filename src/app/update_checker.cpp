#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "update_checker.h"

#include <winhttp.h>
#include <wchar.h>

#include <string>

#include "../common/app_info.h"
#include "sync_logic.h"

namespace synccrest {

namespace {

volatile LONG g_updateCheckInFlight = 0;

std::wstring FormatWinHttpError(DWORD err) {
    wchar_t sysMsg[256]{};
    DWORD len = FormatMessageW(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS,
        GetModuleHandleW(L"winhttp.dll"), err, 0, sysMsg, ARRAYSIZE(sysMsg), nullptr);
    while (len > 0 && (sysMsg[len - 1] == L'\r' || sysMsg[len - 1] == L'\n' ||
                       sysMsg[len - 1] == L' ')) {
        sysMsg[--len] = L'\0';
    }
    if (len > 0) {
        return std::wstring(sysMsg) + L" (" + std::to_wstring(err) + L")";
    }
    return L"Network error " + std::to_wstring(err);
}

DWORD WINAPI UpdateCheckThreadProc(LPVOID param) {
    HWND notifyHwnd = reinterpret_cast<HWND>(param);
    auto *res = new UpdateCheckResult();
    res->currentVersion = APP_VERSION_STR;
    res->releaseUrl = std::wstring(APP_REPO_URL) + L"/releases";

    std::wstring userAgent = std::wstring(APP_NAME) + L"/" + APP_VERSION_STR;
    HINTERNET hSession = WinHttpOpen(userAgent.c_str(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        hSession = WinHttpOpen(userAgent.c_str(), WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                               WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    }

    HINTERNET hConnect = nullptr;
    HINTERNET hReq = nullptr;

    if (!hSession) {
        res->errorText = FormatWinHttpError(GetLastError());
    } else {
        WinHttpSetTimeouts(hSession, 5000, 5000, 8000, 8000);
        hConnect = WinHttpConnect(hSession, L"api.github.com", INTERNET_DEFAULT_HTTPS_PORT, 0);
        if (!hConnect) {
            res->errorText = FormatWinHttpError(GetLastError());
        } else {
            hReq = WinHttpOpenRequest(
                hConnect, L"GET", L"/repos/TylerHats/SyncCrest/releases/latest", nullptr,
                WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
            if (!hReq) {
                res->errorText = FormatWinHttpError(GetLastError());
            } else {
                LPCWSTR headers =
                    L"Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28\r\n";
                if (!WinHttpSendRequest(hReq, headers, static_cast<DWORD>(-1),
                                        WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
                    !WinHttpReceiveResponse(hReq, nullptr)) {
                    res->errorText = FormatWinHttpError(GetLastError());
                } else {
                    DWORD statusCode = 0;
                    DWORD statusLen = sizeof(statusCode);
                    if (!WinHttpQueryHeaders(hReq,
                                             WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                             WINHTTP_HEADER_NAME_BY_INDEX, &statusCode,
                                             &statusLen, WINHTTP_NO_HEADER_INDEX)) {
                        res->errorText = FormatWinHttpError(GetLastError());
                    } else if (statusCode != 200) {
                        res->errorText =
                            L"GitHub Releases returned HTTP " + std::to_wstring(statusCode) + L".";
                    } else {
                        std::string body;
                        constexpr size_t kMaxBodyBytes = 262144;
                        bool readOk = true;
                        while (body.size() < kMaxBodyBytes) {
                            DWORD avail = 0;
                            if (!WinHttpQueryDataAvailable(hReq, &avail)) {
                                readOk = false;
                                res->errorText = FormatWinHttpError(GetLastError());
                                break;
                            }
                            if (avail == 0) {
                                break;
                            }
                            size_t room = kMaxBodyBytes - body.size();
                            DWORD toRead = (avail < room) ? avail : static_cast<DWORD>(room);
                            std::string chunk(toRead, '\0');
                            DWORD readBytes = 0;
                            if (!WinHttpReadData(hReq, &chunk[0], toRead, &readBytes)) {
                                readOk = false;
                                res->errorText = FormatWinHttpError(GetLastError());
                                break;
                            }
                            if (readBytes == 0) {
                                break;
                            }
                            body.append(chunk.data(), readBytes);
                        }

                        if (readOk) {
                            std::wstring latestTag;
                            std::wstring releaseUrl;
                            if (ParseGitHubLatestReleaseJson(body, latestTag, releaseUrl)) {
                                res->ok = true;
                                res->latestVersion = latestTag;
                                res->releaseUrl = releaseUrl;
                                res->updateAvailable = (CompareSemVer(APP_VERSION_STR, latestTag) < 0);
                            } else {
                                res->errorText =
                                    L"Could not parse release metadata from GitHub response.";
                            }
                        }
                    }
                }
            }
        }
    }

    if (hReq) WinHttpCloseHandle(hReq);
    if (hConnect) WinHttpCloseHandle(hConnect);
    if (hSession) WinHttpCloseHandle(hSession);

    InterlockedExchange(&g_updateCheckInFlight, 0);

    if (!notifyHwnd || !IsWindow(notifyHwnd) ||
        !PostMessageW(notifyHwnd, WM_APP_UPDATE_CHECK_DONE, 0,
                      reinterpret_cast<LPARAM>(res))) {
        delete res;
    }
    return 0;
}

}  // namespace

bool StartManualUpdateCheck(HWND notifyHwnd) {
    if (!notifyHwnd || !IsWindow(notifyHwnd)) {
        return false;
    }
    if (InterlockedCompareExchange(&g_updateCheckInFlight, 1, 0) != 0) {
        return false;
    }
    HANDLE hThread =
        CreateThread(nullptr, 0, UpdateCheckThreadProc, reinterpret_cast<LPVOID>(notifyHwnd), 0, nullptr);
    if (!hThread) {
        InterlockedExchange(&g_updateCheckInFlight, 0);
        return false;
    }
    CloseHandle(hThread);
    return true;
}

}  // namespace synccrest
