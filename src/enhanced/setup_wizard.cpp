#include "enhanced_monitor.h"
#include "setup_wizard.h"

#include <commctrl.h>
#include <shlobj.h>
#include <wchar.h>

#include <string>
#include <vector>

#include "../app/settings.h"
#include "../common/app_info.h"
#include "../common/csc_helper.h"
#include "../common/rollback_manager.h"
#include "../common/theme_helper.h"
#include "../core/json_lite.h"

namespace synccrest::enhanced {

namespace {

enum WizCtrlIds : int {
    IDC_WIZ_ED_HOST = 7001,
    IDC_WIZ_ED_PORT = 7002,
    IDC_WIZ_ED_TOKEN = 7003,
    IDC_WIZ_BTN_PROBE = 7004,
    IDC_WIZ_LBL_PROBE = 7005,

    IDC_WIZ_CHK_DESKTOP = 7010,
    IDC_WIZ_CHK_DOCS = 7011,
    IDC_WIZ_CHK_DOWNLOADS = 7012,
    IDC_WIZ_CHK_MUSIC = 7013,
    IDC_WIZ_CHK_PICTURES = 7014,
    IDC_WIZ_CHK_VIDEOS = 7015,
    IDC_WIZ_BTN_ALL_LOCAL = 7016,
    IDC_WIZ_BTN_ALL_CLOUD = 7017,
    IDC_WIZ_CB_HYDRATION = 7018,
    IDC_WIZ_BTN_ADD_OTHER = 7019,

    IDC_WIZ_CHK_COPY = 7020,
    IDC_WIZ_LBL_STATUS = 7021,
    IDC_WIZ_PROG = 7022,
    IDC_WIZ_BTN_APPLY = 7023,
    IDC_WIZ_BTN_CLOSE = 7024,
    IDC_WIZ_CHK_DISABLE_CSC = 7025,
    IDC_WIZ_CB_SHARE = 7026
};

struct WizShareSummary {
    std::string id;
    std::string name;
};

struct WizProbeInfo {
    bool ok = false;
    std::string version;
    std::string authMode;
    std::string tlsFingerprint;
    std::string transport;
    std::string error;
};

struct WizState {
    HFONT uiFont = nullptr;
    HFONT boldFont = nullptr;
    DialogTheme theme;
    WizProbeInfo probe;
    std::vector<WizShareSummary> shares;
    std::vector<SyncFolderPair> customPairs;
    bool cscWasEnabled = false;
    bool done = false;
    bool *pClosed = nullptr;
};

std::wstring U8ToWw(const std::string &s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return L"";
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), &out[0], n);
    return out;
}

int CopyFolderRecursive(const std::wstring &src, const std::wstring &dst, int *ioFiles = nullptr) {
    int localFiles = 0;
    int *filesCounter = ioFiles ? ioFiles : &localFiles;
    int count = 0;
    CreateDirectoryW(dst.c_str(), nullptr);
    std::wstring pat = src + L"\\*";
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(pat.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) continue;
        std::wstring sPath = src + L"\\" + fd.cFileName;
        std::wstring dPath = dst + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            count += CopyFolderRecursive(sPath, dPath, filesCounter);
        } else {
            if (CopyFileW(sPath.c_str(), dPath.c_str(), TRUE)) ++count;
            if ((++(*filesCounter) % 16) == 0) {
                MSG m{};
                while (PeekMessageW(&m, nullptr, 0, 0, PM_REMOVE)) {
                    TranslateMessage(&m);
                    DispatchMessageW(&m);
                }
            }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return count;
}

LRESULT CALLBACK WizWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto *st = reinterpret_cast<WizState *>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
        case WM_NCCREATE: {
            auto *cs = reinterpret_cast<CREATESTRUCTW *>(lParam);
            st = reinterpret_cast<WizState *>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
            return TRUE;
        }
        case WM_CREATE: {
            if (!st) return -1;
            HINSTANCE inst = GetModuleHandleW(nullptr);
            UINT d = GetDpiForWindowCompat(hwnd);
            auto S = [d](int px) { return MulDiv(px, static_cast<int>(d), 96); };
            int lfH = -MulDiv(9, static_cast<int>(d), 72);
            st->uiFont = CreateFontW(lfH, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                     DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                     CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
            st->boldFont = CreateFontW(lfH, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                                       DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                       CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
            auto apply = [](HWND h, HFONT f) { SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(f), TRUE); };

            AdminSettings adm = LoadAdminSettings();

            HWND g1 = CreateWindowExW(0, L"BUTTON", L"1. SyncCrest Server Connection",
                                      WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                                      S(14), S(12), S(560), S(124), hwnd, nullptr, inst, nullptr);
            apply(g1, st->boldFont);

            HWND lh = CreateWindowExW(0, L"STATIC", L"Server:", WS_CHILD | WS_VISIBLE,
                                      S(28), S(38), S(60), S(20), hwnd, nullptr, inst, nullptr);
            apply(lh, st->uiFont);
            HWND eh = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", adm.serverHost.c_str(),
                                      WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                                      S(92), S(35), S(260), S(24), hwnd,
                                      reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_WIZ_ED_HOST)), inst, nullptr);
            apply(eh, st->uiFont);
            HWND lp = CreateWindowExW(0, L"STATIC", L"Port:", WS_CHILD | WS_VISIBLE,
                                      S(366), S(38), S(38), S(20), hwnd, nullptr, inst, nullptr);
            apply(lp, st->uiFont);
            HWND ep = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                      WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_NUMBER,
                                      S(406), S(35), S(66), S(24), hwnd,
                                      reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_WIZ_ED_PORT)), inst, nullptr);
            apply(ep, st->uiFont);
            SetDlgItemInt(hwnd, IDC_WIZ_ED_PORT, static_cast<UINT>(adm.serverPort), FALSE);

            HWND bProbe = CreateWindowExW(0, L"BUTTON", L"Test", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                          S(482), S(34), S(78), S(26), hwnd,
                                          reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_WIZ_BTN_PROBE)), inst, nullptr);
            apply(bProbe, st->uiFont);

            HWND lt = CreateWindowExW(0, L"STATIC", L"Token:", WS_CHILD | WS_VISIBLE,
                                      S(28), S(72), S(60), S(20), hwnd, nullptr, inst, nullptr);
            apply(lt, st->uiFont);
            HWND et = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", adm.serverAuthToken.c_str(),
                                      WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
                                      S(92), S(69), S(468), S(24), hwnd,
                                      reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_WIZ_ED_TOKEN)), inst, nullptr);
            apply(et, st->uiFont);

            HWND lProbe = CreateWindowExW(0, L"STATIC", L"Click Test to verify TLS, fetch auth mode & shares.",
                                          WS_CHILD | WS_VISIBLE, S(28), S(104), S(290), S(20), hwnd,
                                          reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_WIZ_LBL_PROBE)), inst, nullptr);
            apply(lProbe, st->uiFont);

            HWND cbShare = CreateWindowExW(0, L"COMBOBOX", nullptr,
                                           WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST,
                                           S(328), S(100), S(232), S(120), hwnd,
                                           reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_WIZ_CB_SHARE)), inst, nullptr);
            apply(cbShare, st->uiFont);
            SendMessageW(cbShare, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"share_1 (default)"));
            SendMessageW(cbShare, CB_SETCURSEL, 0, 0);

            HWND g2 = CreateWindowExW(0, L"BUTTON", L"2. Redirected Folders && Sync Policy",
                                      WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                                      S(14), S(146), S(560), S(148), hwnd, nullptr, inst, nullptr);
            apply(g2, st->boldFont);

            auto addChk = [&](LPCWSTR t, int id, int x, int y, bool chk) {
                HWND h = CreateWindowExW(0, L"BUTTON", t, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                                         S(x), S(y), S(160), S(22), hwnd,
                                         reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst, nullptr);
                apply(h, st->uiFont);
                CheckDlgButton(hwnd, id, chk ? BST_CHECKED : BST_UNCHECKED);
            };
            addChk(L"Desktop", IDC_WIZ_CHK_DESKTOP, 28, 174, true);
            addChk(L"Documents", IDC_WIZ_CHK_DOCS, 200, 174, true);
            addChk(L"Downloads", IDC_WIZ_CHK_DOWNLOADS, 380, 174, false);
            addChk(L"Music", IDC_WIZ_CHK_MUSIC, 28, 202, false);
            addChk(L"Pictures", IDC_WIZ_CHK_PICTURES, 200, 202, true);
            addChk(L"Videos", IDC_WIZ_CHK_VIDEOS, 380, 202, false);

            HWND lHyd = CreateWindowExW(0, L"STATIC", L"Default Policy:", WS_CHILD | WS_VISIBLE,
                                        S(28), S(236), S(100), S(20), hwnd, nullptr, inst, nullptr);
            apply(lHyd, st->uiFont);
            HWND cbHyd = CreateWindowExW(0, L"COMBOBOX", nullptr,
                                         WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST,
                                         S(132), S(233), S(220), S(90), hwnd,
                                         reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_WIZ_CB_HYDRATION)), inst, nullptr);
            apply(cbHyd, st->uiFont);
            SendMessageW(cbHyd, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Always Keep Local (CSC-like)"));
            SendMessageW(cbHyd, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"On-Demand (Cloud-First)"));
            SendMessageW(cbHyd, CB_SETCURSEL, 0, 0);

            HWND bAllLoc = CreateWindowExW(0, L"BUTTON", L"Set All Local", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                           S(362), S(232), S(96), S(24), hwnd,
                                           reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_WIZ_BTN_ALL_LOCAL)), inst, nullptr);
            HWND bAllCld = CreateWindowExW(0, L"BUTTON", L"Set All Cloud", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                           S(464), S(232), S(96), S(24), hwnd,
                                           reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_WIZ_BTN_ALL_CLOUD)), inst, nullptr);
            apply(bAllLoc, st->uiFont);
            apply(bAllCld, st->uiFont);

            HWND cCopy = CreateWindowExW(0, L"BUTTON", L"Copy current files from selected folders into SyncCrest root",
                                         WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                                         S(28), S(264), S(380), S(22), hwnd,
                                         reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_WIZ_CHK_COPY)), inst, nullptr);
            apply(cCopy, st->uiFont);
            CheckDlgButton(hwnd, IDC_WIZ_CHK_COPY, BST_CHECKED);

            HWND bOther = CreateWindowExW(0, L"BUTTON", L"Others (Add Pair)...", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                          S(420), S(262), S(140), S(24), hwnd,
                                          reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_WIZ_BTN_ADD_OTHER)), inst, nullptr);
            apply(bOther, st->uiFont);

            st->cscWasEnabled = QueryOfflineFilesStatus().enabled;
            HWND cDisCsc = CreateWindowExW(0, L"BUTTON", L"Disable Windows Offline Files (CSC) on this PC",
                                           WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                                           S(18), S(300), S(420), S(22), hwnd,
                                           reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_WIZ_CHK_DISABLE_CSC)), inst, nullptr);
            apply(cDisCsc, st->uiFont);
            EnableWindow(cDisCsc, st->cscWasEnabled);

            HWND lStat = CreateWindowExW(0, L"STATIC", L"Ready. Original folder locations are backed up to rollback_manifest.json.",
                                         WS_CHILD | WS_VISIBLE, S(18), S(330), S(552), S(20), hwnd,
                                         reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_WIZ_LBL_STATUS)), inst, nullptr);
            apply(lStat, st->uiFont);

            HWND prog = CreateWindowExW(0, PROGRESS_CLASSW, nullptr, WS_CHILD | WS_VISIBLE,
                                        S(14), S(354), S(560), S(16), hwnd,
                                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_WIZ_PROG)), inst, nullptr);
            SendMessageW(prog, PBM_SETRANGE, 0, MAKELPARAM(0, 100));

            HWND bApply = CreateWindowExW(0, L"BUTTON", L"Apply Setup", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                                          S(364), S(382), S(110), S(30), hwnd,
                                          reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_WIZ_BTN_APPLY)), inst, nullptr);
            HWND bClose = CreateWindowExW(0, L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                          S(484), S(382), S(90), S(30), hwnd,
                                          reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_WIZ_BTN_CLOSE)), inst, nullptr);
            apply(bApply, st->uiFont); apply(bClose, st->uiFont);

            ApplyDialogDarkTheme(hwnd, st->theme);
            return 0;
        }
        case WM_ERASEBKGND:
            if (st && HandleThemeEraseBkgnd(hwnd, reinterpret_cast<HDC>(wParam), st->theme)) return 1;
            break;
        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN:
        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORLISTBOX: {
            if (st) {
                LRESULT r = 0;
                if (HandleThemeCtlColor(msg, reinterpret_cast<HDC>(wParam),
                                        reinterpret_cast<HWND>(lParam), st->theme, r)) return r;
            }
            break;
        }
        case WM_SETTINGCHANGE: {
            if (st && lParam &&
                _wcsicmp(reinterpret_cast<LPCWSTR>(lParam), L"ImmersiveColorSet") == 0) {
                ApplyDialogDarkTheme(hwnd, st->theme);
            }
            return 0;
        }
        case WM_COMMAND: {
            if (!st) break;
            int id = LOWORD(wParam);
            if (id == IDC_WIZ_BTN_PROBE) {
                wchar_t host[256]{};
                wchar_t tok[512]{};
                GetDlgItemTextW(hwnd, IDC_WIZ_ED_HOST, host, ARRAYSIZE(host));
                GetDlgItemTextW(hwnd, IDC_WIZ_ED_TOKEN, tok, ARRAYSIZE(tok));
                int port = static_cast<int>(GetDlgItemInt(hwnd, IDC_WIZ_ED_PORT, nullptr, FALSE));
                if (port <= 0) port = 9443;

                int hlen = WideCharToMultiByte(CP_UTF8, 0, host, -1, nullptr, 0, nullptr, nullptr);
                std::string hostU8(hlen > 1 ? static_cast<size_t>(hlen - 1) : 0, '\0');
                if (hlen > 1) WideCharToMultiByte(CP_UTF8, 0, host, -1, &hostU8[0], hlen, nullptr, nullptr);
                int tlen = WideCharToMultiByte(CP_UTF8, 0, tok, -1, nullptr, 0, nullptr, nullptr);
                std::string tokU8(tlen > 1 ? static_cast<size_t>(tlen - 1) : 0, '\0');
                if (tlen > 1) WideCharToMultiByte(CP_UTF8, 0, tok, -1, &tokU8[0], tlen, nullptr, nullptr);

                core::JsonValue req = core::JsonValue::MakeObject();
                req["host"] = hostU8;
                req["port"] = port;
                req["token"] = tokU8;
                core::JsonValue resp;
                st->probe = WizProbeInfo{};
                st->shares.clear();
                if (RunSvcHelperJson(L"--probe-server", req, resp, 8000)) {
                    st->probe.ok = resp.GetBool("ok", false);
                    st->probe.version = resp.GetString("version");
                    st->probe.authMode = resp.GetString("auth_mode");
                    st->probe.tlsFingerprint = resp.GetString("tls_fingerprint");
                    st->probe.transport = resp.GetString("transport");
                    st->probe.error = resp.GetString("error");
                    if (const auto *arr = resp.Get("shares"); arr && arr->IsArray()) {
                        for (const auto &it : arr->arrayVal) {
                            if (!it.IsObject()) continue;
                            WizShareSummary ss;
                            ss.id = it.GetString("id");
                            ss.name = it.GetString("name");
                            if (!ss.id.empty()) st->shares.push_back(std::move(ss));
                        }
                    }
                } else {
                    st->probe.error = "Helper SyncCrestSvc.exe unavailable";
                }

                if (st->probe.ok) {
                    std::wstring msgTxt = L"OK: v" + U8ToWw(st->probe.version) +
                                          L" | " + U8ToWw(st->probe.transport) +
                                          L" | " + U8ToWw(st->probe.authMode);
                    SetDlgItemTextW(hwnd, IDC_WIZ_LBL_PROBE, msgTxt.c_str());

                    if (!st->shares.empty()) {
                        HWND cb = GetDlgItem(hwnd, IDC_WIZ_CB_SHARE);
                        SendMessageW(cb, CB_RESETCONTENT, 0, 0);
                        for (const auto &sh : st->shares) {
                            std::wstring label = U8ToWw(sh.name + " (" + sh.id + ")");
                            SendMessageW(cb, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
                        }
                        SendMessageW(cb, CB_SETCURSEL, 0, 0);
                    }
                } else {
                    std::wstring err = L"Failed: " + U8ToWw(st->probe.error);
                    SetDlgItemTextW(hwnd, IDC_WIZ_LBL_PROBE, err.c_str());
                }
                return 0;
            }
            if (id == IDC_WIZ_BTN_ALL_LOCAL) {
                SendDlgItemMessageW(hwnd, IDC_WIZ_CB_HYDRATION, CB_SETCURSEL, 0, 0);
                for (auto &p : st->customPairs) p.hydrationPolicy = HYDRATE_KEEP_LOCAL;
                return 0;
            }
            if (id == IDC_WIZ_BTN_ALL_CLOUD) {
                SendDlgItemMessageW(hwnd, IDC_WIZ_CB_HYDRATION, CB_SETCURSEL, 1, 0);
                for (auto &p : st->customPairs) p.hydrationPolicy = HYDRATE_ON_DEMAND;
                return 0;
            }
            if (id == IDC_WIZ_BTN_ADD_OTHER) {
                BROWSEINFOW bi{};
                bi.hwndOwner = hwnd;
                bi.lpszTitle = L"Select a custom folder to sync with SyncCrest";
                bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_EDITBOX;
                PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
                if (pidl) {
                    wchar_t path[MAX_PATH * 2]{};
                    if (SHGetPathFromIDListW(pidl, path)) {
                        std::wstring wp = path;
                        size_t sl = wp.find_last_of(L"\\/");
                        std::wstring base = (sl == std::wstring::npos) ? wp : wp.substr(sl + 1);
                        int hyd = static_cast<int>(SendDlgItemMessageW(hwnd, IDC_WIZ_CB_HYDRATION, CB_GETCURSEL, 0, 0));
                        std::wstring selectedShareId = L"share_1";
                        int selShare = static_cast<int>(SendDlgItemMessageW(hwnd, IDC_WIZ_CB_SHARE, CB_GETCURSEL, 0, 0));
                        if (selShare >= 0 && static_cast<size_t>(selShare) < st->shares.size()) {
                            selectedShareId = U8ToWw(st->shares[static_cast<size_t>(selShare)].id);
                        }
                        SyncFolderPair cp;
                        cp.id = L"custom_" + std::to_wstring(st->customPairs.size() + 1);
                        cp.label = base;
                        cp.remoteShareId = selectedShareId;
                        cp.remoteSubpath = base;
                        cp.localPath = wp;
                        cp.hydrationPolicy = (hyd == 1) ? HYDRATE_ON_DEMAND : HYDRATE_KEEP_LOCAL;
                        cp.enabled = true;
                        st->customPairs.push_back(std::move(cp));
                        SetDlgItemTextW(hwnd, IDC_WIZ_LBL_STATUS,
                                        (L"Added custom pair: " + wp).c_str());
                    }
                    CoTaskMemFree(pidl);
                }
                return 0;
            }
            if (id == IDC_WIZ_BTN_APPLY) {
                std::wstring root = GetDefaultEnhancedRootPath();
                CreateDirectoryW(root.c_str(), nullptr);

                std::wstring syncRootId;
                {
                    int rlen = WideCharToMultiByte(CP_UTF8, 0, root.c_str(), static_cast<int>(root.size()),
                                                   nullptr, 0, nullptr, nullptr);
                    std::string rootU8(rlen > 0 ? static_cast<size_t>(rlen) : 0, '\0');
                    if (rlen > 0) WideCharToMultiByte(CP_UTF8, 0, root.c_str(), static_cast<int>(root.size()),
                                                      &rootU8[0], rlen, nullptr, nullptr);
                    core::JsonValue regReq = core::JsonValue::MakeObject();
                    regReq["root_path"] = rootU8;
                    regReq["display_name"] = "SyncCrest";
                    core::JsonValue regResp;
                    if (RunSvcHelperJson(L"--register-root", regReq, regResp, 8000) &&
                        regResp.GetBool("ok", false)) {
                        syncRootId = U8ToWw(regResp.GetString("sync_root_id"));
                    }
                }

                RollbackManifest existingRb;
                LoadRollbackManifest(existingRb);

                RollbackManifest rb;
                rb.syncRootPath = root;
                rb.syncRootId = syncRootId.empty() ? existingRb.syncRootId : syncRootId;
                rb.cscDisabledBySyncCrest = existingRb.cscDisabledBySyncCrest;

                auto findExistingOrig = [&](const std::wstring &name) -> std::wstring {
                    for (const auto &ekf : existingRb.folders) {
                        if (_wcsicmp(ekf.name.c_str(), name.c_str()) == 0 && !ekf.originalPath.empty()) {
                            return ekf.originalPath;
                        }
                    }
                    return L"";
                };

                int hyd = static_cast<int>(SendDlgItemMessageW(hwnd, IDC_WIZ_CB_HYDRATION, CB_GETCURSEL, 0, 0));
                bool doCopy = (IsDlgButtonChecked(hwnd, IDC_WIZ_CHK_COPY) == BST_CHECKED);

                struct FoldDef { int id; const wchar_t *name; };
                const FoldDef defs[] = {
                    {IDC_WIZ_CHK_DESKTOP, L"Desktop"},
                    {IDC_WIZ_CHK_DOCS, L"Documents"},
                    {IDC_WIZ_CHK_DOWNLOADS, L"Downloads"},
                    {IDC_WIZ_CHK_MUSIC, L"Music"},
                    {IDC_WIZ_CHK_PICTURES, L"Pictures"},
                    {IDC_WIZ_CHK_VIDEOS, L"Videos"}
                };

                std::wstring selectedShareId = L"share_1";
                int selShare = static_cast<int>(SendDlgItemMessageW(hwnd, IDC_WIZ_CB_SHARE, CB_GETCURSEL, 0, 0));
                if (selShare >= 0 && static_cast<size_t>(selShare) < st->shares.size()) {
                    selectedShareId = U8ToWw(st->shares[static_cast<size_t>(selShare)].id);
                }

                std::vector<SyncFolderPair> pairs;
                for (size_t i = 0; i < ARRAYSIZE(defs); ++i) {
                    if (IsDlgButtonChecked(hwnd, defs[i].id) != BST_CHECKED) continue;
                    std::wstring origPath;
                    QueryKnownFolderPathByName(defs[i].name, origPath);
                    std::wstring newPath = root + L"\\" + defs[i].name;
                    CreateDirectoryW(newPath.c_str(), nullptr);

                    if (!origPath.empty()) {
                        std::wstring preservedOrig = findExistingOrig(defs[i].name);
                        SavedKnownFolder kf{defs[i].name,
                                            preservedOrig.empty() ? origPath : preservedOrig,
                                            newPath};
                        rb.folders.push_back(kf);
                        if (doCopy && _wcsicmp(origPath.c_str(), newPath.c_str()) != 0) {
                            SetDlgItemTextW(hwnd, IDC_WIZ_LBL_STATUS,
                                            (std::wstring(L"Copying ") + defs[i].name + L"...").c_str());
                            CopyFolderRecursive(origPath, newPath);
                        }
                        RedirectKnownFolderByName(defs[i].name, newPath);
                    }
                    SendDlgItemMessageW(hwnd, IDC_WIZ_PROG, PBM_SETPOS,
                                        static_cast<WPARAM>((i + 1) * 100 / ARRAYSIZE(defs)), 0);

                    SyncFolderPair pair;
                    pair.id = defs[i].name;
                    pair.label = defs[i].name;
                    pair.knownFolderId = defs[i].name;
                    pair.remoteShareId = selectedShareId;
                    pair.remoteSubpath = defs[i].name;
                    pair.localPath = newPath;
                    pair.hydrationPolicy = (hyd == 1) ? HYDRATE_ON_DEMAND : HYDRATE_KEEP_LOCAL;
                    pair.enabled = true;
                    pairs.push_back(std::move(pair));
                }

                for (auto &cp : st->customPairs) {
                    pairs.push_back(cp);
                }

                if (st->cscWasEnabled && IsDlgButtonChecked(hwnd, IDC_WIZ_CHK_DISABLE_CSC) == BST_CHECKED) {
                    bool reboot = false;
                    if (EnableOfflineFiles(false, &reboot) == ERROR_SUCCESS) {
                        rb.cscDisabledBySyncCrest = true;
                    }
                }

                SaveRollbackManifest(rb);
                SaveUserFolderPairs(pairs);
                SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);

                AdminSettings adm = LoadAdminSettings();
                wchar_t hostBuf[256]{};
                wchar_t tokBuf[512]{};
                GetDlgItemTextW(hwnd, IDC_WIZ_ED_HOST, hostBuf, ARRAYSIZE(hostBuf));
                GetDlgItemTextW(hwnd, IDC_WIZ_ED_TOKEN, tokBuf, ARRAYSIZE(tokBuf));
                int port = static_cast<int>(GetDlgItemInt(hwnd, IDC_WIZ_ED_PORT, nullptr, FALSE));
                if (port <= 0) port = 9443;
                std::wstring fpW = st->probe.tlsFingerprint.empty()
                                       ? adm.serverTlsFingerprint
                                       : U8ToWw(st->probe.tlsFingerprint);

                SaveUserServerOverride(hostBuf, port, fpW, tokBuf);
                AppSettings userCfg = LoadSettings();
                userCfg.enhancedRootPath = root;
                SaveSettings(userCfg);

                adm.operatingMode = MODE_ENHANCED;
                adm.serverHost = hostBuf;
                adm.serverPort = port;
                if (tokBuf[0] != L'\0') adm.serverAuthToken = tokBuf;
                if (!st->probe.tlsFingerprint.empty()) {
                    adm.serverTlsFingerprint = fpW;
                }
                SaveAdminSettings(adm);

                st->done = true;
                MessageBoxW(hwnd, L"Enhanced Client setup complete! Restart SyncCrest to begin live sync.",
                            L"SyncCrest Setup", MB_ICONINFORMATION | MB_OK);
                DestroyWindow(hwnd);
                return 0;
            }
            if (id == IDC_WIZ_BTN_CLOSE) {
                DestroyWindow(hwnd);
                return 0;
            }
            break;
        }
        case WM_CLOSE:
            DestroyWindow(hwnd);
            return 0;
        case WM_DESTROY:
            if (st && st->pClosed) {
                *st->pClosed = true;
            }
            return 0;
        case WM_NCDESTROY:
            if (st) {
                if (st->uiFont) DeleteObject(st->uiFont);
                if (st->boldFont) DeleteObject(st->boldFont);
                delete st;
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            }
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

}  // namespace

int RunSetupWizardModal(HWND owner) {
    HINSTANCE inst = GetModuleHandleW(nullptr);
    static bool reg = false;
    if (!reg) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = WizWndProc;
        wc.hInstance = inst;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        wc.lpszClassName = WIZARD_WND_CLASS;
        wc.hIcon = static_cast<HICON>(LoadImageW(
            inst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR));
        reg = (RegisterClassExW(&wc) != 0);
    }
    bool closed = false;
    auto *st = new WizState();
    st->pClosed = &closed;
    UINT d = GetDpiForWindowCompat(owner);
    RECT rc{0, 0, MulDiv(590, d, 96), MulDiv(432, d, 96)};
    AdjustWindowRectEx(&rc, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, FALSE, 0);
    HWND dlg = CreateWindowExW(
        0, WIZARD_WND_CLASS, L"SyncCrest - Enhanced Client Setup Wizard",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
        CW_USEDEFAULT, CW_USEDEFAULT, rc.right - rc.left, rc.bottom - rc.top,
        owner, nullptr, inst, st);
    if (!dlg) {
        delete st;
        return 1;
    }
    bool disabledOwner = false;
    if (owner && IsWindow(owner) && IsWindowEnabled(owner)) {
        EnableWindow(owner, FALSE);
        disabledOwner = true;
    }
    MSG msg{};
    bool gotQuit = false;
    WPARAM quitCode = 0;
    while (!closed && GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    if (msg.message == WM_QUIT) {
        gotQuit = true;
        quitCode = msg.wParam;
    }
    if (disabledOwner && IsWindow(owner)) {
        EnableWindow(owner, TRUE);
        SetForegroundWindow(owner);
    }
    if (gotQuit) {
        PostQuitMessage(static_cast<int>(quitCode));
    }
    return 0;
}

}  // namespace synccrest::enhanced
