#include "server_config.h"

#include "../common/tls_schannel.h"
#include "../core/json_lite.h"

#include <knownfolders.h>
#include <sddl.h>
#include <shlobj.h>

namespace synccrest::server {

namespace {

std::string WideToUtf8S(const std::wstring &s) {
    if (s.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()),
                                nullptr, 0, nullptr, nullptr);
    if (n <= 0) return "";
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()),
                        &out[0], n, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWideS(const std::string &s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return L"";
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), &out[0], n);
    return out;
}

std::string HashTokenWithSalt(const std::string &saltHex, const std::string &plainToken) {
    std::string combo = saltHex + ":" + plainToken;
    uint8_t digest[32]{};
    if (!ComputeSha256Bytes(reinterpret_cast<const uint8_t *>(combo.data()), combo.size(), digest)) {
        return "";
    }
    return BytesToHexLower(digest, 32);
}

bool IsSafeUsernameSegment(const std::string &u) {
    if (u.empty() || u == "." || u == "..") return false;
    for (char c : u) {
        if (c == '\\' || c == '/' || c == ':' || c == '*' || c == '?' ||
            c == '"' || c == '<' || c == '>' || c == '|' || c == '\0') {
            return false;
        }
    }
    return true;
}

}  // namespace

std::wstring GetServerDataDir() {
    PWSTR pd = nullptr;
    std::wstring base = L"C:\\ProgramData";
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &pd)) && pd) {
        base = pd;
        CoTaskMemFree(pd);
    }
    return base + L"\\SyncCrest";
}

std::wstring GetServerConfigPath() {
    return GetServerDataDir() + L"\\server_config.json";
}

ServerConfig LoadServerConfig() {
    ServerConfig cfg;
    std::wstring path = GetServerConfigPath();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return cfg;
    }
    DWORD sz = GetFileSize(h, nullptr);
    if (sz == INVALID_FILE_SIZE || sz == 0 || sz > 4u * 1024u * 1024u) {
        CloseHandle(h);
        return cfg;
    }
    std::string raw(sz, '\0');
    DWORD rd = 0;
    bool ok = ReadFile(h, &raw[0], sz, &rd, nullptr) != FALSE;
    CloseHandle(h);
    if (!ok) return cfg;
    raw.resize(rd);

    core::JsonValue j;
    if (!core::ParseJson(raw, j) || !j.IsObject()) return cfg;
    cfg.listenPort = static_cast<int>(j.GetInt("listen_port", 9443));
    if (cfg.listenPort < 1 || cfg.listenPort > 65535) cfg.listenPort = 9443;
    cfg.tlsCertThumbprint = Utf8ToWideS(j.GetString("tls_cert_thumbprint"));
    cfg.authMode = j.GetString("auth_mode", "both");
    cfg.autoTuneDefaults = j.GetBool("auto_tune_defaults", true);
    cfg.compressionEnabled = j.GetBool("compression_enabled", true);
    cfg.maxStreamsPerClient = static_cast<int>(j.GetInt("max_streams_per_client", 8));
    cfg.maxChunkSizeKb = static_cast<int>(j.GetInt("max_chunk_size_kb", 1024));
    cfg.turnBuckleEnabled = j.GetBool("turnbuckle_enabled", true);

    if (const auto *shArr = j.Get("shares"); shArr && shArr->IsArray()) {
        for (const auto &it : shArr->arrayVal) {
            if (!it.IsObject()) continue;
            ServerShareConfig sc;
            sc.id = it.GetString("id");
            sc.name = it.GetString("name");
            sc.localPath = Utf8ToWideS(it.GetString("local_path"));
            sc.indexingEnabled = it.GetBool("indexing_enabled", true);
            sc.readOnly = it.GetBool("read_only", false);
            if (!sc.id.empty() && !sc.localPath.empty()) {
                cfg.shares.push_back(std::move(sc));
            }
        }
    }
    if (const auto *tkArr = j.Get("tokens"); tkArr && tkArr->IsArray()) {
        for (const auto &it : tkArr->arrayVal) {
            if (!it.IsObject()) continue;
            ServerTokenEntry tk;
            tk.id = it.GetString("id");
            tk.label = it.GetString("label");
            tk.username = it.GetString("username");
            tk.saltHex = it.GetString("salt_hex");
            tk.hashHex = it.GetString("hash_hex");
            if (!tk.saltHex.empty() && !tk.hashHex.empty()) {
                cfg.tokens.push_back(std::move(tk));
            }
        }
    }
    return cfg;
}

bool SaveServerConfig(const ServerConfig &cfg) {
    CreateDirectoryW(GetServerDataDir().c_str(), nullptr);
    core::JsonValue j = core::JsonValue::MakeObject();
    j["listen_port"] = cfg.listenPort;
    j["tls_cert_thumbprint"] = WideToUtf8S(cfg.tlsCertThumbprint);
    j["auth_mode"] = cfg.authMode;
    j["auto_tune_defaults"] = cfg.autoTuneDefaults;
    j["compression_enabled"] = cfg.compressionEnabled;
    j["max_streams_per_client"] = cfg.maxStreamsPerClient;
    j["max_chunk_size_kb"] = cfg.maxChunkSizeKb;
    j["turnbuckle_enabled"] = cfg.turnBuckleEnabled;

    core::JsonValue shArr = core::JsonValue::MakeArray();
    for (const auto &sc : cfg.shares) {
        core::JsonValue it = core::JsonValue::MakeObject();
        it["id"] = sc.id;
        it["name"] = sc.name;
        it["local_path"] = WideToUtf8S(sc.localPath);
        it["indexing_enabled"] = sc.indexingEnabled;
        it["read_only"] = sc.readOnly;
        shArr.arrayVal.push_back(std::move(it));
    }
    j["shares"] = std::move(shArr);

    core::JsonValue tkArr = core::JsonValue::MakeArray();
    for (const auto &tk : cfg.tokens) {
        core::JsonValue it = core::JsonValue::MakeObject();
        it["id"] = tk.id;
        it["label"] = tk.label;
        it["username"] = tk.username;
        it["salt_hex"] = tk.saltHex;
        it["hash_hex"] = tk.hashHex;
        tkArr.arrayVal.push_back(std::move(it));
    }
    j["tokens"] = std::move(tkArr);

    std::string text = core::SerializeJson(j, true);
    std::wstring path = GetServerConfigPath();
    std::wstring tmp = path + L".tmp";

    // Restrict server_config.json (token hashes, share layout) to SYSTEM & Administrators only.
    PSECURITY_DESCRIPTOR sd = nullptr;
    SECURITY_ATTRIBUTES sa{};
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &sd, nullptr)) {
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = sd;
        sa.bInheritHandle = FALSE;
    }

    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, sd ? &sa : nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (sd) LocalFree(sd);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, text.data(), static_cast<DWORD>(text.size()), &wr, nullptr);
    CloseHandle(h);
    if (!ok || wr != static_cast<DWORD>(text.size())) {
        DeleteFileW(tmp.c_str());
        return false;
    }
    return MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING) != FALSE;
}

std::string CreateServerToken(ServerConfig &cfg, const std::string &label,
                              const std::string &username) {
    uint8_t tokBytes[24]{};
    uint8_t saltBytes[16]{};
    uint8_t idBytes[8]{};
    if (!GenerateRandomBytes(tokBytes, sizeof(tokBytes)) ||
        !GenerateRandomBytes(saltBytes, sizeof(saltBytes)) ||
        !GenerateRandomBytes(idBytes, sizeof(idBytes))) {
        return "";
    }
    std::string plain = "sc2_" + BytesToHexLower(tokBytes, sizeof(tokBytes));
    ServerTokenEntry e;
    e.id = BytesToHexLower(idBytes, sizeof(idBytes));
    e.label = label;
    e.username = username;
    e.saltHex = BytesToHexLower(saltBytes, sizeof(saltBytes));
    e.hashHex = HashTokenWithSalt(e.saltHex, plain);
    cfg.tokens.push_back(std::move(e));
    return plain;
}

bool VerifyServerToken(const ServerConfig &cfg, const std::string &plainToken,
                       std::string &outUsername) {
    outUsername.clear();
    if (plainToken.empty()) return false;
    for (const auto &tk : cfg.tokens) {
        std::string computed = HashTokenWithSalt(tk.saltHex, plainToken);
        if (!computed.empty() && ConstantTimeEqual(computed, tk.hashHex)) {
            outUsername = tk.username;
            return true;
        }
    }
    return false;
}

bool ExpandSharePathForUser(const std::wstring &templatePath,
                            const std::string &username,
                            std::wstring &outResolved) {
    outResolved.clear();
    const std::wstring token = L"{username}";
    size_t pos = templatePath.find(token);
    if (pos == std::wstring::npos) {
        outResolved = templatePath;
        return true;
    }
    if (!IsSafeUsernameSegment(username)) {
        return false;
    }
    std::wstring wUser = Utf8ToWideS(username);
    outResolved = templatePath;
    while ((pos = outResolved.find(token)) != std::wstring::npos) {
        outResolved.replace(pos, token.size(), wUser);
    }
    return true;
}

}  // namespace synccrest::server
