#pragma once

#include <string>
#include <vector>

namespace synccrest::server {

struct ServerShareConfig {
    std::string id;
    std::string name;
    std::wstring localPath;       // May contain {username} template
    bool indexingEnabled = true;  // Opt-in per share
    bool readOnly = false;
};

struct ServerTokenEntry {
    std::string id;
    std::string label;
    std::string username;
    std::string saltHex;
    std::string hashHex;          // SHA-256(salt + ":" + token)
};

struct ServerConfig {
    int listenPort = 9443;
    std::wstring tlsCertThumbprint;
    std::string authMode = "both";  // "sspi" | "token" | "both"
    bool autoTuneDefaults = true;
    bool compressionEnabled = true;
    int maxStreamsPerClient = 8;
    int maxChunkSizeKb = 1024;
    bool turnBuckleEnabled = true;

    std::vector<ServerShareConfig> shares;
    std::vector<ServerTokenEntry> tokens;
};

std::wstring GetServerDataDir();
std::wstring GetServerConfigPath();
ServerConfig LoadServerConfig();
bool SaveServerConfig(const ServerConfig &cfg);

// Creates a new random enrollment token, appends its salted SHA-256 hash to cfg,
// and returns the plaintext token once for display/copying.
std::string CreateServerToken(ServerConfig &cfg, const std::string &label,
                              const std::string &username);
bool VerifyServerToken(const ServerConfig &cfg, const std::string &plainToken,
                       std::string &outUsername);

// Safely expands {username} in a share template path, rejecting path traversal.
bool ExpandSharePathForUser(const std::wstring &templatePath,
                            const std::string &username,
                            std::wstring &outResolved);

}  // namespace synccrest::server
