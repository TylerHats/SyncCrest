#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <schannel.h>
#include <security.h>
#include <wincrypt.h>

#include <cstdint>
#include <string>
#include <vector>

#include "../core/protocol.h"

namespace synccrest {

// Computes lowercase hex SHA-256 of raw bytes using Windows CNG (bcrypt.dll).
bool ComputeSha256Bytes(const uint8_t *data, size_t len, uint8_t out[32]);
std::string BytesToHexLower(const uint8_t *data, size_t len);
bool GenerateRandomBytes(uint8_t *out, size_t len);
bool ConstantTimeEqual(const std::string &a, const std::string &b);

// Computes SHA-256 of a local file on disk (streaming 256 KB buffer).
bool ComputeFileSha256Hex(const std::wstring &filePath, std::string &outHex);

// Generates or opens a self-signed TLS certificate in LocalMachine\My (or CurrentUser\My fallback).
PCCERT_CONTEXT EnsureServerTlsCert(const std::wstring &thumbprintHex,
                                   std::wstring &outThumbprintHex,
                                   std::string &outSha256Fingerprint);

// Exports SHA-256 fingerprint of a certificate context.
std::string GetCertSha256Fingerprint(PCCERT_CONTEXT cert);

class TlsSocket {
public:
    TlsSocket();
    ~TlsSocket();

    TlsSocket(const TlsSocket &) = delete;
    TlsSocket &operator=(const TlsSocket &) = delete;

    // Client-side connect + Schannel TLS handshake.
    bool ConnectClient(const std::wstring &host, int port,
                       const std::string &expectedFingerprint,
                       DWORD timeoutMs, std::string &outPeerFingerprint,
                       std::string &outError);

    // Server-side accept Schannel TLS handshake on an already-accepted TCP socket.
    bool AcceptServer(SOCKET sock, PCCERT_CONTEXT serverCert, std::string &outError);

    void Close();
    bool IsOpen() const { return sock_ != INVALID_SOCKET; }

    bool SendRaw(const uint8_t *data, size_t len);
    bool RecvRaw(uint8_t *buf, size_t maxLen, size_t &outRead);
    bool RecvExact(uint8_t *buf, size_t len);

    bool SendFrame(const core::WireFrame &frame);
    bool RecvFrame(core::WireFrame &outFrame);

    SOCKET RawSocket() const { return sock_; }

private:
    bool PerformClientHandshake(const std::wstring &host,
                                const std::string &expectedFingerprint,
                                std::string &outPeerFingerprint,
                                std::string &outError);
    bool PerformServerHandshake(std::string &outError);
    bool RecvRawSocket(uint8_t *buf, int maxLen, int &outLen);
    bool SendAllSocket(const uint8_t *buf, size_t len);

    SOCKET sock_ = INVALID_SOCKET;
    CredHandle cred_{};
    bool hasCred_ = false;
    CtxtHandle ctx_{};
    bool hasCtx_ = false;
    SecPkgContext_StreamSizes streamSizes_{};
    std::vector<uint8_t> encBuf_;
    std::vector<uint8_t> decBuf_;
    size_t decPos_ = 0;
};

}  // namespace synccrest
