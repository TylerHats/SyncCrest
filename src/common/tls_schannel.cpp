#include "tls_schannel.h"

#include <bcrypt.h>

#include <algorithm>
#include <cstring>

#ifndef SP_PROT_TLS1_2_CLIENT
#define SP_PROT_TLS1_2_CLIENT 0x00000800
#endif
#ifndef SP_PROT_TLS1_2_SERVER
#define SP_PROT_TLS1_2_SERVER 0x00000400
#endif
#ifndef SP_PROT_TLS1_3_CLIENT
#define SP_PROT_TLS1_3_CLIENT 0x00002000
#endif
#ifndef SP_PROT_TLS1_3_SERVER
#define SP_PROT_TLS1_3_SERVER 0x00001000
#endif

namespace synccrest {

namespace {

BCRYPT_ALG_HANDLE GetCachedSha256Alg() {
    static INIT_ONCE s_once = INIT_ONCE_STATIC_INIT;
    static BCRYPT_ALG_HANDLE s_alg = nullptr;
    InitOnceExecuteOnce(
        &s_once,
        [](PINIT_ONCE, PVOID, PVOID *) -> BOOL {
            if (BCryptOpenAlgorithmProvider(&s_alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
                s_alg = nullptr;
            }
            return TRUE;
        },
        nullptr, nullptr);
    return s_alg;
}

}  // namespace

bool ComputeSha256Bytes(const uint8_t *data, size_t len, uint8_t out[32]) {
    BCRYPT_ALG_HANDLE alg = GetCachedSha256Alg();
    if (!alg) return false;
    BCRYPT_HASH_HANDLE hash = nullptr;
    bool ok = false;
    if (BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) == 0) {
        if (len == 0 || BCryptHashData(hash, const_cast<PUCHAR>(data),
                                       static_cast<ULONG>(len), 0) == 0) {
            ok = (BCryptFinishHash(hash, out, 32, 0) == 0);
        }
        BCryptDestroyHash(hash);
    }
    return ok;
}

std::string BytesToHexLower(const uint8_t *data, size_t len) {
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0xFu]);
        out.push_back(kHex[data[i] & 0xFu]);
    }
    return out;
}

bool GenerateRandomBytes(uint8_t *out, size_t len) {
    if (!out || len == 0) return false;
    return BCryptGenRandom(nullptr, out, static_cast<ULONG>(len),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

bool ConstantTimeEqual(const std::string &a, const std::string &b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    }
    return diff == 0;
}

bool ComputeFileSha256Hex(const std::wstring &filePath, std::string &outHex) {
    outHex.clear();
    HANDLE h = CreateFileW(filePath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    BCRYPT_ALG_HANDLE alg = GetCachedSha256Alg();
    BCRYPT_HASH_HANDLE hash = nullptr;
    bool ok = false;
    if (alg && BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) == 0) {
        std::vector<uint8_t> buf(262144u);
        DWORD rd = 0;
        bool readOk = true;
        while (ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &rd, nullptr) && rd > 0) {
            if (BCryptHashData(hash, buf.data(), rd, 0) != 0) {
                readOk = false;
                break;
            }
        }
        uint8_t digest[32]{};
        if (readOk && BCryptFinishHash(hash, digest, 32, 0) == 0) {
            outHex = BytesToHexLower(digest, 32);
            ok = true;
        }
    }
    if (hash) BCryptDestroyHash(hash);
    CloseHandle(h);
    return ok;
}

std::string GetCertSha256Fingerprint(PCCERT_CONTEXT cert) {
    if (!cert || !cert->pbCertEncoded || cert->cbCertEncoded == 0) return "";
    uint8_t digest[32]{};
    if (!ComputeSha256Bytes(cert->pbCertEncoded, cert->cbCertEncoded, digest)) return "";
    return BytesToHexLower(digest, 32);
}

static bool HexToBytes(const std::wstring &hex, std::vector<BYTE> &out) {
    out.clear();
    if (hex.empty() || (hex.size() % 2) != 0) return false;
    auto nib = [](wchar_t c) -> int {
        if (c >= L'0' && c <= L'9') return c - L'0';
        if (c >= L'a' && c <= L'f') return 10 + (c - L'a');
        if (c >= L'A' && c <= L'F') return 10 + (c - L'A');
        return -1;
    };
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = nib(hex[i]);
        int lo = nib(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<BYTE>((hi << 4) | lo));
    }
    return true;
}

static std::wstring GetCertThumbprintW(PCCERT_CONTEXT cert) {
    BYTE hash[20]{};
    DWORD sz = sizeof(hash);
    if (!CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, hash, &sz)) {
        return L"";
    }
    std::string h = BytesToHexLower(hash, sz);
    return std::wstring(h.begin(), h.end());
}

PCCERT_CONTEXT EnsureServerTlsCert(const std::wstring &thumbprintHex,
                                   std::wstring &outThumbprintHex,
                                   std::string &outSha256Fingerprint) {
    outThumbprintHex.clear();
    outSha256Fingerprint.clear();

    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                     CERT_SYSTEM_STORE_LOCAL_MACHINE, L"MY");
    if (!store) {
        store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                              CERT_SYSTEM_STORE_CURRENT_USER, L"MY");
    }
    if (!store) return nullptr;

    // 1. Look up existing cert by thumbprint if provided.
    if (!thumbprintHex.empty()) {
        std::vector<BYTE> tb;
        if (HexToBytes(thumbprintHex, tb)) {
            CRYPT_HASH_BLOB blob{static_cast<DWORD>(tb.size()), tb.data()};
            PCCERT_CONTEXT found = CertFindCertificateInStore(
                store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
                CERT_FIND_SHA1_HASH, &blob, nullptr);
            if (found) {
                outThumbprintHex = GetCertThumbprintW(found);
                outSha256Fingerprint = GetCertSha256Fingerprint(found);
                CertCloseStore(store, 0);
                return found;
            }
        }
    }

    // 2. Look up existing "CN=SyncCrest Server" cert.
    PCCERT_CONTEXT existing = CertFindCertificateInStore(
        store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
        CERT_FIND_SUBJECT_STR_W, L"SyncCrest Server", nullptr);
    if (existing) {
        outThumbprintHex = GetCertThumbprintW(existing);
        outSha256Fingerprint = GetCertSha256Fingerprint(existing);
        CertCloseStore(store, 0);
        return existing;
    }

    // 3. Create new self-signed cert.
    CERT_NAME_BLOB subject{};
    BYTE subjBuf[128]{};
    DWORD subjLen = sizeof(subjBuf);
    if (!CertStrToNameW(X509_ASN_ENCODING, L"CN=SyncCrest Server",
                        CERT_X500_NAME_STR, nullptr, subjBuf, &subjLen, nullptr)) {
        CertCloseStore(store, 0);
        return nullptr;
    }
    subject.cbData = subjLen;
    subject.pbData = subjBuf;

    SYSTEMTIME endTime{};
    GetSystemTime(&endTime);
    endTime.wYear += 10;

    CRYPT_KEY_PROV_INFO kpi{};
    kpi.pwszContainerName = const_cast<LPWSTR>(L"SyncCrestServerTlsKey");
    kpi.pwszProvName = const_cast<LPWSTR>(MS_ENH_RSA_AES_PROV_W);
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwFlags = CRYPT_MACHINE_KEYSET;
    kpi.dwKeySpec = AT_KEYEXCHANGE;

    CRYPT_ALGORITHM_IDENTIFIER sigAlg{};
    sigAlg.pszObjId = const_cast<LPSTR>(szOID_RSA_SHA256RSA);

    PCCERT_CONTEXT created = CertCreateSelfSignCertificate(
        0, &subject, 0, &kpi, &sigAlg, nullptr, &endTime, nullptr);
    if (!created) {
        kpi.dwFlags = 0;
        created = CertCreateSelfSignCertificate(
            0, &subject, 0, &kpi, &sigAlg, nullptr, &endTime, nullptr);
    }
    if (created) {
        PCCERT_CONTEXT added = nullptr;
        if (CertAddCertificateContextToStore(store, created, CERT_STORE_ADD_REPLACE_EXISTING, &added) && added) {
            CertFreeCertificateContext(created);
            created = added;
        }
        outThumbprintHex = GetCertThumbprintW(created);
        outSha256Fingerprint = GetCertSha256Fingerprint(created);
    }
    CertCloseStore(store, 0);
    return created;
}

TlsSocket::TlsSocket() {
    SecInvalidateHandle(&cred_);
    SecInvalidateHandle(&ctx_);
}

TlsSocket::~TlsSocket() {
    Close();
}

void TlsSocket::Close() {
    if (hasCtx_) {
        DeleteSecurityContext(&ctx_);
        SecInvalidateHandle(&ctx_);
        hasCtx_ = false;
    }
    if (hasCred_) {
        FreeCredentialsHandle(&cred_);
        SecInvalidateHandle(&cred_);
        hasCred_ = false;
    }
    if (sock_ != INVALID_SOCKET) {
        closesocket(sock_);
        sock_ = INVALID_SOCKET;
    }
    encBuf_.clear();
    decBuf_.clear();
    decPos_ = 0;
}

bool TlsSocket::SendAllSocket(const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int chunk = static_cast<int>((std::min<size_t>)(len - sent, 65536u));
        int n = send(sock_, reinterpret_cast<const char *>(buf + sent), chunk, 0);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

bool TlsSocket::RecvRawSocket(uint8_t *buf, int maxLen, int &outLen) {
    outLen = recv(sock_, reinterpret_cast<char *>(buf), maxLen, 0);
    return outLen > 0;
}

bool TlsSocket::ConnectClient(const std::wstring &host, int port,
                              const std::string &expectedFingerprint,
                              DWORD timeoutMs, std::string &outPeerFingerprint,
                              std::string &outError) {
    Close();
    outPeerFingerprint.clear();
    outError.clear();

    ADDRINFOW hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    std::wstring portStr = std::to_wstring(port);

    ADDRINFOW *res = nullptr;
    if (GetAddrInfoW(host.c_str(), portStr.c_str(), &hints, &res) != 0 || !res) {
        outError = "DNS resolution failed";
        return false;
    }

    SOCKET s = INVALID_SOCKET;
    for (ADDRINFOW *it = res; it; it = it->ai_next) {
        s = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        DWORD tv = timeoutMs;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&tv), sizeof(tv));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char *>(&tv), sizeof(tv));
        if (connect(s, it->ai_addr, static_cast<int>(it->ai_addrlen)) == 0) {
            break;
        }
        closesocket(s);
        s = INVALID_SOCKET;
    }
    FreeAddrInfoW(res);
    if (s == INVALID_SOCKET) {
        outError = "TCP connect failed";
        return false;
    }
    BOOL nodelay = TRUE;
    BOOL keepalive = TRUE;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char *>(&nodelay), sizeof(nodelay));
    setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char *>(&keepalive), sizeof(keepalive));
    sock_ = s;

    if (!PerformClientHandshake(host, expectedFingerprint, outPeerFingerprint, outError)) {
        Close();
        return false;
    }
    return true;
}

bool TlsSocket::PerformClientHandshake(const std::wstring &host,
                                       const std::string &expectedFingerprint,
                                       std::string &outPeerFingerprint,
                                       std::string &outError) {
    SCHANNEL_CRED sc{};
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT;
    sc.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION;

    TimeStamp ts{};
    SECURITY_STATUS st = AcquireCredentialsHandleW(
        nullptr, const_cast<LPWSTR>(UNISP_NAME_W), SECPKG_CRED_OUTBOUND,
        nullptr, &sc, nullptr, nullptr, &cred_, &ts);
    if (st != SEC_E_OK) {
        outError = "AcquireCredentialsHandle failed";
        return false;
    }
    hasCred_ = true;

    DWORD reqFlags = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT |
                     ISC_REQ_CONFIDENTIALITY | ISC_REQ_EXTENDED_ERROR |
                     ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM;
    DWORD outFlags = 0;

    SecBuffer outBuf{0, SECBUFFER_TOKEN, nullptr};
    SecBufferDesc outDesc{SECBUFFER_VERSION, 1, &outBuf};

    st = InitializeSecurityContextW(
        &cred_, nullptr, const_cast<LPWSTR>(host.c_str()), reqFlags, 0,
        SECURITY_NATIVE_DREP, nullptr, 0, &ctx_, &outDesc, &outFlags, &ts);
    if (st != SEC_I_CONTINUE_NEEDED && st != SEC_E_OK) {
        outError = "Initial TLS handshake failed";
        return false;
    }
    hasCtx_ = true;
    if (outBuf.cbBuffer > 0 && outBuf.pvBuffer) {
        SendAllSocket(static_cast<const uint8_t *>(outBuf.pvBuffer), outBuf.cbBuffer);
        FreeContextBuffer(outBuf.pvBuffer);
    }

    std::vector<uint8_t> inBuf;
    uint8_t tmp[16384];
    while (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_INCOMPLETE_MESSAGE) {
        if (st == SEC_E_INCOMPLETE_MESSAGE || inBuf.empty()) {
            int n = 0;
            if (!RecvRawSocket(tmp, static_cast<int>(sizeof(tmp)), n)) {
                outError = "TLS handshake closed by peer";
                return false;
            }
            inBuf.insert(inBuf.end(), tmp, tmp + n);
            if (inBuf.size() > 262144u) {
                outError = "TLS handshake buffer exceeded limit";
                return false;
            }
        }

        SecBuffer inSec[2];
        inSec[0] = {static_cast<DWORD>(inBuf.size()), SECBUFFER_TOKEN, inBuf.data()};
        inSec[1] = {0, SECBUFFER_EMPTY, nullptr};
        SecBufferDesc inDesc{SECBUFFER_VERSION, 2, inSec};

        SecBuffer outSec[1];
        outSec[0] = {0, SECBUFFER_TOKEN, nullptr};
        SecBufferDesc outD{SECBUFFER_VERSION, 1, outSec};

        st = InitializeSecurityContextW(
            &cred_, &ctx_, const_cast<LPWSTR>(host.c_str()), reqFlags, 0,
            SECURITY_NATIVE_DREP, &inDesc, 0, nullptr, &outD, &outFlags, &ts);

        if (outSec[0].cbBuffer > 0 && outSec[0].pvBuffer) {
            SendAllSocket(static_cast<const uint8_t *>(outSec[0].pvBuffer), outSec[0].cbBuffer);
            FreeContextBuffer(outSec[0].pvBuffer);
        }
        if (st == SEC_E_INCOMPLETE_MESSAGE) {
            continue;
        }
        if (inSec[1].BufferType == SECBUFFER_EXTRA && inSec[1].cbBuffer > 0) {
            size_t extra = inSec[1].cbBuffer;
            size_t consumed = inBuf.size() - extra;
            inBuf.erase(inBuf.begin(), inBuf.begin() + static_cast<ptrdiff_t>(consumed));
        } else {
            inBuf.clear();
        }
        if (st != SEC_E_OK && st != SEC_I_CONTINUE_NEEDED) {
            outError = "TLS handshake error";
            return false;
        }
    }

    if (!inBuf.empty()) {
        encBuf_.insert(encBuf_.end(), inBuf.begin(), inBuf.end());
    }

    // Extract & optionally pin peer certificate fingerprint.
    PCCERT_CONTEXT peerCert = nullptr;
    if (QueryContextAttributesW(&ctx_, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &peerCert) == SEC_E_OK && peerCert) {
        outPeerFingerprint = GetCertSha256Fingerprint(peerCert);
        CertFreeCertificateContext(peerCert);
    }
    if (!expectedFingerprint.empty() &&
        !ConstantTimeEqual(expectedFingerprint, outPeerFingerprint)) {
        outError = "TLS certificate fingerprint mismatch";
        return false;
    }

    if (QueryContextAttributesW(&ctx_, SECPKG_ATTR_STREAM_SIZES, &streamSizes_) != SEC_E_OK) {
        outError = "Query stream sizes failed";
        return false;
    }
    return true;
}

bool TlsSocket::AcceptServer(SOCKET sock, PCCERT_CONTEXT serverCert, std::string &outError) {
    Close();
    outError.clear();
    if (sock == INVALID_SOCKET || !serverCert) {
        outError = "Invalid server socket or cert";
        return false;
    }
    BOOL nodelay = TRUE;
    BOOL keepalive = TRUE;
    DWORD srvTv = 60000;
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char *>(&nodelay), sizeof(nodelay));
    setsockopt(sock, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char *>(&keepalive), sizeof(keepalive));
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&srvTv), sizeof(srvTv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char *>(&srvTv), sizeof(srvTv));
    sock_ = sock;

    SCHANNEL_CRED sc{};
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.cCreds = 1;
    sc.paCred = &serverCert;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER | SP_PROT_TLS1_3_SERVER;

    TimeStamp ts{};
    if (AcquireCredentialsHandleW(nullptr, const_cast<LPWSTR>(UNISP_NAME_W),
                                  SECPKG_CRED_INBOUND, nullptr, &sc, nullptr, nullptr,
                                  &cred_, &ts) != SEC_E_OK) {
        outError = "Server AcquireCredentialsHandle failed";
        Close();
        return false;
    }
    hasCred_ = true;

    if (!PerformServerHandshake(outError)) {
        Close();
        return false;
    }
    return true;
}

bool TlsSocket::PerformServerHandshake(std::string &outError) {
    DWORD reqFlags = ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT |
                     ASC_REQ_CONFIDENTIALITY | ASC_REQ_EXTENDED_ERROR |
                     ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM;
    DWORD outFlags = 0;
    TimeStamp ts{};

    std::vector<uint8_t> inBuf;
    uint8_t tmp[16384];
    SECURITY_STATUS st = SEC_I_CONTINUE_NEEDED;
    bool first = true;

    while (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_INCOMPLETE_MESSAGE) {
        if (st == SEC_E_INCOMPLETE_MESSAGE || inBuf.empty()) {
            int n = 0;
            if (!RecvRawSocket(tmp, static_cast<int>(sizeof(tmp)), n)) {
                outError = "Client disconnected during TLS handshake";
                return false;
            }
            inBuf.insert(inBuf.end(), tmp, tmp + n);
            if (inBuf.size() > 262144u) {
                outError = "Server TLS handshake buffer exceeded limit";
                return false;
            }
        }

        SecBuffer inSec[2];
        inSec[0] = {static_cast<DWORD>(inBuf.size()), SECBUFFER_TOKEN, inBuf.data()};
        inSec[1] = {0, SECBUFFER_EMPTY, nullptr};
        SecBufferDesc inDesc{SECBUFFER_VERSION, 2, inSec};

        SecBuffer outSec[1];
        outSec[0] = {0, SECBUFFER_TOKEN, nullptr};
        SecBufferDesc outD{SECBUFFER_VERSION, 1, outSec};

        st = AcceptSecurityContext(
            &cred_, first ? nullptr : &ctx_, &inDesc, reqFlags,
            SECURITY_NATIVE_DREP, &ctx_, &outD, &outFlags, &ts);
        if (first && (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_OK || st == SEC_E_INCOMPLETE_MESSAGE)) {
            hasCtx_ = (st != SEC_E_INCOMPLETE_MESSAGE);
            if (hasCtx_) first = false;
        }
        if (outSec[0].cbBuffer > 0 && outSec[0].pvBuffer) {
            SendAllSocket(static_cast<const uint8_t *>(outSec[0].pvBuffer), outSec[0].cbBuffer);
            FreeContextBuffer(outSec[0].pvBuffer);
        }
        if (st == SEC_E_INCOMPLETE_MESSAGE) continue;
        if (inSec[1].BufferType == SECBUFFER_EXTRA && inSec[1].cbBuffer > 0) {
            size_t consumed = inBuf.size() - inSec[1].cbBuffer;
            inBuf.erase(inBuf.begin(), inBuf.begin() + static_cast<ptrdiff_t>(consumed));
        } else {
            inBuf.clear();
        }
        if (st != SEC_E_OK && st != SEC_I_CONTINUE_NEEDED) {
            outError = "Server TLS handshake error";
            return false;
        }
    }

    if (!inBuf.empty()) {
        encBuf_.insert(encBuf_.end(), inBuf.begin(), inBuf.end());
    }
    if (QueryContextAttributesW(&ctx_, SECPKG_ATTR_STREAM_SIZES, &streamSizes_) != SEC_E_OK) {
        outError = "Server query stream sizes failed";
        return false;
    }
    return true;
}

bool TlsSocket::SendRaw(const uint8_t *data, size_t len) {
    if (!hasCtx_ || sock_ == INVALID_SOCKET) return false;
    size_t offset = 0;
    size_t maxChunk = streamSizes_.cbMaximumMessage > 0 ? streamSizes_.cbMaximumMessage : 16384u;
    std::vector<uint8_t> pkt(streamSizes_.cbHeader + maxChunk + streamSizes_.cbTrailer);

    while (offset < len) {
        size_t chunk = (std::min)(len - offset, maxChunk);
        std::memcpy(pkt.data() + streamSizes_.cbHeader, data + offset, chunk);

        SecBuffer bufs[4];
        bufs[0] = {streamSizes_.cbHeader, SECBUFFER_STREAM_HEADER, pkt.data()};
        bufs[1] = {static_cast<DWORD>(chunk), SECBUFFER_DATA, pkt.data() + streamSizes_.cbHeader};
        bufs[2] = {streamSizes_.cbTrailer, SECBUFFER_STREAM_TRAILER,
                   pkt.data() + streamSizes_.cbHeader + chunk};
        bufs[3] = {0, SECBUFFER_EMPTY, nullptr};
        SecBufferDesc desc{SECBUFFER_VERSION, 4, bufs};

        if (EncryptMessage(&ctx_, 0, &desc, 0) != SEC_E_OK) return false;
        size_t total = bufs[0].cbBuffer + bufs[1].cbBuffer + bufs[2].cbBuffer;
        if (!SendAllSocket(pkt.data(), total)) return false;
        offset += chunk;
    }
    return true;
}

bool TlsSocket::RecvRaw(uint8_t *buf, size_t maxLen, size_t &outRead) {
    outRead = 0;
    if (!hasCtx_ || sock_ == INVALID_SOCKET || maxLen == 0) return false;

    if (decPos_ < decBuf_.size()) {
        size_t n = (std::min)(maxLen, decBuf_.size() - decPos_);
        std::memcpy(buf, decBuf_.data() + decPos_, n);
        decPos_ += n;
        if (decPos_ == decBuf_.size()) {
            decBuf_.clear();
            decPos_ = 0;
        }
        outRead = n;
        return true;
    }

    uint8_t tmp[16384];
    while (true) {
        if (!encBuf_.empty()) {
            SecBuffer bufs[4];
            bufs[0] = {static_cast<DWORD>(encBuf_.size()), SECBUFFER_DATA, encBuf_.data()};
            bufs[1] = {0, SECBUFFER_EMPTY, nullptr};
            bufs[2] = {0, SECBUFFER_EMPTY, nullptr};
            bufs[3] = {0, SECBUFFER_EMPTY, nullptr};
            SecBufferDesc desc{SECBUFFER_VERSION, 4, bufs};

            SECURITY_STATUS st = DecryptMessage(&ctx_, &desc, 0, nullptr);
            if (st == SEC_E_OK) {
                SecBuffer *dataBuf = nullptr;
                SecBuffer *extraBuf = nullptr;
                for (int i = 0; i < 4; ++i) {
                    if (bufs[i].BufferType == SECBUFFER_DATA && !dataBuf) dataBuf = &bufs[i];
                    if (bufs[i].BufferType == SECBUFFER_EXTRA && !extraBuf) extraBuf = &bufs[i];
                }
                std::vector<uint8_t> remainder;
                if (extraBuf && extraBuf->cbBuffer > 0) {
                    const uint8_t *ep = static_cast<const uint8_t *>(extraBuf->pvBuffer);
                    remainder.assign(ep, ep + extraBuf->cbBuffer);
                }
                if (dataBuf && dataBuf->cbBuffer > 0) {
                    const uint8_t *dp = static_cast<const uint8_t *>(dataBuf->pvBuffer);
                    size_t take = (std::min)(maxLen, static_cast<size_t>(dataBuf->cbBuffer));
                    std::memcpy(buf, dp, take);
                    if (take < dataBuf->cbBuffer) {
                        decBuf_.assign(dp + take, dp + dataBuf->cbBuffer);
                        decPos_ = 0;
                    }
                    encBuf_.swap(remainder);
                    outRead = take;
                    return true;
                }
                encBuf_.swap(remainder);
                continue;
            }
            if (st == SEC_I_CONTEXT_EXPIRED) {
                return false;
            }
            if (st != SEC_E_INCOMPLETE_MESSAGE) {
                return false;
            }
        }

        int n = 0;
        if (!RecvRawSocket(tmp, static_cast<int>(sizeof(tmp)), n)) {
            return false;
        }
        encBuf_.insert(encBuf_.end(), tmp, tmp + n);
        if (encBuf_.size() > 1048576u) {
            return false;
        }
    }
}

bool TlsSocket::RecvExact(uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        size_t n = 0;
        if (!RecvRaw(buf + got, len - got, n) || n == 0) return false;
        got += n;
    }
    return true;
}

bool TlsSocket::SendFrame(const core::WireFrame &frame) {
    std::vector<uint8_t> wire = core::SerializeWireFrame(frame);
    return SendRaw(wire.data(), wire.size());
}

bool TlsSocket::RecvFrame(core::WireFrame &outFrame) {
    uint8_t hdr[core::kFrameHeaderSize]{};
    if (!RecvExact(hdr, sizeof(hdr))) return false;
    if (!core::DecodeFrameHeader(hdr, outFrame.header)) return false;
    outFrame.payload.resize(outFrame.header.payloadLen);
    if (outFrame.header.payloadLen > 0) {
        if (!RecvExact(outFrame.payload.data(), outFrame.header.payloadLen)) return false;
    }
    return true;
}

}  // namespace synccrest
