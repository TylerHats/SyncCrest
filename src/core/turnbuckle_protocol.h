#pragma once

// Platform-agnostic TurnBuckle IPC v1 protocol (NDJSON over Named Pipe / Unix Socket).
// Zero OS dependencies. See docs/turnbuckle-ipc-spec.md for full specification.

#include <cstdint>
#include <string>
#include <vector>

#include "json_lite.h"

namespace synccrest::core {

constexpr int kTurnBuckleProtocolVersion = 1;
constexpr const char *kTurnBuckleDefaultPipeUtf8 = R"(\\.\pipe\TurnBuckle\v1\ipc)";
constexpr const wchar_t *kTurnBuckleDefaultPipeW = LR"(\\.\pipe\TurnBuckle\v1\ipc)";
constexpr const char *kTurnBuckleDefaultUnixSocket = "/run/turnbuckle/v1/ipc.sock";

enum class TurnBuckleState : int {
    NotInstalled = 0,
    Disabled,
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
    Error
};

inline const char *TurnBuckleStateToString(TurnBuckleState s) {
    switch (s) {
        case TurnBuckleState::NotInstalled: return "not_installed";
        case TurnBuckleState::Disabled: return "disabled";
        case TurnBuckleState::Disconnected: return "disconnected";
        case TurnBuckleState::Connecting: return "connecting";
        case TurnBuckleState::Connected: return "connected";
        case TurnBuckleState::Reconnecting: return "reconnecting";
        case TurnBuckleState::Error: return "error";
    }
    return "disconnected";
}

inline TurnBuckleState ParseTurnBuckleState(const std::string &s) {
    if (s == "connected") return TurnBuckleState::Connected;
    if (s == "connecting") return TurnBuckleState::Connecting;
    if (s == "reconnecting") return TurnBuckleState::Reconnecting;
    if (s == "disabled") return TurnBuckleState::Disabled;
    if (s == "not_installed") return TurnBuckleState::NotInstalled;
    if (s == "error") return TurnBuckleState::Error;
    return TurnBuckleState::Disconnected;
}

struct TurnBuckleSnapshot {
    TurnBuckleState state = TurnBuckleState::NotInstalled;
    int protocolVersion = 0;
    std::string turnbuckleVersion;
    std::string profileName;
    std::string tenantId;
    std::string transportMode = "unknown";  // "unknown" | "direct" | "relay"
    double rttMs = -1.0;
    bool isMetered = false;
    std::string tunnelIp;
    std::vector<std::string> routes;
    int64_t lastEventUnixMs = 0;
    std::string errorMessage;

    bool IsConnected() const { return state == TurnBuckleState::Connected; }
    bool IsRelayed() const { return transportMode == "relay"; }
};

struct TurnBuckleTargetStatus {
    bool ok = false;
    std::string host;
    int port = 0;
    bool routedByTunnel = false;
    bool reachable = false;
    double rttMs = -1.0;
    std::string reason;
};

inline std::string BuildTbHelloRequest(int reqId, const std::string &clientName,
                                       const std::string &clientVersion) {
    JsonValue obj = JsonValue::MakeObject();
    obj["id"] = reqId;
    obj["type"] = "hello";
    obj["protocol_version"] = kTurnBuckleProtocolVersion;
    obj["client_name"] = clientName;
    obj["client_version"] = clientVersion;
    return SerializeJson(obj, false) + "\n";
}

inline std::string BuildTbSimpleRequest(int reqId, const std::string &type) {
    JsonValue obj = JsonValue::MakeObject();
    obj["id"] = reqId;
    obj["type"] = type;
    return SerializeJson(obj, false) + "\n";
}

inline std::string BuildTbCheckTargetRequest(int reqId, const std::string &host, int port) {
    JsonValue obj = JsonValue::MakeObject();
    obj["id"] = reqId;
    obj["type"] = "check_target";
    obj["host"] = host;
    obj["port"] = port;
    return SerializeJson(obj, false) + "\n";
}

inline void ApplyTbStatusFields(const JsonValue &src, TurnBuckleSnapshot &snap) {
    if (const JsonValue *st = src.Get("state")) {
        if (st->IsString()) snap.state = ParseTurnBuckleState(st->stringVal);
    }
    if (const JsonValue *pv = src.Get("protocol_version")) {
        if (pv->IsNumber()) snap.protocolVersion = static_cast<int>(pv->AsInt());
    }
    if (const JsonValue *tv = src.Get("turnbuckle_version")) {
        if (tv->IsString()) snap.turnbuckleVersion = tv->stringVal;
    }
    if (const JsonValue *pf = src.Get("profile_name")) {
        if (pf->IsString()) snap.profileName = pf->stringVal;
    }
    if (const JsonValue *tn = src.Get("tenant_id")) {
        if (tn->IsString()) snap.tenantId = tn->stringVal;
    }
    if (const JsonValue *tm = src.Get("transport_mode")) {
        if (tm->IsString()) snap.transportMode = tm->stringVal;
    }
    if (const JsonValue *rtt = src.Get("rtt_ms")) {
        if (rtt->IsNumber()) snap.rttMs = rtt->AsDouble(-1.0);
    }
    if (const JsonValue *mt = src.Get("is_metered")) {
        if (mt->IsBool()) snap.isMetered = mt->boolVal;
    }
    if (const JsonValue *ip = src.Get("tunnel_ip")) {
        if (ip->IsString()) snap.tunnelIp = ip->stringVal;
    }
    if (const JsonValue *ts = src.Get("timestamp_unix_ms")) {
        if (ts->IsNumber()) snap.lastEventUnixMs = ts->AsInt();
    }
    if (const JsonValue *rt = src.Get("routes")) {
        if (rt->IsArray()) {
            snap.routes.clear();
            for (const auto &item : rt->arrayVal) {
                if (item.IsString()) {
                    snap.routes.push_back(item.stringVal);
                }
            }
        }
    }
    if (const JsonValue *em = src.Get("error")) {
        if (em->IsString()) snap.errorMessage = em->stringVal;
    }
}

enum class TbMsgKind {
    Invalid = 0,
    HelloOk,
    Status,
    Event,
    TargetStatus,
    Pong,
    Error
};

struct TbParsedMessage {
    TbMsgKind kind = TbMsgKind::Invalid;
    int id = 0;
    std::string eventName;
    std::string errorCode;
    std::string errorMessage;
    JsonValue raw;
};

inline bool ParseTbMessageLine(const std::string &line, TbParsedMessage &out) {
    out = TbParsedMessage{};
    JsonValue j;
    if (!ParseJson(line, j) || !j.IsObject()) {
        return false;
    }
    out.id = static_cast<int>(j.GetInt("id", 0));
    std::string type = j.GetString("type");
    if (type == "hello_ok") {
        out.kind = TbMsgKind::HelloOk;
    } else if (type == "status") {
        out.kind = TbMsgKind::Status;
    } else if (type == "event") {
        out.kind = TbMsgKind::Event;
        out.eventName = j.GetString("event");
    } else if (type == "target_status") {
        out.kind = TbMsgKind::TargetStatus;
    } else if (type == "pong") {
        out.kind = TbMsgKind::Pong;
    } else if (type == "error") {
        out.kind = TbMsgKind::Error;
        out.errorCode = j.GetString("code");
        out.errorMessage = j.GetString("message");
    } else {
        return false;
    }
    out.raw = std::move(j);
    return true;
}

inline TurnBuckleTargetStatus ParseTbTargetStatus(const JsonValue &j) {
    TurnBuckleTargetStatus ts;
    ts.ok = true;
    ts.host = j.GetString("host");
    ts.port = static_cast<int>(j.GetInt("port", 0));
    ts.routedByTunnel = j.GetBool("routed", false);
    ts.reachable = j.GetBool("reachable", false);
    ts.rttMs = j.GetDouble("rtt_ms", -1.0);
    ts.reason = j.GetString("reason");
    return ts;
}

}  // namespace synccrest::core
