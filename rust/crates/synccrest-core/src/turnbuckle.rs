use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const TURNBUCKLE_PROTOCOL_VERSION: i32 = 1;
pub const TURNBUCKLE_DEFAULT_PIPE: &str = r"\\.\pipe\TurnBuckle\v1\ipc";
pub const TURNBUCKLE_DEFAULT_UNIX_SOCKET: &str = "/run/turnbuckle/v1/ipc.sock";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnBuckleState {
    #[default]
    NotInstalled,
    Disabled,
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
    Error,
}

impl TurnBuckleState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotInstalled => "not_installed",
            Self::Disabled => "disabled",
            Self::Disconnected => "disconnected",
            Self::Connecting => "connecting",
            Self::Connected => "connected",
            Self::Reconnecting => "reconnecting",
            Self::Error => "error",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "connected" => Self::Connected,
            "connecting" => Self::Connecting,
            "reconnecting" => Self::Reconnecting,
            "disabled" => Self::Disabled,
            "not_installed" => Self::NotInstalled,
            "error" => Self::Error,
            _ => Self::Disconnected,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurnBuckleSnapshot {
    pub state: TurnBuckleState,
    pub protocol_version: i32,
    pub turnbuckle_version: String,
    pub profile_name: String,
    pub tenant_id: String,
    pub transport_mode: String,
    pub rtt_ms: f64,
    pub is_metered: bool,
    pub tunnel_ip: String,
    pub routes: Vec<String>,
    pub last_event_unix_ms: i64,
    pub error_message: String,
}

impl Default for TurnBuckleSnapshot {
    fn default() -> Self {
        Self {
            state: TurnBuckleState::NotInstalled,
            protocol_version: 0,
            turnbuckle_version: String::new(),
            profile_name: String::new(),
            tenant_id: String::new(),
            transport_mode: "unknown".to_string(),
            rtt_ms: -1.0,
            is_metered: false,
            tunnel_ip: String::new(),
            routes: Vec::new(),
            last_event_unix_ms: 0,
            error_message: String::new(),
        }
    }
}

impl TurnBuckleSnapshot {
    pub fn is_connected(&self) -> bool {
        self.state == TurnBuckleState::Connected
    }

    pub fn is_relayed(&self) -> bool {
        self.transport_mode == "relay"
    }

    pub fn apply_fields(&mut self, src: &Value) {
        if let Some(s) = src.get("state").and_then(Value::as_str) {
            self.state = TurnBuckleState::parse(s);
        }
        if let Some(v) = src.get("protocol_version").and_then(Value::as_i64) {
            self.protocol_version = v as i32;
        }
        if let Some(v) = src.get("turnbuckle_version").and_then(Value::as_str) {
            self.turnbuckle_version = v.to_string();
        }
        if let Some(v) = src.get("profile_name").and_then(Value::as_str) {
            self.profile_name = v.to_string();
        }
        if let Some(v) = src.get("tenant_id").and_then(Value::as_str) {
            self.tenant_id = v.to_string();
        }
        if let Some(v) = src.get("transport_mode").and_then(Value::as_str) {
            self.transport_mode = v.to_string();
        }
        if let Some(v) = src.get("rtt_ms").and_then(Value::as_f64) {
            self.rtt_ms = v;
        }
        if let Some(v) = src.get("is_metered").and_then(Value::as_bool) {
            self.is_metered = v;
        }
        if let Some(v) = src.get("tunnel_ip").and_then(Value::as_str) {
            self.tunnel_ip = v.to_string();
        }
        if let Some(v) = src.get("timestamp_unix_ms").and_then(Value::as_i64) {
            self.last_event_unix_ms = v;
        }
        if let Some(arr) = src.get("routes").and_then(Value::as_array) {
            self.routes = arr
                .iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect();
        }
        if let Some(v) = src.get("error").and_then(Value::as_str) {
            self.error_message = v.to_string();
        }
    }
}

pub fn build_hello_request(id: i32, client_name: &str, client_version: &str) -> String {
    let v = serde_json::json!({
        "id": id,
        "type": "hello",
        "protocol_version": TURNBUCKLE_PROTOCOL_VERSION,
        "client_name": client_name,
        "client_version": client_version,
    });
    format!("{v}\n")
}

pub fn build_simple_request(id: i32, msg_type: &str) -> String {
    let v = serde_json::json!({ "id": id, "type": msg_type });
    format!("{v}\n")
}

pub fn build_check_target_request(id: i32, host: &str, port: u16) -> String {
    let v = serde_json::json!({
        "id": id,
        "type": "check_target",
        "host": host,
        "port": port,
    });
    format!("{v}\n")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TbMsgKind {
    HelloOk,
    Status,
    Event,
    TargetStatus,
    Pong,
    Error,
}

#[derive(Debug, Clone)]
pub struct TbParsedMessage {
    pub kind: TbMsgKind,
    pub id: i32,
    pub event_name: String,
    pub error_code: String,
    pub error_message: String,
    pub raw: Value,
}

pub fn parse_message_line(line: &str) -> Option<TbParsedMessage> {
    let raw: Value = serde_json::from_str(line).ok()?;
    if !raw.is_object() {
        return None;
    }
    let id = raw.get("id").and_then(Value::as_i64).unwrap_or(0) as i32;
    let kind = match raw.get("type").and_then(Value::as_str)? {
        "hello_ok" => TbMsgKind::HelloOk,
        "status" => TbMsgKind::Status,
        "event" => TbMsgKind::Event,
        "target_status" => TbMsgKind::TargetStatus,
        "pong" => TbMsgKind::Pong,
        "error" => TbMsgKind::Error,
        _ => return None,
    };
    let event_name = raw
        .get("event")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let error_code = raw
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let error_message = raw
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    Some(TbParsedMessage {
        kind,
        id,
        event_name,
        error_code,
        error_message,
        raw,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_status_event_and_applies_fields() {
        let line = r#"{"id":2,"type":"status","state":"connected","profile_name":"Corp","transport_mode":"relay","rtt_ms":42.5,"is_metered":false,"routes":["10.0.0.0/8"]}"#;
        let msg = parse_message_line(line).unwrap();
        assert_eq!(msg.kind, TbMsgKind::Status);
        assert_eq!(msg.id, 2);
        let mut snap = TurnBuckleSnapshot::default();
        snap.apply_fields(&msg.raw);
        assert!(snap.is_connected());
        assert!(snap.is_relayed());
        assert_eq!(snap.profile_name, "Corp");
        assert_eq!(snap.rtt_ms, 42.5);
        assert_eq!(snap.routes, vec!["10.0.0.0/8"]);
    }
}
