# TurnBuckle Local IPC Specification (v1)

This specification defines the open, read-only, opt-in local IPC protocol that **TurnBuckle** exposes so local system software (starting with **SyncCrest**) can query and subscribe to live VPN/zTNA tunnel state, transport quality, and route reachability.

---

## 1. Transport & Endpoint

| Platform | Endpoint |
| :--- | :--- |
| **Windows** | Named Pipe: `\\.\pipe\TurnBuckle\v1\ipc` (`PIPE_TYPE_BYTE \| PIPE_READMODE_BYTE \| PIPE_WAIT`, duplex, overlapped-capable, max instances ≥ 16) |
| **Linux / macOS** | Unix Domain Socket: `/run/turnbuckle/v1/ipc.sock` (mode `0660`, root + configured reader group) |

### Why Named Pipe / Unix Socket?
- Zero port conflicts and zero Windows Firewall prompts.
- No localhost HTTP CSRF / DNS-rebinding attack surface.
- OS-enforced ACLs/DACLs and easy admin kill-switch (if disabled, the pipe is never created).

---

## 2. Admin Configuration & Security Model

The IPC endpoint **MUST be opt-in (disabled by default)** in TurnBuckle's admin configuration:

```json
{
  "ipc": {
    "enabled": false,
    "pipe_name": "\\\\.\\pipe\\TurnBuckle\\v1\\ipc",
    "allowed_groups": ["Authenticated Users"],
    "allow_check_target": true,
    "max_clients": 32
  }
}
```

### Security Guarantees
1. **Disabled = Absent**: When `ipc.enabled` is `false`, TurnBuckle MUST NOT create the pipe/socket. Clients see `ERROR_FILE_NOT_FOUND` (or `ENOENT`) and silently back off without spamming logs or showing errors.
2. **Strictly Read-Only**: No command may connect, disconnect, change routes, export private keys, or modify TurnBuckle settings.
3. **Minimal Information Disclosure**: Never expose tokens, private keys, peer public keys, full route auth policies, or raw admin configs. Expose only status, profile display name, tenant ID (optional), transport mode (`direct`/`relay`), RTT, metered hint, tunnel IP, and advertised CIDR routes.
4. **Line-Length Guard**: Servers and clients MUST reject/disconnect lines exceeding **256 KiB** (`262144` bytes).
5. **Windows DACL**: Create the pipe with an explicit `SECURITY_DESCRIPTOR` granting:
   - `SY` (`LocalSystem`) & `BA` (`Built-in Administrators`): full control.
   - Configured `allowed_groups` (default `AU` = `Authenticated Users` when explicitly enabled): `FILE_GENERIC_READ | FILE_WRITE_DATA` (duplex message exchange only — no `WRITE_DAC` / `WRITE_OWNER`).
   - Reject remote network connections (`PIPE_REJECT_REMOTE_CLIENTS`).

---

## 3. Wire Framing

- **Encoding**: UTF-8 **newline-delimited JSON (NDJSON)**.
- Every message is a single compact JSON object terminated by `\n` (`0x0A`). Parsers SHOULD tolerate optional `\r\n`.
- **Correlation**: Client requests include integer `"id"`; matching responses echo `"id"`. Unsolicited push `"event"` messages omit `"id"` (or use `0`).
- **Versioning**: Protocol version is `1`. Breaking changes MUST use a new endpoint (`...\v2\ipc`).

---

## 4. Client Requests

### `hello` (required first message)
```json
{"id":1,"type":"hello","protocol_version":1,"client_name":"SyncCrest","client_version":"2.0.0"}
```

### `get_status`
```json
{"id":2,"type":"get_status"}
```

### `subscribe`
Starts push delivery of `event` frames on this connection until `unsubscribe` or disconnect.
```json
{"id":3,"type":"subscribe"}
```

### `unsubscribe`
```json
{"id":4,"type":"unsubscribe"}
```

### `check_target` *(optional; if `ipc.allow_check_target` is true)*
```json
{"id":5,"type":"check_target","host":"fileserver.corp.local","port":9443}
```

### `ping`
```json
{"id":6,"type":"ping"}
```

---

## 5. Server Responses & Push Events

### `hello_ok`
```json
{"id":1,"type":"hello_ok","protocol_version":1,"turnbuckle_version":"1.2.0"}
```

### `status`
```json
{
  "id": 2,
  "type": "status",
  "protocol_version": 1,
  "turnbuckle_version": "1.2.0",
  "state": "connected",
  "profile_name": "Corp-Prod",
  "tenant_id": "acme",
  "transport_mode": "direct",
  "rtt_ms": 24.5,
  "is_metered": false,
  "tunnel_ip": "100.64.0.12",
  "routes": ["10.20.0.0/16", "100.64.0.0/10"],
  "timestamp_unix_ms": 1798490000123
}
```

Valid `state` values:
- `"disconnected"` — daemon running, tunnel down
- `"connecting"` — establishing tunnel
- `"connected"` — tunnel healthy and passing traffic
- `"reconnecting"` — dropped, actively retrying
- `"error"` — failed (include optional `"error": "..."`)

Valid `transport_mode` values:
- `"direct"` — peer-to-peer / direct UDP/WireGuard path
- `"relay"` — DERP / TURN / relay fallback (signals SyncCrest to use smaller chunks & fewer streams!)
- `"unknown"` — not yet measured

### `event` (push notifications after `subscribe`)
Same status fields as `status`, plus `"event"`:
- `"state_changed"` — connected / disconnected / reconnecting / error
- `"route_changed"` — advertised CIDR routes changed
- `"link_quality_changed"` — `rtt_ms`, `transport_mode` (`direct`↔`relay`), or `is_metered` changed meaningfully (debounce ≥ 1–2s to avoid jitter spam)
- `"disconnected"` — daemon shutting down or IPC disabled

```json
{
  "type": "event",
  "event": "state_changed",
  "state": "connected",
  "profile_name": "Corp-Prod",
  "transport_mode": "direct",
  "rtt_ms": 22.1,
  "is_metered": false,
  "tunnel_ip": "100.64.0.12",
  "routes": ["10.20.0.0/16"],
  "timestamp_unix_ms": 1798490005000
}
```

### `target_status`
```json
{
  "id": 5,
  "type": "target_status",
  "host": "fileserver.corp.local",
  "port": 9443,
  "routed": true,
  "reachable": true,
  "rtt_ms": 24.0,
  "reason": ""
}
```

### `pong`
```json
{"id":6,"type":"pong","timestamp_unix_ms":1798490010000}
```

### `error`
```json
{"id":5,"type":"error","code":"forbidden","message":"check_target is disabled by admin policy"}
```

Standard error codes:
- `bad_request` — malformed JSON or missing field
- `unsupported_version` — incompatible `protocol_version`
- `unknown_type` — unrecognized request `type`
- `forbidden` — feature disabled by admin policy
- `internal_error` — unexpected daemon error

---

## 6. Reconnect, Heartbeat & How SyncCrest Consumes It

- **Client Backoff**: If the pipe is missing, closed, or denies access, SyncCrest retries with backoff `2s -> 5s -> 15s -> 30s` (reset immediately on config change or successful connect).
- **Keepalive**: SyncCrest sends `ping` every `20s` when no frames have arrived.
- **SyncCrest Reactions**:
  1. `disconnected` / `reconnecting` → immediately marks tunnel unavailable (skips dead TCP hangs), displays *"Waiting for TurnBuckle VPN"* on the Arc Widget, and warns cleanly in Shutdown Upload Guard if dirty local edits remain.
  2. Transition to `connected` → immediately triggers catch-up download / pending upload flush (`OnTurnBuckleUpdate`).
  3. `transport_mode: "relay"` or `is_metered: true` → **Adaptive Tunnel Tuner** drops chunk size to `256 KB`, caps parallel streams at `3`, and forces LZ4 compression ON.
  4. `rtt_ms > 45` (`direct`) → **Adaptive Tunnel Tuner** uses `512 KB` chunks, `8` parallel streams (higher pipelining to fill BDP), and LZ4 compression ON.
  5. `rtt_ms <= 45` (`direct`) → `1 MB` chunks, `6` parallel streams, LZ4 compression ON.

---

## 7. Golden Test Vectors

1. **Client Hello**
   ```json
   {"id":1,"type":"hello","protocol_version":1,"client_name":"SyncCrest","client_version":"2.0.0"}
   ```
   Expected response:
   ```json
   {"id":1,"type":"hello_ok","protocol_version":1,"turnbuckle_version":"1.2.0"}
   ```
2. **Subscribe + Relay Transition Event**
   Client sends `{"id":3,"type":"subscribe"}`.
   Server emits:
   ```json
   {"type":"event","event":"link_quality_changed","state":"connected","transport_mode":"relay","rtt_ms":112.4,"is_metered":true}
   ```
3. **Target Check**
   Client sends `{"id":5,"type":"check_target","host":"fileserver","port":9443}`.
   Server responds:
   ```json
   {"id":5,"type":"target_status","host":"fileserver","port":9443,"routed":true,"reachable":true,"rtt_ms":24.0,"reason":""}
   ```
4. **Disabled IPC Behavior**
   With `ipc.enabled: false`, `\\.\pipe\TurnBuckle\v1\ipc` does not exist; `CreateFileW` returns `ERROR_FILE_NOT_FOUND` (2). SyncCrest transitions cleanly to `NotInstalled` and performs zero UI errors.
