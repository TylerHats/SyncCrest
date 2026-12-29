# TurnBuckle VPN / zTNA Integration

SyncCrest includes an opt-in connector for **TurnBuckle** so sync decisions respond instantly to VPN/zTNA tunnel state, transport path (`direct` vs `relay`), RTT, and metered hints.

## Full IPC Specification
See [`docs/turnbuckle-ipc-spec.md`](../turnbuckle-ipc-spec.md) for the complete wire protocol, security DACL model, NDJSON schemas, reconnect rules, and golden test vectors.

## How SyncCrest Uses TurnBuckle
- **Zero-error when absent or disabled**: If `\\.\pipe\TurnBuckle\v1\ipc` is not present, SyncCrest silently backs off (`2s → 5s → 15s → 30s`).
- **Instant reconnect trigger**: Transitions to `connected` immediately wake sync catch-up/upload workers.
- **Clear status messaging**: Displays *"Waiting for TurnBuckle VPN"* when the tunnel is down instead of generic TCP timeouts.
- **Adaptive Tunnel Tuning**:
  - `relay` or `is_metered: true` → `256 KB` chunks, `3` streams, LZ4 compression ON.
  - `direct` with `rtt_ms > 45` → `512 KB` chunks, `8` streams, LZ4 compression ON.
  - `direct` with `rtt_ms <= 45` → `1 MB` chunks, `6` streams, LZ4 compression ON.
  - LAN (`< 12 ms`, non-VPN) → `4 MB` chunks, `8` streams, LZ4 auto-off above `80 MB/s`.

## Configuration
- **Machine-wide (Admin Settings → Mode & TurnBuckle)**: Enable/disable IPC client and customize pipe path.
- **Per-user (User Settings → Network & Integrations)**: Enable/disable listening for live TurnBuckle events and inspect current state.
