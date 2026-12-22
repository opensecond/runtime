# `opensecond-screen`

Zero-I/O live-screen session management and `Selkies` signaling policy for Cloud Computer desktops:

- **Display endpoint & binding policy** (`endpoint.rs`): accepts only unprivileged loopback TCP (`127.0.0.1`, `::1`, `localhost`, port `>= 1024`) or internal Unix domain sockets (`/run/opensecond/*.sock`, `/var/run/opensecond/*.sock`). Rejects wildcard/public binds, privileged ports, path traversal, and static `Basic` auth.
- **Ephemeral viewer tokens & capability leases** (`token.rs`): short-lived scoped grants (`view_only`, `interactive`), explicit `issued_at` / `expires_at` TTL bounds, pure RFC 2104 `HMAC-SHA256` with constant-time verification and zeroized keys, multi-key rotation (`KeyRingVerifier`), pluggable `TokenVerifier`, explicit revocation, and bounded fail-closed single-use replay protection.
- **Live-screen session state machine** (`session.rs`): deterministic `ScreenSessionMachine` enforcing `max_concurrent_viewers`, single-controller input arbitration, immediate human-owner preemption (with release-back), lease expiry cleanup, and pure `ScreenCommand` effects designed to compose cleanly with a VM sleep controller's 2-minute idle-display timer.
- **Validated `Selkies` signaling contract** (`signal.rs`): typed `serde`-serializable messages (`Offer`, `Answer`, `IceCandidate`, `ViewportResize`, `QualityProfile`, `ControlNotice`, `Heartbeat`) with strict dimension, frame-rate, bitrate, character-set, envelope-size, and sequence bounds.

## Reading order

| Step | File | What it defines |
| --- | --- | --- |
| 1 | [`src/error.rs`](src/error.rs) | `#[non_exhaustive]` typed error enums across every module |
| 2 | [`src/types.rs`](src/types.rs) | Validated IDs, `Principal`, `AccessMode`, and constant-time redacted `TokenMac` |
| 3 | [`src/endpoint.rs`](src/endpoint.rs) | `SidecarBind`, `DisplayEndpointConfig`, and static `Basic` auth rejection |
| 4 | [`src/token.rs`](src/token.rs) | `ViewerTokenClaims`, `HmacSha256Auth`, `KeyRingVerifier`, `TokenVerifier`, and `TokenRegistry` |
| 5 | [`src/signal.rs`](src/signal.rs) | `SignalMessage`, `SignalEnvelope`, and per-mode validation bounds |
| 6 | [`src/session.rs`](src/session.rs) | `ScreenSessionMachine`, `ScreenCommand`, and owner preemption rules |

Then read [`docs/CONCEPTS.md`](docs/CONCEPTS.md) for formal invariants and limits, [`docs/ADR-0001-live-screen-sessions.md`](docs/ADR-0001-live-screen-sessions.md) for architectural trade-offs, and run [`examples/walkthrough.rs`](examples/walkthrough.rs) with `cargo run -p opensecond-screen --example walkthrough`.

## Minimal snippet

```rust
use opensecond_screen::{
    DisplayEndpointConfig, HumanId, ScreenCommand, ScreenSessionConfig, ScreenSessionMachine,
    SessionId, VmId,
};

let endpoint = DisplayEndpointConfig::unix_socket("/run/opensecond/display-01.sock");
endpoint.validate()?;
let session = ScreenSessionMachine::new(ScreenSessionConfig::new(
    VmId::new("vm-01")?,
    SessionId::new("sess-01")?,
    HumanId::new("owner")?,
    endpoint,
))?;
assert!(session.is_display_idle());
assert_eq!(session.active_viewer_count(), 0);
let _ = ScreenCommand::StopSidecar;
# Ok::<(), opensecond_screen::ScreenError>(())
```

## What it doesn't do

- **Zero I/O, zero ambient clock, zero RNG, zero global state.** Callers generate high-entropy signing keys and token IDs, read wall/monotonic time, persist registry state, and execute `ScreenCommand` effects.
- **No video encoding or `WebRTC` media transport.** `Selkies` handles video capture, encoding, and `DTLS-SRTP` transport.
- **No sibling crate coupling.** `ReportActiveViewers(usize)` and `DisplayEndpointConfig` mirror the contracts of `opensecond-provisioner` without depending on it.
