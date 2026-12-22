# Concepts & Invariants

`opensecond-screen` isolates the security and coordination rules for Cloud Computer live-screen sessions from networking, video encoding, and OS process management.

## 1. Local-Only Display Sidecar Isolation

The `Selkies` display sidecar runs inside the VM without any public inbound port. `SidecarBind::validate` permits only two shapes:

- Unprivileged loopback TCP: host literally equal to `127.0.0.1`, `::1`, or `localhost`, and `port >= 1024`.
- Internal Unix domain socket: absolute path under `/run/opensecond/` or `/var/run/opensecond/`, ending in `.sock` with a non-empty stem, `<= 256` bytes, ASCII `[A-Za-z0-9._/-]` only, no trailing slash, and no empty, `.`, or `..` segments.

Wildcard listeners (`0.0.0.0`, `::`), LAN/WAN addresses, IPv4-mapped IPv6 addresses, privileged ports, and static HTTP `Basic` credentials (`SidecarAuthMode::StaticBasicAuth`, `Basic ...` headers, `user:pass@` URIs) fail validation unconditionally.

## 2. Ephemeral Single-Use Viewer Tokens

`ViewerTokenClaims` binds each viewer grant to `(token_id, vm_id, session_id, viewer_id, principal, mode, issued_at, expires_at)`.

- **Injective canonical encoding:** `canonical_bytes()` prefixes the domain tag `opensecond-screen-viewer-token-v1`, writes every variable-length field with a big-endian `u32` length prefix, and appends big-endian `u64` timestamps. Distinct claim tuples map to distinct byte strings.
- **Constant-time verification:** `HmacSha256Auth` computes pure RFC 2104 `HMAC-SHA256` using zeroized key blocks and compares tags with `subtle::ConstantTimeEq`. `KeyRingVerifier` evaluates every key without short-circuiting so key index does not leak through timing.
- **Pre-state authentication:** `TokenRegistry::redeem` verifies policy bounds and the MAC **before** checking validity windows, revocations, replays, or scope, and mutates zero state on any error.
- **Fail-closed bounded replay tracking:** `redeem` and `revoke` refuse new live entries with `TokenError::RegistryCapacityExceeded` once capacity is reached rather than evicting unexpired tokens (which would reopen a replay window).

## 3. Single-Controller Arbitration & Owner Preemption

At most one attached viewer holds `active_controller` at any instant, and that viewer always has `AccessMode::Interactive`.

- **Immediate owner preemption:** an attached, unexpired, `interactive` viewer whose principal matches `config.owner` can always invoke `owner_take_control` (or `request_control`) to take control immediately from any non-owner.
- **Owner protection:** no non-owner can displace the human owner through `request_control` (`SessionError::ControlHeldByOwner`).
- **Release back:** `release_control_back` returns input authority to the previously preempted viewer only if it is still attached, `interactive`, and unexpired at `now`.

## 4. Viewer-Count & Sidecar Equivalence

Across every sequence of valid transitions on an open `ScreenSessionMachine`:

- `active_viewer_count() <= config.max_concurrent_viewers`.
- `sidecar_state == SidecarState::Running` if and only if `active_viewer_count() > 0`.
- `StartSidecar` is emitted strictly on `0 -> 1`; `StopSidecar` is emitted strictly on `>0 -> 0` (or when closing a running session).
- Every `ReportActiveViewers(n)` command matches the machine's post-transition viewer count.

When `ReportActiveViewers(0)` fires, a host VM sleep controller (such as `opensecond-provisioner::VmSleepMachine`) can start its 2-minute idle-display countdown and wake the display again on `ReportActiveViewers(1)`.

## 5. Bounded Signaling Contract

Every `SignalMessage` checks size, numeric bounds, and character safety before entering session state:

- `SdpPayload`: `<= 64 KiB`, begins with `v=0`, forbids control bytes outside `\r`, `\n`, `\t`.
- `IceCandidatePayload`: `<= 2 KiB`, begins with `candidate:`, forbids all control characters (preventing `CRLF` attribute injection).
- `ViewportResizePayload`: `640..=3840` × `480..=2160`, scale `100..=400%`; additionally requires `Interactive` mode and active input control.
- `QualityProfilePayload`: `1..=60` fps (capped by `endpoint.max_fps`), `128..=50_000` kbps with `min <= max`, keyframe interval `1..=30` s.
- `SignalEnvelope`: `<= 72 KiB` encoded, strictly increasing `seq`, non-decreasing `sent_at`.

## Where Guarantees Stop Holding

- **Persistence and multi-instance consistency:** the host relay must persist `TokenRegistry` and `ScreenSessionMachine` atomically so two relay workers cannot redeem the same `token_id` concurrently.
- **Key entropy and rotation hygiene:** callers must generate signing keys and `token_id` values from a CSPRNG outside this crate.
- **Media plane enforcement:** `Selkies` and the VM firewall must actually bind the validated local endpoint and enforce the negotiated bitrate/FPS ceilings.
