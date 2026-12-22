# ADR-0001: Pure Live-Screen Session & Signaling Policy Crate

## Status

Accepted

## Context

Cloud Computer VMs expose live interactive desktop streams over a local `Selkies` sidecar reached solely through an outbound relay uplink. Three separate components — the relay, the VM controller, and mobile/desktop viewer clients — must agree on endpoint isolation, short-lived viewer authorization, single-controller input preemption, and signaling payload bounds without duplicating fragile validation logic or coupling to any runtime framework.

## Decision

1. **Zero-I/O, zero-clock, zero-RNG core.** Every function accepts explicit `now: u64` Unix-second timestamps and returns pure data or `ScreenCommand` effects. Video capture and `WebRTC` transport stay strictly in `Selkies`.
2. **Zero sibling crate coupling.** `DisplayEndpointConfig` and `ScreenCommand::ReportActiveViewers(usize)` intentionally mirror `opensecond-provisioner`'s `DisplaySidecarConfig` and `VmSleepMachine` viewer hooks via standalone value types so `opensecond-screen` can be embedded independently.
3. **RFC 2104 `HMAC-SHA256` with pluggable `TokenVerifier`.** Using only existing workspace dependencies (`sha2`, `subtle`, `zeroize`), the crate provides constant-time `HmacSha256Auth` and `KeyRingVerifier` out of the box while letting hosts plug in asymmetric or external verifiers via `TokenVerifier`.
4. **Fail-closed bounded replay tracking.** `TokenRegistry` refuses new redemptions once live entries fill `max_replay_entries` instead of evicting unexpired entries. This trades availability under extreme token floods for strict single-use replay safety.
5. **Immediate human-owner preemption.** The configured `HumanId` owner can always reclaim input control immediately and optionally return control to the previously preempted agent once done.

## Consequences

- Every transition, security rejection, and wire payload can be verified deterministically with unit, integration, and `proptest` suites.
- Hosts remain responsible for CSPRNG key/token generation, atomic durable storage of `TokenRegistry`, executing `ScreenCommand` effects, and enforcing `Selkies` media-plane limits.
