//! Ephemeral viewer tokens, constant-time `HMAC-SHA256` verification, and single-use redemption.
//!
//! All evaluation is pure, deterministic, and parameterized by an explicit `now: u64` timestamp
//! (Unix seconds). High-entropy token IDs and signing keys are generated outside this crate; no
//! ambient RNG or clock is read.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::{Choice, ConstantTimeEq as _};
use zeroize::Zeroizing;

use crate::error::TokenError;
use crate::types::{
    AccessMode, Principal, SessionId, TOKEN_MAC_LEN, TokenId, TokenMac, ViewerId, VmId,
};

/// Domain-separation prefix for canonical viewer-token signing payloads.
pub const TOKEN_DOMAIN_TAG: &[u8] = b"opensecond-screen-viewer-token-v1";
/// Minimum allowed token lifetime in seconds.
pub const MIN_VIEWER_TOKEN_TTL_SECS: u64 = 1;
/// Default maximum allowed token lifetime in seconds (5 minutes).
pub const DEFAULT_MAX_VIEWER_TOKEN_TTL_SECS: u64 = 300;
/// Absolute upper ceiling for policy `max_ttl_secs` (15 minutes).
pub const ABSOLUTE_MAX_VIEWER_TOKEN_TTL_SECS: u64 = 900;
/// Minimum acceptable signing key length in bytes (256 bits).
pub const MIN_SIGNING_KEY_BYTES: usize = 32;
/// Default maximum number of live single-use replay entries held in [`TokenRegistry`].
pub const DEFAULT_MAX_REPLAY_ENTRIES: usize = 4_096;
/// Default maximum number of live explicit revocation entries held in [`TokenRegistry`].
pub const DEFAULT_MAX_REVOKED_ENTRIES: usize = 4_096;

const SHA256_BLOCK_LEN: usize = 64;

/// TTL and bounded-memory policy for issuing and redeeming viewer tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TokenPolicy {
    /// Minimum allowed `expires_at - issued_at` in seconds (`>= 1`).
    pub min_ttl_secs: u64,
    /// Maximum allowed `expires_at - issued_at` in seconds (`<= 900`).
    pub max_ttl_secs: u64,
    /// Maximum live entries retained in the single-use replay table (`>= 1`).
    pub max_replay_entries: usize,
    /// Maximum live entries retained in the revocation table (`>= 1`).
    pub max_revoked_entries: usize,
}

impl Default for TokenPolicy {
    fn default() -> Self {
        Self {
            min_ttl_secs: MIN_VIEWER_TOKEN_TTL_SECS,
            max_ttl_secs: DEFAULT_MAX_VIEWER_TOKEN_TTL_SECS,
            max_replay_entries: DEFAULT_MAX_REPLAY_ENTRIES,
            max_revoked_entries: DEFAULT_MAX_REVOKED_ENTRIES,
        }
    }
}

impl TokenPolicy {
    /// Validates TTL bounds and non-zero table capacities.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError::InvalidPolicy`] when any bound is zero, inverted, or exceeds
    /// [`ABSOLUTE_MAX_VIEWER_TOKEN_TTL_SECS`].
    pub const fn validate(&self) -> Result<(), TokenError> {
        if self.min_ttl_secs < MIN_VIEWER_TOKEN_TTL_SECS {
            return Err(TokenError::InvalidPolicy {
                reason: "min_ttl_secs must be at least 1 second",
            });
        }
        if self.max_ttl_secs < self.min_ttl_secs {
            return Err(TokenError::InvalidPolicy {
                reason: "max_ttl_secs must be greater than or equal to min_ttl_secs",
            });
        }
        if self.max_ttl_secs > ABSOLUTE_MAX_VIEWER_TOKEN_TTL_SECS {
            return Err(TokenError::InvalidPolicy {
                reason: "max_ttl_secs must not exceed 900 seconds",
            });
        }
        if self.max_replay_entries == 0 {
            return Err(TokenError::InvalidPolicy {
                reason: "max_replay_entries must be at least 1",
            });
        }
        if self.max_revoked_entries == 0 {
            return Err(TokenError::InvalidPolicy {
                reason: "max_revoked_entries must be at least 1",
            });
        }
        Ok(())
    }
}

/// Scoped, time-bounded claims signed inside a [`SignedViewerToken`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ViewerTokenClaims {
    /// Unique single-use token identifier (`jti`).
    pub token_id: TokenId,
    /// Target VM identifier.
    pub vm_id: VmId,
    /// Target live-screen session identifier.
    pub session_id: SessionId,
    /// Bound viewer attachment identifier.
    pub viewer_id: ViewerId,
    /// Authenticated human or agent principal.
    pub principal: Principal,
    /// Granted authority level (`view_only` or `interactive`).
    pub mode: AccessMode,
    /// Issuance timestamp (Unix seconds).
    pub issued_at: u64,
    /// Expiration timestamp (Unix seconds, strictly greater than `issued_at`).
    pub expires_at: u64,
}

impl ViewerTokenClaims {
    /// Returns the token lifetime in seconds (`0` if `expires_at <= issued_at`).
    pub const fn ttl_secs(&self) -> u64 {
        self.expires_at.saturating_sub(self.issued_at)
    }

    /// Returns `true` when `now >= expires_at`.
    pub const fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }

    /// Returns `true` when `issued_at <= now < expires_at`.
    pub const fn is_within_validity_window(&self, now: u64) -> bool {
        now >= self.issued_at && now < self.expires_at
    }

    /// Checks `expires_at > issued_at` and TTL bounds against `policy`.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError`] if `policy` is invalid, `expires_at <= issued_at`, or the lifetime
    /// lies outside `[policy.min_ttl_secs, policy.max_ttl_secs]`.
    pub fn validate_bounds(&self, policy: &TokenPolicy) -> Result<(), TokenError> {
        policy.validate()?;
        if self.expires_at <= self.issued_at {
            return Err(TokenError::InvalidLifetime {
                issued_at: self.issued_at,
                expires_at: self.expires_at,
            });
        }
        let ttl_secs = self.expires_at - self.issued_at;
        if ttl_secs < policy.min_ttl_secs {
            return Err(TokenError::TtlTooShort {
                ttl_secs,
                min_ttl_secs: policy.min_ttl_secs,
            });
        }
        if ttl_secs > policy.max_ttl_secs {
            return Err(TokenError::TtlTooLong {
                ttl_secs,
                max_ttl_secs: policy.max_ttl_secs,
            });
        }
        Ok(())
    }

    /// Produces the injective, domain-separated, length-prefixed canonical byte encoding signed
    /// by token authenticators.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(192);
        put_bytes(&mut out, TOKEN_DOMAIN_TAG);
        put_bytes(&mut out, self.token_id.as_str().as_bytes());
        put_bytes(&mut out, self.vm_id.as_str().as_bytes());
        put_bytes(&mut out, self.session_id.as_str().as_bytes());
        put_bytes(&mut out, self.viewer_id.as_str().as_bytes());
        let principal_kind = if self.principal.is_human() {
            b"human" as &[u8]
        } else {
            b"agent" as &[u8]
        };
        put_bytes(&mut out, principal_kind);
        put_bytes(&mut out, self.principal.as_str().as_bytes());
        put_bytes(&mut out, self.mode.as_str().as_bytes());
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out
    }
}

fn put_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

/// Viewer token pairing scoped [`ViewerTokenClaims`] with a constant-time [`TokenMac`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedViewerToken {
    /// Authenticated token claims.
    pub claims: ViewerTokenClaims,
    /// `HMAC-SHA256` (or verifier-defined) authentication tag over [`ViewerTokenClaims::canonical_bytes`].
    pub mac: TokenMac,
}

/// Secret signing key zeroized on drop and redacted from `Debug` output.
///
/// Intentionally does not implement `Serialize` or `Deserialize`.
#[derive(Clone)]
pub struct SigningKey(Zeroizing<Vec<u8>>);

impl SigningKey {
    /// Validates and wraps a raw signing key of at least [`MIN_SIGNING_KEY_BYTES`] bytes.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError::EmptySecret`] if empty or [`TokenError::WeakKey`] if shorter than
    /// [`MIN_SIGNING_KEY_BYTES`].
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, TokenError> {
        let raw = Zeroizing::new(bytes.into());
        if raw.is_empty() {
            return Err(TokenError::EmptySecret);
        }
        if raw.len() < MIN_SIGNING_KEY_BYTES {
            return Err(TokenError::WeakKey {
                found: raw.len(),
                min: MIN_SIGNING_KEY_BYTES,
            });
        }
        Ok(Self(raw))
    }

    /// Borrows the raw key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns the key length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` when empty (always `false` for validated keys).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKey([REDACTED])")
    }
}

/// Computes pure RFC 2104 `HMAC-SHA256(key, message)` without ambient state or I/O.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> TokenMac {
    let mut key_block = Zeroizing::new([0u8; SHA256_BLOCK_LEN]);
    if key.len() > SHA256_BLOCK_LEN {
        let digest = Sha256::digest(key);
        key_block[..TOKEN_MAC_LEN].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; SHA256_BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5cu8; SHA256_BLOCK_LEN]);
    for idx in 0..SHA256_BLOCK_LEN {
        ipad[idx] ^= key_block[idx];
        opad[idx] ^= key_block[idx];
    }

    let mut inner = Sha256::new();
    inner.update(*ipad);
    inner.update(message);
    let inner_out = inner.finalize();
    let mut inner_bytes = Zeroizing::new([0u8; TOKEN_MAC_LEN]);
    inner_bytes.copy_from_slice(&inner_out);

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(*inner_bytes);
    let outer_digest = outer.finalize();

    let mut tag = [0u8; TOKEN_MAC_LEN];
    tag.copy_from_slice(&outer_digest);
    TokenMac::from_bytes(tag)
}

/// Pluggable constant-time MAC or signature verifier for viewer tokens.
pub trait TokenVerifier {
    /// Verifies `mac` over `canonical_payload`.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError::InvalidSignature`] if authentication fails.
    fn verify(&self, canonical_payload: &[u8], mac: &TokenMac) -> Result<(), TokenError>;
}

/// Single-key RFC 2104 `HMAC-SHA256` issuer and constant-time verifier.
#[derive(Clone)]
pub struct HmacSha256Auth {
    key: SigningKey,
}

impl HmacSha256Auth {
    /// Constructs a new authenticator from a validated [`SigningKey`].
    pub const fn new(key: SigningKey) -> Self {
        Self { key }
    }

    /// Computes the `HMAC-SHA256` tag over `claims.canonical_bytes()`.
    pub fn sign_claims(&self, claims: &ViewerTokenClaims) -> TokenMac {
        hmac_sha256(self.key.as_bytes(), &claims.canonical_bytes())
    }

    /// Validates `claims` against `policy` and produces a [`SignedViewerToken`].
    ///
    /// # Errors
    ///
    /// Returns [`TokenError`] if `policy` or `claims` violate lifetime bounds.
    pub fn issue(
        &self,
        claims: ViewerTokenClaims,
        policy: &TokenPolicy,
    ) -> Result<SignedViewerToken, TokenError> {
        claims.validate_bounds(policy)?;
        let mac = self.sign_claims(&claims);
        Ok(SignedViewerToken { claims, mac })
    }

    fn verify_choice(&self, canonical_payload: &[u8], mac: &TokenMac) -> Choice {
        let expected = hmac_sha256(self.key.as_bytes(), canonical_payload);
        expected.as_bytes().ct_eq(mac.as_bytes())
    }
}

impl fmt::Debug for HmacSha256Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HmacSha256Auth([REDACTED])")
    }
}

impl TokenVerifier for HmacSha256Auth {
    fn verify(&self, canonical_payload: &[u8], mac: &TokenMac) -> Result<(), TokenError> {
        if bool::from(self.verify_choice(canonical_payload, mac)) {
            Ok(())
        } else {
            Err(TokenError::InvalidSignature)
        }
    }
}

/// Multi-key `HMAC-SHA256` verifier supporting zero-downtime key rotation.
///
/// Always checks every configured key and combines results with bitwise `Choice` OR so key
/// position does not leak via timing.
#[derive(Clone)]
pub struct KeyRingVerifier {
    keys: Vec<HmacSha256Auth>,
}

impl KeyRingVerifier {
    /// Constructs a keyring verifier containing at least one authenticator.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError::EmptySecret`] if `keys` is empty.
    pub fn new(keys: Vec<HmacSha256Auth>) -> Result<Self, TokenError> {
        if keys.is_empty() {
            return Err(TokenError::EmptySecret);
        }
        Ok(Self { keys })
    }

    /// Returns the number of configured verification keys.
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }
}

impl fmt::Debug for KeyRingVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyRingVerifier")
            .field("key_count", &self.keys.len())
            .finish()
    }
}

impl TokenVerifier for KeyRingVerifier {
    fn verify(&self, canonical_payload: &[u8], mac: &TokenMac) -> Result<(), TokenError> {
        let mut matched = Choice::from(0u8);
        for key in &self.keys {
            matched |= key.verify_choice(canonical_payload, mac);
        }
        if bool::from(matched) {
            Ok(())
        } else {
            Err(TokenError::InvalidSignature)
        }
    }
}

/// Scope constraints enforced when redeeming a viewer token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedTokenScope {
    /// Expected target VM identifier.
    pub vm_id: VmId,
    /// Expected target live-screen session identifier.
    pub session_id: SessionId,
    /// Minimum required authority level.
    pub required_mode: AccessMode,
    /// Optional exact viewer ID constraint.
    pub expected_viewer_id: Option<ViewerId>,
}

/// Capability lease produced by a single successful token redemption.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ViewerLease {
    /// Unique identifier of the redeemed token.
    pub token_id: TokenId,
    /// Target VM identifier.
    pub vm_id: VmId,
    /// Target session identifier.
    pub session_id: SessionId,
    /// Bound viewer attachment identifier.
    pub viewer_id: ViewerId,
    /// Authenticated principal holding this lease.
    pub principal: Principal,
    /// Granted viewer access mode.
    pub mode: AccessMode,
    /// Token issuance timestamp (Unix seconds).
    pub issued_at: u64,
    /// Timestamp when the token was redeemed (Unix seconds).
    pub redeemed_at: u64,
    /// Lease expiration timestamp (Unix seconds).
    pub expires_at: u64,
}

impl ViewerLease {
    /// Returns `true` when `now >= expires_at`.
    pub const fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }

    /// Returns `true` when `redeemed_at <= now < expires_at`.
    pub const fn is_active(&self, now: u64) -> bool {
        now >= self.redeemed_at && now < self.expires_at
    }
}

/// Counts of expired entries purged by [`TokenRegistry::prune`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PruneStats {
    /// Expired single-use replay entries removed.
    pub redeemed_removed: usize,
    /// Expired explicit revocation entries removed.
    pub revoked_removed: usize,
}

/// Bounded, fail-closed single-use replay and revocation registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenRegistry {
    policy: TokenPolicy,
    last_now: Option<u64>,
    redeemed: BTreeMap<TokenId, u64>,
    revoked: BTreeMap<TokenId, Option<u64>>,
}

impl TokenRegistry {
    /// Validates `policy` and constructs an empty registry.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError::InvalidPolicy`] when `policy` fails validation.
    pub fn new(policy: TokenPolicy) -> Result<Self, TokenError> {
        policy.validate()?;
        Ok(Self {
            policy,
            last_now: None,
            redeemed: BTreeMap::new(),
            revoked: BTreeMap::new(),
        })
    }

    /// Constructs an empty registry with default policy bounds.
    pub fn with_default_policy() -> Self {
        Self {
            policy: TokenPolicy::default(),
            last_now: None,
            redeemed: BTreeMap::new(),
            revoked: BTreeMap::new(),
        }
    }

    /// Returns the active [`TokenPolicy`].
    pub const fn policy(&self) -> &TokenPolicy {
        &self.policy
    }

    /// Returns the total number of stored replay entries (including not-yet-pruned expired ones).
    pub fn redeemed_count(&self) -> usize {
        self.redeemed.len()
    }

    /// Returns the total number of stored revocation entries.
    pub fn revoked_count(&self) -> usize {
        self.revoked.len()
    }

    /// Returns `true` if `token_id` is currently recorded as redeemed.
    pub fn is_redeemed(&self, token_id: &TokenId) -> bool {
        self.redeemed.contains_key(token_id)
    }

    /// Returns `true` if `token_id` is currently recorded as revoked.
    pub fn is_revoked(&self, token_id: &TokenId) -> bool {
        self.revoked.contains_key(token_id)
    }

    /// Returns the last monotonic timestamp observed by this registry.
    pub const fn last_now(&self) -> Option<u64> {
        self.last_now
    }

    fn check_clock(&self, now: u64) -> Result<(), TokenError> {
        if let Some(last_seen) = self.last_now
            && now < last_seen
        {
            return Err(TokenError::ClockRegression { last_seen, now });
        }
        Ok(())
    }

    fn prune_inner(&mut self, now: u64) -> PruneStats {
        let redeemed_before = self.redeemed.len();
        self.redeemed.retain(|_, &mut exp| exp > now);
        let redeemed_removed = redeemed_before - self.redeemed.len();

        let revoked_before = self.revoked.len();
        self.revoked.retain(|_, &mut exp| match exp {
            Some(expires_at) => expires_at > now,
            None => true,
        });
        let revoked_removed = revoked_before - self.revoked.len();

        PruneStats {
            redeemed_removed,
            revoked_removed,
        }
    }

    /// Removes expired replay and revocation entries as of `now`.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError::ClockRegression`] if `now` precedes the registry's last observed
    /// timestamp.
    pub fn prune(&mut self, now: u64) -> Result<PruneStats, TokenError> {
        self.check_clock(now)?;
        let stats = self.prune_inner(now);
        self.last_now = Some(now);
        Ok(stats)
    }

    /// Explicitly revokes `token_id`.
    ///
    /// When `expires_at` is `Some(ts)`, the revocation entry becomes eligible for pruning once
    /// `now >= ts`. When `None`, it remains until manually cleared. Fails closed without mutating
    /// state if the live revocation table is already at capacity.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError::ClockRegression`] or [`TokenError::RegistryCapacityExceeded`].
    pub fn revoke(
        &mut self,
        token_id: TokenId,
        expires_at: Option<u64>,
        now: u64,
    ) -> Result<(), TokenError> {
        self.check_clock(now)?;
        if !self.revoked.contains_key(&token_id) {
            let live_revoked = self
                .revoked
                .values()
                .filter(|&&exp| exp.is_none_or(|ts| ts > now))
                .count();
            if live_revoked >= self.policy.max_revoked_entries {
                return Err(TokenError::RegistryCapacityExceeded {
                    max_entries: self.policy.max_revoked_entries,
                });
            }
        }
        self.prune_inner(now);
        self.revoked.insert(token_id, expires_at);
        self.last_now = Some(now);
        Ok(())
    }

    /// Verifies and redeems a single-use viewer token into a [`ViewerLease`].
    ///
    /// Validation is atomic and ordered to avoid revealing replay/revocation/scope state before
    /// MAC verification:
    /// 1. Clock monotonicity check
    /// 2. Policy & TTL bounds check
    /// 3. Constant-time MAC verification via `verifier`
    /// 4. Validity window (`issued_at <= now < expires_at`)
    /// 5. Explicit revocation check
    /// 6. Single-use replay check
    /// 7. VM, session, optional viewer, and `AccessMode` scope checks
    /// 8. Fail-closed bounded capacity check for live replay entries
    /// 9. Atomic prune + replay record insertion + clock advance
    ///
    /// # Errors
    ///
    /// Returns [`TokenError`] on any failed check; leaves the registry completely unchanged on
    /// error.
    pub fn redeem<V: TokenVerifier>(
        &mut self,
        token: &SignedViewerToken,
        expected: &ExpectedTokenScope,
        verifier: &V,
        now: u64,
    ) -> Result<ViewerLease, TokenError> {
        self.check_clock(now)?;
        token.claims.validate_bounds(&self.policy)?;
        verifier.verify(&token.claims.canonical_bytes(), &token.mac)?;

        if now < token.claims.issued_at {
            return Err(TokenError::NotYetValid {
                issued_at: token.claims.issued_at,
                now,
            });
        }
        if now >= token.claims.expires_at {
            return Err(TokenError::Expired {
                expires_at: token.claims.expires_at,
                now,
            });
        }
        if self.revoked.contains_key(&token.claims.token_id) {
            return Err(TokenError::Revoked {
                token_id: token.claims.token_id.clone(),
            });
        }
        if self.redeemed.contains_key(&token.claims.token_id) {
            return Err(TokenError::Replayed {
                token_id: token.claims.token_id.clone(),
            });
        }
        check_scope(&token.claims, expected)?;

        let live_redeemed = self.redeemed.values().filter(|&&exp| exp > now).count();
        if live_redeemed >= self.policy.max_replay_entries {
            return Err(TokenError::RegistryCapacityExceeded {
                max_entries: self.policy.max_replay_entries,
            });
        }

        self.prune_inner(now);
        self.redeemed
            .insert(token.claims.token_id.clone(), token.claims.expires_at);
        self.last_now = Some(now);

        Ok(ViewerLease {
            token_id: token.claims.token_id.clone(),
            vm_id: token.claims.vm_id.clone(),
            session_id: token.claims.session_id.clone(),
            viewer_id: token.claims.viewer_id.clone(),
            principal: token.claims.principal.clone(),
            mode: token.claims.mode,
            issued_at: token.claims.issued_at,
            redeemed_at: now,
            expires_at: token.claims.expires_at,
        })
    }
}

fn check_scope(
    claims: &ViewerTokenClaims,
    expected: &ExpectedTokenScope,
) -> Result<(), TokenError> {
    if claims.vm_id != expected.vm_id {
        return Err(TokenError::ScopeMismatch {
            field: "vm_id",
            expected: expected.vm_id.to_string(),
            found: claims.vm_id.to_string(),
        });
    }
    if claims.session_id != expected.session_id {
        return Err(TokenError::ScopeMismatch {
            field: "session_id",
            expected: expected.session_id.to_string(),
            found: claims.session_id.to_string(),
        });
    }
    if let Some(ref viewer_id) = expected.expected_viewer_id
        && &claims.viewer_id != viewer_id
    {
        return Err(TokenError::ScopeMismatch {
            field: "viewer_id",
            expected: viewer_id.to_string(),
            found: claims.viewer_id.to_string(),
        });
    }
    if !claims.mode.satisfies(expected.required_mode) {
        return Err(TokenError::ScopeMismatch {
            field: "mode",
            expected: expected.required_mode.to_string(),
            found: claims.mode.to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_key(byte: u8) -> SigningKey {
        SigningKey::new([byte; 32]).unwrap()
    }

    fn sample_claims(
        token_id: &str,
        mode: AccessMode,
        issued_at: u64,
        ttl: u64,
    ) -> ViewerTokenClaims {
        ViewerTokenClaims {
            token_id: TokenId::new(token_id).unwrap(),
            vm_id: VmId::new("vm-01").unwrap(),
            session_id: SessionId::new("sess-01").unwrap(),
            viewer_id: ViewerId::new("viewer-01").unwrap(),
            principal: Principal::agent("agent-01").unwrap(),
            mode,
            issued_at,
            expires_at: issued_at + ttl,
        }
    }

    fn sample_scope(required_mode: AccessMode) -> ExpectedTokenScope {
        ExpectedTokenScope {
            vm_id: VmId::new("vm-01").unwrap(),
            session_id: SessionId::new("sess-01").unwrap(),
            required_mode,
            expected_viewer_id: Some(ViewerId::new("viewer-01").unwrap()),
        }
    }

    #[test]
    fn rfc4231_hmac_sha256_vectors() {
        // Test Case 1
        let k1 = [0x0bu8; 20];
        assert_eq!(
            hmac_sha256(&k1, b"Hi There").to_hex(),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // Test Case 2
        assert_eq!(
            hmac_sha256(b"Jefe", b"what do ya want for nothing?").to_hex(),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test Case 3
        let k3 = [0xaau8; 20];
        let d3 = [0xddu8; 50];
        assert_eq!(
            hmac_sha256(&k3, &d3).to_hex(),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );
        // Test Case 6 (key > 64 bytes triggers SHA-256 pre-hash)
        let k6 = [0xaau8; 131];
        assert_eq!(
            hmac_sha256(
                &k6,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )
            .to_hex(),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn key_validation_and_redacted_debug() {
        assert!(matches!(
            SigningKey::new(vec![]),
            Err(TokenError::EmptySecret)
        ));
        assert!(matches!(
            SigningKey::new([0x11u8; 31]),
            Err(TokenError::WeakKey { found: 31, min: 32 })
        ));
        let key = sample_key(0x22);
        assert_eq!(format!("{key:?}"), "SigningKey([REDACTED])");
        let auth = HmacSha256Auth::new(key);
        assert_eq!(format!("{auth:?}"), "HmacSha256Auth([REDACTED])");
    }

    #[test]
    fn issue_redeem_replay_revoke_and_expiry() {
        let policy = TokenPolicy::default();
        let auth = HmacSha256Auth::new(sample_key(0x33));
        let mut reg = TokenRegistry::with_default_policy();

        let tok = auth
            .issue(
                sample_claims("tok-1", AccessMode::Interactive, 1_000, 60),
                &policy,
            )
            .unwrap();

        // Not yet valid leaves registry untouched.
        assert_eq!(
            reg.redeem(&tok, &sample_scope(AccessMode::ViewOnly), &auth, 999),
            Err(TokenError::NotYetValid {
                issued_at: 1_000,
                now: 999
            })
        );
        assert_eq!(reg.last_now(), None);

        // First redemption succeeds.
        let lease = reg
            .redeem(&tok, &sample_scope(AccessMode::ViewOnly), &auth, 1_010)
            .unwrap();
        assert_eq!(lease.redeemed_at, 1_010);
        assert!(lease.is_active(1_059));
        assert!(lease.is_expired(1_060));

        // Second redemption rejected as replay.
        assert_eq!(
            reg.redeem(&tok, &sample_scope(AccessMode::ViewOnly), &auth, 1_011),
            Err(TokenError::Replayed {
                token_id: TokenId::new("tok-1").unwrap()
            })
        );

        // Explicit revocation blocks redemption.
        let tok2 = auth
            .issue(
                sample_claims("tok-2", AccessMode::ViewOnly, 1_000, 60),
                &policy,
            )
            .unwrap();
        reg.revoke(TokenId::new("tok-2").unwrap(), Some(1_060), 1_015)
            .unwrap();
        assert_eq!(
            reg.redeem(&tok2, &sample_scope(AccessMode::ViewOnly), &auth, 1_020),
            Err(TokenError::Revoked {
                token_id: TokenId::new("tok-2").unwrap()
            })
        );

        // Expiry blocks redemption.
        assert_eq!(
            reg.redeem(&tok2, &sample_scope(AccessMode::ViewOnly), &auth, 1_060),
            Err(TokenError::Expired {
                expires_at: 1_060,
                now: 1_060
            })
        );

        // Clock regression rejected.
        assert_eq!(
            reg.prune(1_014),
            Err(TokenError::ClockRegression {
                last_seen: 1_015,
                now: 1_014
            })
        );
    }

    #[test]
    fn mac_checked_before_replay_and_scope_errors() {
        let policy = TokenPolicy::default();
        let auth = HmacSha256Auth::new(sample_key(0x44));
        let mut reg = TokenRegistry::with_default_policy();
        let mut tok = auth
            .issue(
                sample_claims("tok-mac", AccessMode::ViewOnly, 1_000, 60),
                &policy,
            )
            .unwrap();
        tok.mac = TokenMac::from_bytes([0xff; TOKEN_MAC_LEN]);

        let wrong_scope = sample_scope(AccessMode::Interactive);
        assert_eq!(
            reg.redeem(&tok, &wrong_scope, &auth, 1_010),
            Err(TokenError::InvalidSignature)
        );
        assert_eq!(reg.redeemed_count(), 0);
        assert_eq!(reg.last_now(), None);
    }

    #[test]
    fn key_rotation_and_capacity_fail_closed() {
        let policy = TokenPolicy {
            min_ttl_secs: 1,
            max_ttl_secs: 60,
            max_replay_entries: 1,
            max_revoked_entries: 1,
        };
        let old_auth = HmacSha256Auth::new(sample_key(0x55));
        let new_auth = HmacSha256Auth::new(sample_key(0x66));
        let ring = KeyRingVerifier::new(vec![old_auth.clone(), new_auth.clone()]).unwrap();
        assert_eq!(ring.key_count(), 2);

        let mut reg = TokenRegistry::new(policy).unwrap();
        let t1 = old_auth
            .issue(
                sample_claims("tok-a", AccessMode::ViewOnly, 1_000, 10),
                &policy,
            )
            .unwrap();
        let t2 = new_auth
            .issue(
                sample_claims("tok-b", AccessMode::ViewOnly, 1_000, 20),
                &policy,
            )
            .unwrap();
        reg.redeem(&t1, &sample_scope(AccessMode::ViewOnly), &ring, 1_001)
            .unwrap();
        // While t1 is still live, table is full and fails closed.
        assert_eq!(
            reg.redeem(&t2, &sample_scope(AccessMode::ViewOnly), &ring, 1_005),
            Err(TokenError::RegistryCapacityExceeded { max_entries: 1 })
        );
        // Once t1 expires at 1_010, pruning makes room for t2.
        reg.redeem(&t2, &sample_scope(AccessMode::ViewOnly), &ring, 1_010)
            .unwrap();
        assert_eq!(reg.redeemed_count(), 1);
    }

    #[test]
    fn supports_pluggable_verifier() {
        struct FixedTagVerifier(TokenMac);
        impl TokenVerifier for FixedTagVerifier {
            fn verify(&self, _canonical_payload: &[u8], mac: &TokenMac) -> Result<(), TokenError> {
                if &self.0 == mac {
                    Ok(())
                } else {
                    Err(TokenError::InvalidSignature)
                }
            }
        }

        let tag = TokenMac::from_bytes([0x77; TOKEN_MAC_LEN]);
        let verifier = FixedTagVerifier(tag.clone());
        let token = SignedViewerToken {
            claims: sample_claims("tok-ext", AccessMode::ViewOnly, 2_000, 30),
            mac: tag,
        };
        let mut reg = TokenRegistry::with_default_policy();
        let lease = reg
            .redeem(
                &token,
                &sample_scope(AccessMode::ViewOnly),
                &verifier,
                2_005,
            )
            .unwrap();
        assert_eq!(lease.token_id, TokenId::new("tok-ext").unwrap());
    }
}
