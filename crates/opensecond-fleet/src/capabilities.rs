//! Self-probed host capability snapshots with drift (`lost_since_ms`) tracking and per-node
//! deny-lists (`never`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::id::CapabilityTag;

/// Maximum character length preserved for a single capability probe's diagnostic reason.
pub const MAX_CAPABILITY_REASON_CHARS: usize = 200;

/// Truncates a diagnostic reason string to at most [`MAX_CAPABILITY_REASON_CHARS`] Unicode scalar
/// values, appending an ellipsis (`…`) when truncated.
#[must_use]
pub fn truncate_capability_reason(raw: &str) -> String {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if count <= MAX_CAPABILITY_REASON_CHARS {
        return trimmed.to_owned();
    }
    let keep = MAX_CAPABILITY_REASON_CHARS.saturating_sub(1);
    let mut out: String = trimmed.chars().take(keep).collect();
    out.push('…');
    out
}

/// One point-in-time host capability probe reported by a node runner.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityProbe {
    /// Strictly lowercase capability tag (for example `"browser"`, `"xcode"`, `"gpu"`).
    pub name: CapabilityTag,
    /// Whether the capability check succeeded on the host.
    pub ok: bool,
    /// Human-readable diagnostic explaining what was found or what is missing.
    pub reason: String,
    /// Caller-supplied timestamp in milliseconds when the check completed.
    pub checked_at_ms: u64,
}

impl CapabilityProbe {
    /// Constructs a new [`CapabilityProbe`], truncating `reason` safely to
    /// [`MAX_CAPABILITY_REASON_CHARS`] Unicode characters.
    #[must_use]
    pub fn new(name: CapabilityTag, ok: bool, reason: impl AsRef<str>, checked_at_ms: u64) -> Self {
        Self {
            name,
            ok,
            reason: truncate_capability_reason(reason.as_ref()),
            checked_at_ms,
        }
    }
}

/// Persistent state for a single probed capability on a node, including drift detection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityState {
    /// Latest probe result (`true` = available, `false` = unavailable).
    pub ok: bool,
    /// Latest human-readable diagnostic reason.
    pub reason: String,
    /// Timestamp in milliseconds of the latest probe.
    pub checked_at_ms: u64,
    /// Whether this capability was ever observed as `ok == true` on this node.
    #[serde(default)]
    pub ever_ok: bool,
    /// Timestamp in milliseconds when a previously healthy capability flipped to `ok == false`.
    /// Cleared automatically once a subsequent probe reports `ok == true`.
    #[serde(default)]
    pub lost_since_ms: Option<u64>,
}

/// Drift report for a capability that was previously healthy on a node and is currently failing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LostCapability {
    /// Capability tag that drifted from healthy to unhealthy.
    pub name: CapabilityTag,
    /// Timestamp in milliseconds when the capability was first observed lost.
    pub lost_since_ms: u64,
    /// Latest diagnostic reason explaining why the check is failing.
    pub reason: String,
}

/// Complete map of auto-probed capabilities for one node, preserving drift across restarts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySnapshot {
    probes: BTreeMap<CapabilityTag, CapabilityState>,
}

impl CapabilitySnapshot {
    /// Creates an empty [`CapabilitySnapshot`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            probes: BTreeMap::new(),
        }
    }

    /// Returns `true` if no capability probes have been recorded yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.probes.is_empty()
    }

    /// Returns the number of tracked capability probes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.probes.len()
    }

    /// Returns the recorded state for `name`, if present.
    #[must_use]
    pub fn get(&self, name: &CapabilityTag) -> Option<&CapabilityState> {
        self.probes.get(name)
    }

    /// Returns all tracked capability states sorted by [`CapabilityTag`].
    #[must_use]
    pub const fn probes(&self) -> &BTreeMap<CapabilityTag, CapabilityState> {
        &self.probes
    }

    /// Ingests one [`CapabilityProbe`], latching `lost_since_ms` whenever a previously healthy
    /// capability becomes unavailable and clearing it upon recovery.
    pub fn apply_probe(&mut self, probe: CapabilityProbe) {
        let reason = truncate_capability_reason(&probe.reason);
        match self.probes.get_mut(&probe.name) {
            Some(existing) => {
                if probe.checked_at_ms < existing.checked_at_ms {
                    return;
                }
                if probe.ok {
                    existing.ok = true;
                    existing.ever_ok = true;
                    existing.lost_since_ms = None;
                } else {
                    if existing.ok || (existing.ever_ok && existing.lost_since_ms.is_none()) {
                        existing.lost_since_ms = Some(probe.checked_at_ms);
                    }
                    existing.ok = false;
                }
                existing.reason = reason;
                existing.checked_at_ms = probe.checked_at_ms;
            }
            None => {
                self.probes.insert(
                    probe.name,
                    CapabilityState {
                        ok: probe.ok,
                        reason,
                        checked_at_ms: probe.checked_at_ms,
                        ever_ok: probe.ok,
                        lost_since_ms: None,
                    },
                );
            }
        }
    }

    /// Ingests a batch of [`CapabilityProbe`] observations.
    pub fn apply_probes(&mut self, probes: impl IntoIterator<Item = CapabilityProbe>) {
        for probe in probes {
            self.apply_probe(probe);
        }
    }

    /// Returns the set of currently available capability tags excluding any tags listed in
    /// `never`.
    #[must_use]
    pub fn effective_capabilities(
        &self,
        never: &BTreeSet<CapabilityTag>,
    ) -> BTreeSet<CapabilityTag> {
        self.probes
            .iter()
            .filter(|(tag, state)| state.ok && !never.contains(*tag))
            .map(|(tag, _)| tag.clone())
            .collect()
    }

    /// Returns every capability that drifted from `ok == true` to `ok == false` and is not
    /// suppressed by `never`, sorted by [`CapabilityTag`].
    #[must_use]
    pub fn lost_capabilities(&self, never: &BTreeSet<CapabilityTag>) -> Vec<LostCapability> {
        self.probes
            .iter()
            .filter_map(|(tag, state)| {
                if state.ok || never.contains(tag) {
                    return None;
                }
                let lost_since_ms = state.lost_since_ms?;
                Some(LostCapability {
                    name: tag.clone(),
                    lost_since_ms,
                    reason: state.reason.clone(),
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag(raw: &str) -> CapabilityTag {
        CapabilityTag::new(raw).expect("valid test tag")
    }

    #[test]
    fn drift_latches_on_loss_persists_across_failures_and_clears_on_recovery() {
        let mut snap = CapabilitySnapshot::new();

        // Initially absent capability is not marked as "lost".
        snap.apply_probe(CapabilityProbe::new(
            tag("xcode"),
            false,
            "not macOS",
            1_000,
        ));
        assert_eq!(snap.lost_capabilities(&BTreeSet::new()), Vec::new());

        // Healthy browser capability becomes available.
        snap.apply_probe(CapabilityProbe::new(
            tag("browser"),
            true,
            "chromium 135",
            1_000,
        ));
        assert!(
            snap.effective_capabilities(&BTreeSet::new())
                .contains(&tag("browser"))
        );
        assert_eq!(snap.lost_capabilities(&BTreeSet::new()), Vec::new());

        // Browser breaks at t=5_000 -> latches lost_since_ms = 5_000.
        snap.apply_probe(CapabilityProbe::new(
            tag("browser"),
            false,
            "cache deleted",
            5_000,
        ));
        assert!(
            !snap
                .effective_capabilities(&BTreeSet::new())
                .contains(&tag("browser"))
        );
        let lost = snap.lost_capabilities(&BTreeSet::new());
        assert_eq!(lost.len(), 1);
        assert_eq!(lost[0].name, tag("browser"));
        assert_eq!(lost[0].lost_since_ms, 5_000);

        // Subsequent failure at t=9_000 keeps original lost_since_ms = 5_000 and updates reason.
        snap.apply_probe(CapabilityProbe::new(
            tag("browser"),
            false,
            "still missing",
            9_000,
        ));
        let lost = snap.lost_capabilities(&BTreeSet::new());
        assert_eq!(lost[0].lost_since_ms, 5_000);
        assert_eq!(lost[0].reason, "still missing");

        // Suppressing via `never` hides both effective and lost reporting.
        let never = BTreeSet::from([tag("browser")]);
        assert_eq!(snap.lost_capabilities(&never), Vec::new());

        // Recovery at t=12_000 clears lost_since_ms.
        snap.apply_probe(CapabilityProbe::new(
            tag("browser"),
            true,
            "reinstalled",
            12_000,
        ));
        assert!(
            snap.effective_capabilities(&BTreeSet::new())
                .contains(&tag("browser"))
        );
        assert_eq!(snap.lost_capabilities(&BTreeSet::new()), Vec::new());
    }

    #[test]
    fn reason_truncates_utf8_safely_and_ignores_stale_probes() {
        let long_arabic = "اختبار".repeat(60); // 360 chars
        let truncated = truncate_capability_reason(&long_arabic);
        assert_eq!(truncated.chars().count(), MAX_CAPABILITY_REASON_CHARS);
        assert!(truncated.ends_with('…'));

        let mut snap = CapabilitySnapshot::new();
        snap.apply_probe(CapabilityProbe::new(tag("gpu"), true, "rtx 4070", 10_000));
        // Out-of-order stale probe from t=5_000 must be ignored.
        snap.apply_probe(CapabilityProbe::new(tag("gpu"), false, "stale", 5_000));
        assert!(
            snap.get(&tag("gpu"))
                .is_some_and(|s| s.ok && s.checked_at_ms == 10_000)
        );
    }
}
