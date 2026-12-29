//! Core push value types: environments, validated device tokens, alerts, live-activity
//! payloads, and delivery classification.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::TokenError;

/// Exact length of an APNs device token in hexadecimal characters (32 raw bytes).
pub const APNS_TOKEN_LEN: usize = 64;

/// Minimum length of an APNs live-activity push token in hexadecimal characters.
pub const MIN_LIVE_ACTIVITY_TOKEN_LEN: usize = 64;

/// Maximum length of an APNs live-activity push token in hexadecimal characters.
pub const MAX_LIVE_ACTIVITY_TOKEN_LEN: usize = 1024;

/// Minimum length of an FCM registration token in ASCII bytes.
pub const MIN_FCM_TOKEN_LEN: usize = 32;

/// Maximum length of an FCM registration token in ASCII bytes.
pub const MAX_FCM_TOKEN_LEN: usize = 4096;

/// Maximum alert body length in `UTF-16` code units.
pub const ALERT_BODY_LIMIT_UTF16: usize = 240;

/// Default time (in seconds) before an updated live activity is marked stale by `iOS` (1 hour).
pub const LIVE_ACTIVITY_STALE_SECS: u64 = 60 * 60;

/// Default time (in seconds) APNs keeps retrying a live-activity end push (8 hours).
pub const LIVE_ACTIVITY_END_KEPT_SECS: u64 = 8 * 60 * 60;

/// Maximum `relevance-score` accepted by `iOS` live activities.
pub const MAX_LIVE_ACTIVITY_RELEVANCE: u8 = 100;

/// Which Apple push environment an iOS device token belongs to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApnsEnv {
    /// Apple's development/sandbox push gateway.
    #[default]
    Sandbox,
    /// Apple's production push gateway.
    Production,
}

impl ApnsEnv {
    /// Parses a wire value: `"production"` selects [`Self::Production`]; anything else (or
    /// `None`) defaults to [`Self::Sandbox`].
    #[must_use]
    pub fn from_wire(env: Option<&str>) -> Self {
        if env == Some("production") {
            Self::Production
        } else {
            Self::Sandbox
        }
    }

    /// Lowercase wire name (`"sandbox"` or `"production"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sandbox => "sandbox",
            Self::Production => "production",
        }
    }
}

impl fmt::Display for ApnsEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A validated APNs device token: exactly 64 lowercase ASCII hexadecimal digits.
///
/// `Debug` is redacted so raw device addresses are not written to logs.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ApnsToken(String);

impl ApnsToken {
    /// Validates that `token` is exactly [`APNS_TOKEN_LEN`] lowercase ASCII hex digits.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError::InvalidApnsToken`] when the length or character set does not match.
    pub fn parse(token: &str) -> Result<Self, TokenError> {
        let valid = token.len() == APNS_TOKEN_LEN
            && token
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if valid {
            Ok(Self(token.to_owned()))
        } else {
            Err(TokenError::InvalidApnsToken)
        }
    }

    /// Returns the validated token string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ApnsToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApnsToken(<redacted>)")
    }
}

/// A validated APNs live-activity push token: an even number of 64 to 1024 lowercase ASCII
/// hexadecimal digits.
///
/// Live-activity tokens are variable-length and typically longer than standard 64-hex device
/// tokens. `Debug` is redacted.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct LiveActivityToken(String);

impl LiveActivityToken {
    /// Validates that `token` has an even length in
    /// [`MIN_LIVE_ACTIVITY_TOKEN_LEN`]..=[`MAX_LIVE_ACTIVITY_TOKEN_LEN`] and contains only
    /// lowercase ASCII hex digits.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError::InvalidLiveActivityToken`] when validation fails.
    pub fn parse(token: &str) -> Result<Self, TokenError> {
        let valid = (MIN_LIVE_ACTIVITY_TOKEN_LEN..=MAX_LIVE_ACTIVITY_TOKEN_LEN)
            .contains(&token.len())
            && token.len().is_multiple_of(2)
            && token
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if valid {
            Ok(Self(token.to_owned()))
        } else {
            Err(TokenError::InvalidLiveActivityToken)
        }
    }

    /// Returns the validated live-activity token string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for LiveActivityToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LiveActivityToken(<redacted>)")
    }
}

/// A validated FCM registration token: 32 to 4096 ASCII alphanumeric, `_`, `:`, or `-` bytes.
///
/// `Debug` is redacted so raw registration tokens are not written to logs.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct FcmToken(String);

impl FcmToken {
    /// Validates that `token` is bounded and contains only URL/header-safe token characters.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError::InvalidFcmToken`] when validation fails.
    pub fn parse(token: &str) -> Result<Self, TokenError> {
        let valid = (MIN_FCM_TOKEN_LEN..=MAX_FCM_TOKEN_LEN).contains(&token.len())
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'-'));
        if valid {
            Ok(Self(token.to_owned()))
        } else {
            Err(TokenError::InvalidFcmToken)
        }
    }

    /// Returns the validated token string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for FcmToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FcmToken(<redacted>)")
    }
}

/// A registered iOS device target: its validated token and APNs environment.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ApnsDevice {
    /// Validated 64-hex lowercase device token.
    pub token: ApnsToken,
    /// Sandbox or production gateway.
    pub env: ApnsEnv,
}

impl ApnsDevice {
    /// Creates a new [`ApnsDevice`].
    #[must_use]
    pub const fn new(token: ApnsToken, env: ApnsEnv) -> Self {
        Self { token, env }
    }
}

/// Cross-platform notification urgency mapped to APNs interruption levels and FCM priorities.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationPriority {
    /// Quiet delivery without waking the screen prominently.
    Passive,
    /// Standard active delivery (default).
    #[default]
    Normal,
    /// Time-sensitive delivery that may break through Focus/priority filters.
    TimeSensitive,
}

impl NotificationPriority {
    /// Wire identifier (`"passive"`, `"normal"`, or `"time_sensitive"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passive => "passive",
            Self::Normal => "normal",
            Self::TimeSensitive => "time_sensitive",
        }
    }

    /// APNs `aps.interruption-level` value.
    #[must_use]
    pub const fn apns_interruption_level(self) -> &'static str {
        match self {
            Self::Passive => "passive",
            Self::Normal => "active",
            Self::TimeSensitive => "time-sensitive",
        }
    }

    /// APNs `apns-priority` HTTP/2 header value (`"5"` or `"10"`).
    #[must_use]
    pub const fn apns_priority(self) -> &'static str {
        match self {
            Self::Passive => "5",
            Self::Normal | Self::TimeSensitive => "10",
        }
    }

    /// FCM `android.priority` value (`"normal"` or `"high"`).
    #[must_use]
    pub const fn fcm_priority(self) -> &'static str {
        match self {
            Self::Passive => "normal",
            Self::Normal | Self::TimeSensitive => "high",
        }
    }

    /// FCM `android.notification.notification_priority` value.
    #[must_use]
    pub const fn fcm_notification_priority(self) -> &'static str {
        match self {
            Self::Passive => "PRIORITY_LOW",
            Self::Normal => "PRIORITY_DEFAULT",
            Self::TimeSensitive => "PRIORITY_MAX",
        }
    }
}

/// A cross-platform push alert encoded to APNs or FCM payloads.
///
/// Constructing via [`Alert::new`] truncates the body on a character boundary to at most
/// [`ALERT_BODY_LIMIT_UTF16`] `UTF-16` code units. Extra data keys are stored in a [`BTreeMap`]
/// so encoded JSON payloads are deterministic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alert {
    title: String,
    subtitle: Option<String>,
    body: String,
    thread_id: Option<String>,
    collapse_id: Option<String>,
    deep_link: Option<String>,
    data: BTreeMap<String, String>,
    badge: Option<u32>,
    sound: Option<String>,
    priority: NotificationPriority,
    mutable_content: bool,
    category: Option<String>,
}

impl Alert {
    /// Creates an alert with `title` and `body` (truncated to [`ALERT_BODY_LIMIT_UTF16`] `UTF-16`
    /// code units), normal priority, and default sound.
    #[must_use]
    pub fn new(title: impl Into<String>, body: &str) -> Self {
        Self {
            title: title.into(),
            subtitle: None,
            body: cut_utf16(body, ALERT_BODY_LIMIT_UTF16).to_owned(),
            thread_id: None,
            collapse_id: None,
            deep_link: None,
            data: BTreeMap::new(),
            badge: None,
            sound: Some("default".to_owned()),
            priority: NotificationPriority::Normal,
            mutable_content: false,
            category: None,
        }
    }

    /// Sets the alert subtitle (APNs `aps.alert.subtitle`, FCM `data.subtitle`).
    #[must_use]
    pub fn with_subtitle(mut self, subtitle: impl Into<String>) -> Self {
        self.subtitle = Some(subtitle.into());
        self
    }

    /// Sets the grouping thread identifier (APNs `aps.thread-id`, FCM `data.thread` /
    /// `android.notification.tag`).
    #[must_use]
    pub fn with_thread_id(mut self, thread_id: impl Into<String>) -> Self {
        self.thread_id = Some(thread_id.into());
        self
    }

    /// Sets the notification collapse identifier (APNs `apns-collapse-id`, FCM
    /// `android.collapse_key`).
    #[must_use]
    pub fn with_collapse_id(mut self, collapse_id: impl Into<String>) -> Self {
        self.collapse_id = Some(collapse_id.into());
        self
    }

    /// Sets the deep-link URL carried in the push payload (`link`).
    #[must_use]
    pub fn with_deep_link(mut self, deep_link: impl Into<String>) -> Self {
        self.deep_link = Some(deep_link.into());
        self
    }

    /// Inserts a string key/value pair into the custom data map.
    ///
    /// Keys are emitted alongside `aps` in APNs payloads (except reserved `"aps"`, which is
    /// skipped during encoding) and inside `message.data` in FCM payloads.
    #[must_use]
    pub fn with_data(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.data.insert(key.into(), value.into());
        self
    }

    /// Sets the app icon badge count.
    #[must_use]
    pub const fn with_badge(mut self, badge: u32) -> Self {
        self.badge = Some(badge);
        self
    }

    /// Sets the alert sound name (`None` for silent delivery).
    #[must_use]
    pub fn with_sound(mut self, sound: Option<impl Into<String>>) -> Self {
        self.sound = sound.map(Into::into);
        self
    }

    /// Sets the cross-platform delivery priority and APNs interruption level.
    #[must_use]
    pub const fn with_priority(mut self, priority: NotificationPriority) -> Self {
        self.priority = priority;
        self
    }

    /// Sets whether APNs should include `mutable-content: 1` for notification service extensions.
    #[must_use]
    pub const fn with_mutable_content(mut self, mutable_content: bool) -> Self {
        self.mutable_content = mutable_content;
        self
    }

    /// Sets the notification category identifier (`aps.category`).
    #[must_use]
    pub fn with_category(mut self, category: impl Into<String>) -> Self {
        self.category = Some(category.into());
        self
    }

    /// Returns the alert title.
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    /// Returns the optional alert subtitle.
    #[must_use]
    pub fn subtitle(&self) -> Option<&str> {
        self.subtitle.as_deref()
    }

    /// Returns the alert body (at most [`ALERT_BODY_LIMIT_UTF16`] `UTF-16` code units).
    #[must_use]
    pub fn body(&self) -> &str {
        &self.body
    }

    /// Returns the optional thread/group identifier.
    #[must_use]
    pub fn thread_id(&self) -> Option<&str> {
        self.thread_id.as_deref()
    }

    /// Returns the optional collapse identifier.
    #[must_use]
    pub fn collapse_id(&self) -> Option<&str> {
        self.collapse_id.as_deref()
    }

    /// Returns the optional deep-link string.
    #[must_use]
    pub fn deep_link(&self) -> Option<&str> {
        self.deep_link.as_deref()
    }

    /// Returns the deterministic custom data map.
    #[must_use]
    pub const fn data(&self) -> &BTreeMap<String, String> {
        &self.data
    }

    /// Returns the optional badge count.
    #[must_use]
    pub const fn badge(&self) -> Option<u32> {
        self.badge
    }

    /// Returns the sound name, or `None` when silent.
    #[must_use]
    pub fn sound(&self) -> Option<&str> {
        self.sound.as_deref()
    }

    /// Returns the delivery priority.
    #[must_use]
    pub const fn priority(&self) -> NotificationPriority {
        self.priority
    }

    /// Returns whether `mutable-content: 1` is requested for APNs.
    #[must_use]
    pub const fn mutable_content(&self) -> bool {
        self.mutable_content
    }

    /// Returns the optional notification category.
    #[must_use]
    pub fn category(&self) -> Option<&str> {
        self.category.as_deref()
    }

    /// Strips basic Markdown formatting and collapses whitespace into a single line suitable for
    /// a push alert body.
    #[must_use]
    pub fn plain_text(text: &str) -> String {
        let unlinked = unlink_markdown(text);
        let unmarked: String = unlinked
            .chars()
            .filter(|c| !matches!(c, '*' | '_' | '`' | '#' | '>'))
            .collect();
        unmarked.split_whitespace().collect::<Vec<_>>().join(" ")
    }
}

/// Lifecycle event carried by an APNs live-activity push.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LiveActivityEvent {
    /// Updates an active live activity with new `content-state`.
    Update,
    /// Ends an active live activity and optionally schedules lock-screen dismissal.
    End {
        /// Optional Unix epoch timestamp (seconds) when `iOS` dismisses the ended activity.
        dismiss_at_unix_secs: Option<u64>,
    },
}

/// Payload data for an APNs live-activity HTTP/2 push.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveActivityPayload {
    /// Whether this push updates or ends the activity.
    pub event: LiveActivityEvent,
    /// Explicit Unix epoch timestamp (seconds) emitted as `aps.timestamp`.
    pub timestamp_unix_secs: u64,
    /// Arbitrary JSON object rendered by the app's `ContentState`.
    pub content_state: Value,
    /// Optional explicit `aps.stale-date` override for [`LiveActivityEvent::Update`].
    pub stale_date_unix_secs: Option<u64>,
    /// Optional relevance score (`0..=100`, clamped to [`MAX_LIVE_ACTIVITY_RELEVANCE`]).
    pub relevance_score: Option<u8>,
    /// When `true`, sends with `apns-priority: 10`; otherwise updates use `5`. Ends always use
    /// `10`.
    pub urgent: bool,
    /// Optional explicit `apns-expiration` header value in Unix epoch seconds.
    pub expiration_unix_secs: Option<u64>,
}

impl LiveActivityPayload {
    /// Creates an [`LiveActivityEvent::Update`] payload with default stale/expiration windows.
    #[must_use]
    pub const fn update(timestamp_unix_secs: u64, content_state: Value) -> Self {
        Self {
            event: LiveActivityEvent::Update,
            timestamp_unix_secs,
            content_state,
            stale_date_unix_secs: None,
            relevance_score: None,
            urgent: false,
            expiration_unix_secs: None,
        }
    }

    /// Creates a [`LiveActivityEvent::End`] payload with default 8-hour delivery retention.
    #[must_use]
    pub const fn end(
        timestamp_unix_secs: u64,
        content_state: Value,
        dismiss_at_unix_secs: Option<u64>,
    ) -> Self {
        Self {
            event: LiveActivityEvent::End {
                dismiss_at_unix_secs,
            },
            timestamp_unix_secs,
            content_state,
            stale_date_unix_secs: None,
            relevance_score: None,
            urgent: true,
            expiration_unix_secs: None,
        }
    }

    /// Marks the payload as urgent (`apns-priority: 10`).
    #[must_use]
    pub const fn with_urgent(mut self, urgent: bool) -> Self {
        self.urgent = urgent;
        self
    }

    /// Sets the optional relevance score (`0..=100`).
    #[must_use]
    pub fn with_relevance_score(mut self, score: u8) -> Self {
        self.relevance_score = Some(score.min(MAX_LIVE_ACTIVITY_RELEVANCE));
        self
    }

    /// Overrides `aps.stale-date` for update pushes.
    #[must_use]
    pub const fn with_stale_date(mut self, stale_date_unix_secs: u64) -> Self {
        self.stale_date_unix_secs = Some(stale_date_unix_secs);
        self
    }

    /// Overrides the `apns-expiration` header value.
    #[must_use]
    pub const fn with_expiration(mut self, expiration_unix_secs: u64) -> Self {
        self.expiration_unix_secs = Some(expiration_unix_secs);
        self
    }
}

/// Outcome of delivering one notification to one device token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// The push service accepted the notification.
    Delivered,
    /// The token is permanently invalid or unregistered and should be deleted by the caller.
    Gone,
    /// Delivery failed transiently or due to configuration/request error; keep the token.
    Failed(String),
}

impl Delivery {
    /// Returns `true` if the delivery succeeded.
    #[must_use]
    pub const fn is_delivered(&self) -> bool {
        matches!(self, Self::Delivered)
    }

    /// Returns `true` if the device token is permanently gone.
    #[must_use]
    pub const fn is_gone(&self) -> bool {
        matches!(self, Self::Gone)
    }

    /// Returns `true` if delivery failed.
    #[must_use]
    pub const fn is_failed(&self) -> bool {
        matches!(self, Self::Failed(_))
    }
}

/// Returns the longest prefix of `text` fitting within `limit` `UTF-16` code units without
/// splitting a Unicode scalar value.
fn cut_utf16(text: &str, limit: usize) -> &str {
    let mut units = 0;
    for (at, ch) in text.char_indices() {
        units += ch.len_utf16();
        if units > limit {
            return &text[..at];
        }
    }
    text
}

/// Replaces each `[label](target)` Markdown link with `label`.
fn unlink_markdown(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find('[') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let link = after
            .find(']')
            .filter(|close| *close > 0)
            .and_then(|close| {
                let target = after[close + 1..].strip_prefix('(')?;
                let end = target.find(')')?;
                let used = close + 1 + 1 + end + 1;
                Some((&after[..close], used))
            });
        if let Some((label, used)) = link {
            out.push_str(label);
            rest = &after[used..];
        } else {
            out.push('[');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apns_token_requires_64_lowercase_hex() {
        let good = "0123456789abcdef".repeat(4);
        let token = ApnsToken::parse(&good).unwrap();
        assert_eq!(token.as_str(), good);
        assert_eq!(format!("{token:?}"), "ApnsToken(<redacted>)");
        assert!(!format!("{token:?}").contains(&good));

        for bad in [
            "",
            &"a".repeat(63),
            &"a".repeat(65),
            &"A".repeat(64),
            &format!("{}g", "a".repeat(63)),
        ] {
            assert_eq!(ApnsToken::parse(bad), Err(TokenError::InvalidApnsToken));
        }
    }

    #[test]
    fn live_activity_token_bounds_and_redaction() {
        let good = "ab".repeat(80);
        let token = LiveActivityToken::parse(&good).unwrap();
        assert_eq!(format!("{token:?}"), "LiveActivityToken(<redacted>)");
        assert!(LiveActivityToken::parse(&"f".repeat(64)).is_ok());
        assert!(LiveActivityToken::parse(&"f".repeat(1024)).is_ok());
        assert!(LiveActivityToken::parse(&"f".repeat(65)).is_err());
        assert!(LiveActivityToken::parse(&"F".repeat(64)).is_err());
        assert!(LiveActivityToken::parse(&"f".repeat(1026)).is_err());
    }

    #[test]
    fn fcm_token_bounds_and_redaction() {
        let good = format!("dX-1:APA91b_{}", "Q".repeat(64));
        let token = FcmToken::parse(&good).unwrap();
        assert_eq!(format!("{token:?}"), "FcmToken(<redacted>)");
        assert!(!format!("{token:?}").contains(&good));
        assert!(FcmToken::parse(&"a".repeat(32)).is_ok());
        assert!(FcmToken::parse(&"a".repeat(4096)).is_ok());
        assert_eq!(
            FcmToken::parse(&"a".repeat(31)),
            Err(TokenError::InvalidFcmToken)
        );
        assert_eq!(
            FcmToken::parse(&"a".repeat(4097)),
            Err(TokenError::InvalidFcmToken)
        );
        assert_eq!(
            FcmToken::parse(&format!("{} ", "a".repeat(40))),
            Err(TokenError::InvalidFcmToken)
        );
    }

    #[test]
    fn alert_truncates_utf16_and_strips_markdown() {
        let emoji = "😀".repeat(121);
        let alert = Alert::new("Hi", &emoji);
        assert_eq!(alert.body().chars().count(), 120);
        let mixed = format!("a{}", "😀".repeat(120));
        assert_eq!(Alert::new("Hi", &mixed).body().chars().count(), 120);
        assert_eq!(
            Alert::plain_text("# Done\n\n*See* [the plan](https://example.com)"),
            "Done See the plan"
        );
    }
}
