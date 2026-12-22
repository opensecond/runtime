//! Zero-open-ports managed cloud VM profile ([`CloudVmProfile`]) and deterministic cloud-init
//! renderer ([`render_cloud_vm_cloud_init`]).
//!
//! Unlike the self-hosted [`ProvisionSpec`](crate::spec::ProvisionSpec) path, which opens TCP 22,
//! 80, and 443 for direct SSH and TLS access, a [`CloudVmProfile`] renders a hardened configuration
//! with:
//!
//! - **zero inbound public ports** (UFW denies all incoming traffic and emits no `allow` rules);
//! - **SSH disabled and masked** (no `ssh_authorized_keys`, locked root account);
//! - **outbound-only relay uplink** (`wss://`) for control and signaling traffic;
//! - **one-time claim bootstrap delivered over `stdin`**, never baking reusable secrets into
//!   cloud-init user data or command-line arguments;
//! - **encrypted persistent volume expectations** (`KMS`-managed, `LUKS2` unwrapped via `KMS`, or
//!   `LUKS2` with a local root-only keyfile);
//! - **optional virtual display sidecar** bound strictly to loopback TCP or an internal Unix
//!   socket under `/run/opensecond/` with ephemeral relay-minted tokens (no static Basic Auth);
//! - **optional metadata service blocking** (`169.254.169.254`).
//!
//! The module stays completely provider-agnostic: it contains no vendor endpoints, SKU tables, or
//! provider-specific key formats.

use serde::{Deserialize, Serialize};

use crate::cloud_init::{Doc, INSTALL_SERVER_SH, MAX_USER_DATA_BYTES, SETUP_DATA_VOLUME_SH};
use crate::error::{ProvisionError, ValidationError};
use crate::providers::CreateServerRequest;
use crate::spec::{validate_hostname, validate_slug, validate_version};

/// Runs once from cloud-init to verify volume encryption, install `opensecond-server`, execute a
/// one-time claim handshake over `stdin`, and enable optional runner and display units.
pub const CLOUD_VM_BOOTSTRAP_SH: &str = include_str!("assets/cloud-vm-bootstrap.sh");

/// Public inbound TCP ports opened by a [`CloudVmProfile`]: strictly none.
pub const CLOUD_VM_OPEN_TCP_PORTS: [u16; 0] = [];

/// Default lifetime (in seconds) of a one-time bootstrap claim.
pub const DEFAULT_CLAIM_TTL_SECS: u32 = 300;
/// Maximum accepted lifetime (in seconds) of a one-time bootstrap claim.
pub const MAX_CLAIM_TTL_SECS: u32 = 3600;
/// Default outbound relay keepalive interval in seconds.
pub const DEFAULT_RELAY_KEEPALIVE_SECS: u16 = 30;
/// Default multiplexed stream limit over the outbound relay uplink.
pub const DEFAULT_RELAY_MAX_STREAMS: u16 = 256;
/// Default virtual display width in pixels.
pub const DEFAULT_DISPLAY_WIDTH: u16 = 1440;
/// Default virtual display height in pixels.
pub const DEFAULT_DISPLAY_HEIGHT: u16 = 900;
/// Default maximum frame rate for the display sidecar.
pub const DEFAULT_DISPLAY_MAX_FPS: u8 = 30;

const LIB_DIR: &str = "/usr/local/lib/opensecond";
const SETTINGS_FILE: &str = "/etc/opensecond/cloud-vm.env";
const DISPLAY_CONFIG_FILE: &str = "/etc/opensecond/display-sidecar.conf";
const DEFAULT_DATA_MOUNT: &str = "/var/lib/opensecond";
const SERVER_LISTEN: &str = "127.0.0.1:18990";
const METADATA_IP: &str = "169.254.169.254";

/// Outbound-only encrypted uplink to a regional relay gateway.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RelayUplinkConfig {
    /// Secure WebSocket endpoint (`wss://relay.example.com/v1/uplink`).
    pub endpoint: String,
    /// Optional pinned relay static public key (base64/base64url, 32 to 128 bytes).
    pub relay_public_key: Option<String>,
    /// Optional region routing hint (`[a-z0-9-]`, at most 64 bytes).
    pub region_hint: Option<String>,
    /// Keepalive interval in seconds (`5..=300`).
    pub keepalive_secs: u16,
    /// Maximum concurrent multiplexed streams (`1..=1024`).
    pub max_streams: u16,
}

impl RelayUplinkConfig {
    /// Builds an uplink configuration with default keepalive and stream limits.
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            relay_public_key: None,
            region_hint: None,
            keepalive_secs: DEFAULT_RELAY_KEEPALIVE_SECS,
            max_streams: DEFAULT_RELAY_MAX_STREAMS,
        }
    }

    /// Pins the relay's static public key.
    #[must_use]
    pub fn with_public_key(mut self, public_key: impl Into<String>) -> Self {
        self.relay_public_key = Some(public_key.into());
        self
    }

    /// Sets an optional region routing hint.
    #[must_use]
    pub fn with_region_hint(mut self, region_hint: impl Into<String>) -> Self {
        self.region_hint = Some(region_hint.into());
        self
    }

    /// Validates the endpoint scheme, key encoding, region hint, keepalive, and stream cap.
    ///
    /// # Errors
    ///
    /// [`ValidationError::InvalidRelayUplink`] or a slug error on `region_hint`.
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_url_with_scheme(&self.endpoint, "wss://", |reason| {
            ValidationError::InvalidRelayUplink { reason }
        })?;
        if let Some(key) = &self.relay_public_key {
            let valid = (32..=128).contains(&key.len())
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+/=_-".contains(&b));
            if !valid {
                return Err(ValidationError::InvalidRelayUplink {
                    reason: "relay_public_key must be 32 to 128 base64 or base64url bytes",
                });
            }
        }
        if let Some(region) = &self.region_hint {
            validate_slug("relay_region_hint", region)?;
        }
        if !(5..=300).contains(&self.keepalive_secs) {
            return Err(ValidationError::InvalidRelayUplink {
                reason: "keepalive_secs must be between 5 and 300",
            });
        }
        if !(1..=1024).contains(&self.max_streams) {
            return Err(ValidationError::InvalidRelayUplink {
                reason: "max_streams must be between 1 and 1024",
            });
        }
        Ok(())
    }
}

/// How the one-time bootstrap claim secret reaches `opensecond-server claim --stdin`.
///
/// No variant embeds a reusable secret directly inside cloud-init user data.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ClaimDelivery {
    /// Reads the one-time claim secret directly from process `stdin`.
    Stdin,
    /// Reads the secret from an ephemeral root-only runtime file under `/run/` or `/var/run/`,
    /// pipes it over `stdin`, and deletes the file immediately.
    SecretFile {
        /// Runtime secret file path under `/run/` or `/var/run/`.
        path: String,
    },
    /// Fetches a single-use claim bundle over `HTTPS` and pipes it directly to `stdin` without
    /// writing it to disk.
    OneTimeEndpoint {
        /// Single-use `https://` claim URL without queries, fragments, or credentials.
        url: String,
    },
}

impl ClaimDelivery {
    /// Stable lowercase mode identifier written into the bootstrap settings file.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Stdin => "stdin",
            Self::SecretFile { .. } => "secret_file",
            Self::OneTimeEndpoint { .. } => "one_time_endpoint",
        }
    }

    /// Validates the delivery path or URL.
    ///
    /// # Errors
    ///
    /// [`ValidationError::InvalidClaimConfig`] when the secret file path or URL is unsafe.
    pub fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::Stdin => Ok(()),
            Self::SecretFile { path } => validate_runtime_path(
                path,
                &["/run/", "/var/run/"],
                None,
                "secret file path must stay under /run/ or /var/run/",
                |reason| ValidationError::InvalidClaimConfig { reason },
            ),
            Self::OneTimeEndpoint { url } => validate_url_with_scheme(url, "https://", |reason| {
                ValidationError::InvalidClaimConfig { reason }
            }),
        }
    }
}

/// Non-secret metadata describing a single-use bootstrap claim handshake.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ClaimBootstrap {
    /// Non-secret single-use claim identifier (`[A-Za-z0-9_-]`, 8 to 128 bytes).
    pub claim_id: String,
    /// Delivery channel feeding the one-time secret to `stdin`.
    pub delivery: ClaimDelivery,
    /// Claim expiry window in seconds (`1..=3600`).
    pub ttl_secs: u32,
}

impl ClaimBootstrap {
    /// Expects the one-time claim secret on `stdin`.
    pub fn stdin(claim_id: impl Into<String>) -> Self {
        Self {
            claim_id: claim_id.into(),
            delivery: ClaimDelivery::Stdin,
            ttl_secs: DEFAULT_CLAIM_TTL_SECS,
        }
    }

    /// Reads the one-time claim secret from an ephemeral file under `/run/` or `/var/run/`, pipes
    /// it to `stdin`, and deletes it.
    pub fn secret_file(claim_id: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            claim_id: claim_id.into(),
            delivery: ClaimDelivery::SecretFile { path: path.into() },
            ttl_secs: DEFAULT_CLAIM_TTL_SECS,
        }
    }

    /// Fetches a single-use claim bundle over `HTTPS` and pipes it directly to `stdin`.
    pub fn one_time_endpoint(claim_id: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            claim_id: claim_id.into(),
            delivery: ClaimDelivery::OneTimeEndpoint { url: url.into() },
            ttl_secs: DEFAULT_CLAIM_TTL_SECS,
        }
    }

    /// Sets the claim expiry window in seconds.
    #[must_use]
    pub fn with_ttl_secs(mut self, ttl_secs: u32) -> Self {
        self.ttl_secs = ttl_secs;
        self
    }

    /// Validates the claim identifier, expiry window, and delivery mechanism.
    ///
    /// # Errors
    ///
    /// [`ValidationError::InvalidClaimConfig`] when any claim parameter is missing or unsafe.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.claim_id.is_empty() {
            return Err(ValidationError::InvalidClaimConfig {
                reason: "claim_id must not be empty",
            });
        }
        if self.claim_id.len() < 8 {
            return Err(ValidationError::InvalidClaimConfig {
                reason: "claim_id must be at least 8 bytes",
            });
        }
        if self.claim_id.len() > 128 {
            return Err(ValidationError::InvalidClaimConfig {
                reason: "claim_id must be at most 128 bytes",
            });
        }
        if !self
            .claim_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(ValidationError::InvalidClaimConfig {
                reason: "claim_id may only hold ASCII letters, digits, underscores, and hyphens",
            });
        }
        if self.ttl_secs == 0 || self.ttl_secs > MAX_CLAIM_TTL_SECS {
            return Err(ValidationError::InvalidClaimConfig {
                reason: "ttl_secs must be between 1 and 3600",
            });
        }
        self.delivery.validate()
    }
}

/// Listen address for the optional display streaming sidecar.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SidecarBind {
    /// Loopback TCP socket (`127.0.0.1`, `::1`, or `localhost`) on an unprivileged port.
    LoopbackTcp {
        /// Loopback host literal.
        host: String,
        /// Unprivileged port (`>= 1024`).
        port: u16,
    },
    /// Internal Unix domain socket under `/run/opensecond/` or `/var/run/opensecond/`.
    UnixSocket {
        /// Absolute socket path ending in `.sock`.
        path: String,
    },
}

impl SidecarBind {
    /// Formats the validated address for the display sidecar configuration.
    pub fn as_bind_string(&self) -> String {
        match self {
            Self::LoopbackTcp { host, port } if host == "::1" => format!("[::1]:{port}"),
            Self::LoopbackTcp { host, port } => format!("{host}:{port}"),
            Self::UnixSocket { path } => format!("unix://{path}"),
        }
    }

    /// Rejects wildcard, non-loopback, privileged-port, and traversal-prone bind targets.
    ///
    /// # Errors
    ///
    /// [`ValidationError::UnsafeSidecarBind`] when the target could expose the sidecar beyond the
    /// VM itself.
    pub fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::LoopbackTcp { host, port } => {
                if !matches!(host.as_str(), "127.0.0.1" | "::1" | "localhost") {
                    return Err(ValidationError::UnsafeSidecarBind {
                        reason: "host must be 127.0.0.1, ::1, or localhost",
                    });
                }
                if *port < 1024 {
                    return Err(ValidationError::UnsafeSidecarBind {
                        reason: "port must be unprivileged (1024 or higher)",
                    });
                }
                Ok(())
            }
            Self::UnixSocket { path } => {
                validate_runtime_path(
                    path,
                    &["/run/opensecond/", "/var/run/opensecond/"],
                    Some(".sock"),
                    "unix socket must live under /run/opensecond/ or /var/run/opensecond/ and end in .sock",
                    |reason| ValidationError::UnsafeSidecarBind { reason },
                )?;
                let filename = path.rsplit('/').next().unwrap_or_default();
                if filename == ".sock" {
                    return Err(ValidationError::UnsafeSidecarBind {
                        reason: "unix socket filename must not be empty before .sock",
                    });
                }
                Ok(())
            }
        }
    }
}

/// Optional virtual display and `Selkies` streaming sidecar configuration.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DisplaySidecarConfig {
    /// Strictly local or internal socket bind address.
    pub bind: SidecarBind,
    /// Virtual framebuffer width in pixels (`640..=3840`).
    pub width: u16,
    /// Virtual framebuffer height in pixels (`480..=2160`).
    pub height: u16,
    /// Maximum encoded frame rate (`1..=60`).
    pub max_fps: u8,
    /// Prefer `WebRTC` (`DTLS-SRTP`) with signaling over the relay, falling back to multiplexed
    /// stream transport on restrictive networks.
    pub enable_webrtc: bool,
}

impl DisplaySidecarConfig {
    /// Builds a display sidecar bound to `127.0.0.1:<port>` with default geometry and frame rate.
    pub fn loopback_tcp(port: u16) -> Self {
        Self {
            bind: SidecarBind::LoopbackTcp {
                host: "127.0.0.1".to_owned(),
                port,
            },
            width: DEFAULT_DISPLAY_WIDTH,
            height: DEFAULT_DISPLAY_HEIGHT,
            max_fps: DEFAULT_DISPLAY_MAX_FPS,
            enable_webrtc: true,
        }
    }

    /// Builds a display sidecar bound to an internal Unix domain socket.
    pub fn unix_socket(path: impl Into<String>) -> Self {
        Self {
            bind: SidecarBind::UnixSocket { path: path.into() },
            width: DEFAULT_DISPLAY_WIDTH,
            height: DEFAULT_DISPLAY_HEIGHT,
            max_fps: DEFAULT_DISPLAY_MAX_FPS,
            enable_webrtc: true,
        }
    }

    /// Validates the bind address, display geometry, and maximum frame rate.
    ///
    /// # Errors
    ///
    /// [`ValidationError::UnsafeSidecarBind`] or [`ValidationError::InvalidDisplayConfig`].
    pub fn validate(&self) -> Result<(), ValidationError> {
        self.bind.validate()?;
        if !(640..=3840).contains(&self.width) {
            return Err(ValidationError::InvalidDisplayConfig {
                reason: "width must be between 640 and 3840 pixels",
            });
        }
        if !(480..=2160).contains(&self.height) {
            return Err(ValidationError::InvalidDisplayConfig {
                reason: "height must be between 480 and 2160 pixels",
            });
        }
        if !(1..=60).contains(&self.max_fps) {
            return Err(ValidationError::InvalidDisplayConfig {
                reason: "max_fps must be between 1 and 60",
            });
        }
        Ok(())
    }
}

/// Persistent volume encryption expectation enforced at bootstrap.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum VolumeEncryption {
    /// Block volume encrypted by the hosting platform using a `KMS` key reference.
    KmsManaged {
        /// Opaque provider-agnostic `KMS` key identifier (`4..=256` bytes).
        key_ref: String,
        /// Require `/var/lib/opensecond` to be mounted before bootstrap proceeds.
        require_boot_verification: bool,
    },
    /// `LUKS2` mapper volume whose unlock key is unwrapped from `KMS` outside user data.
    Luks2WithKmsUnwrap {
        /// Opaque provider-agnostic `KMS` key identifier (`4..=256` bytes).
        key_ref: String,
        /// Mount path expected for the unlocked mapper device (under `/var/lib/opensecond`).
        mount_path: String,
    },
    /// Local `LUKS2` container file opened with a root-only keyfile generated on first boot.
    Luks2LocalKeyfile,
}

impl VolumeEncryption {
    /// Stable lowercase policy name written into the bootstrap settings file.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::KmsManaged { .. } => "kms_managed",
            Self::Luks2WithKmsUnwrap { .. } => "luks2_kms_unwrap",
            Self::Luks2LocalKeyfile => "luks2_local_keyfile",
        }
    }

    /// Whether the policy expects a `KMS` key reference.
    pub const fn requires_kms(&self) -> bool {
        matches!(
            self,
            Self::KmsManaged { .. } | Self::Luks2WithKmsUnwrap { .. }
        )
    }

    /// Returns the opaque `KMS` key reference when the policy uses one.
    pub fn key_ref(&self) -> Option<&str> {
        match self {
            Self::KmsManaged { key_ref, .. } | Self::Luks2WithKmsUnwrap { key_ref, .. } => {
                Some(key_ref.as_str())
            }
            Self::Luks2LocalKeyfile => None,
        }
    }

    /// Validates the `KMS` key reference and mount path expectations.
    ///
    /// # Errors
    ///
    /// [`ValidationError::InvalidEncryptionPolicy`] when a key reference or mount path is invalid.
    pub fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::KmsManaged { key_ref, .. } => validate_key_ref(key_ref),
            Self::Luks2WithKmsUnwrap {
                key_ref,
                mount_path,
            } => {
                validate_key_ref(key_ref)?;
                validate_mount_path(mount_path)
            }
            Self::Luks2LocalKeyfile => Ok(()),
        }
    }
}

/// Provider-agnostic configuration for a hardened, zero-open-ports managed cloud VM.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CloudVmProfile {
    /// Lowercase RFC 1123 hostname (`cloud-vm-01` or `vm.internal.example`).
    pub hostname: String,
    /// Outbound-only encrypted relay uplink.
    pub relay_uplink: RelayUplinkConfig,
    /// One-time claim handshake metadata (never embeds reusable secrets).
    pub claim: ClaimBootstrap,
    /// Encryption expectation for persistent VM storage.
    pub volume_encryption: VolumeEncryption,
    /// Optional virtual display and `Selkies` streaming sidecar bound locally or to a Unix socket.
    pub display_sidecar: Option<DisplaySidecarConfig>,
    /// Enable the companion runner unit when installed on the image.
    pub enable_runner: bool,
    /// Block outbound traffic to the link-local instance metadata address (`169.254.169.254`).
    pub block_metadata_service: bool,
    /// Optional release version pin (`0.1.0-alpha.19`); `None` installs the newest release.
    pub opensecond_version: Option<String>,
    /// Requested inbound public ports. Must remain empty; any entry fails validation.
    #[serde(default)]
    pub public_inbound_ports: Vec<u16>,
}

impl CloudVmProfile {
    /// Builds a hardened zero-open-ports profile with runner enabled and metadata access blocked.
    pub fn new(
        hostname: impl Into<String>,
        relay_uplink: RelayUplinkConfig,
        claim: ClaimBootstrap,
        volume_encryption: VolumeEncryption,
    ) -> Self {
        Self {
            hostname: hostname.into(),
            relay_uplink,
            claim,
            volume_encryption,
            display_sidecar: None,
            enable_runner: true,
            block_metadata_service: true,
            opensecond_version: None,
            public_inbound_ports: Vec::new(),
        }
    }

    /// Attaches a validated local-only virtual display sidecar.
    #[must_use]
    pub fn with_display_sidecar(mut self, display_sidecar: DisplaySidecarConfig) -> Self {
        self.display_sidecar = Some(display_sidecar);
        self
    }

    /// Controls whether the companion runner unit is enabled on boot.
    #[must_use]
    pub fn with_runner(mut self, enable_runner: bool) -> Self {
        self.enable_runner = enable_runner;
        self
    }

    /// Controls whether outbound traffic to `169.254.169.254` is blocked by the firewall.
    #[must_use]
    pub fn with_block_metadata_service(mut self, block_metadata_service: bool) -> Self {
        self.block_metadata_service = block_metadata_service;
        self
    }

    /// Pins the `opensecond-server` release version installed during bootstrap.
    #[must_use]
    pub fn with_version(mut self, version: impl Into<String>) -> Self {
        self.opensecond_version = Some(version.into());
        self
    }

    /// Checks every invariant of the zero-open-ports cloud VM profile.
    ///
    /// # Errors
    ///
    /// The first [`ValidationError`] found across hostname, public ports, relay uplink, claim
    /// bootstrap, volume encryption, display sidecar, and release version.
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_hostname(&self.hostname)?;
        if let Some(&port) = self.public_inbound_ports.first() {
            return Err(ValidationError::UnsafePublicPort { port });
        }
        self.relay_uplink.validate()?;
        self.claim.validate()?;
        self.volume_encryption.validate()?;
        if let Some(display) = &self.display_sidecar {
            display.validate()?;
        }
        if let Some(version) = &self.opensecond_version {
            validate_version(version)?;
        }
        Ok(())
    }

    /// Renders deterministic, zero-open-ports cloud-init YAML for this profile.
    ///
    /// # Errors
    ///
    /// [`ProvisionError::Invalid`] if validation fails or the rendered document exceeds
    /// [`MAX_USER_DATA_BYTES`].
    pub fn render_cloud_init(&self) -> Result<String, ProvisionError> {
        render_cloud_vm_cloud_init(self)
    }

    /// Builds a provider-agnostic [`CreateServerRequest`] using this profile's rendered user data.
    ///
    /// # Errors
    ///
    /// [`ProvisionError::Invalid`] when `region`, `size`, or the profile itself fails validation,
    /// or when the rendered user data exceeds [`MAX_USER_DATA_BYTES`].
    pub fn to_create_request(
        &self,
        region: impl Into<String>,
        size: impl Into<String>,
    ) -> Result<CreateServerRequest, ProvisionError> {
        let region = region.into();
        let size = size.into();
        validate_slug("region", &region)?;
        validate_slug("size", &size)?;
        let user_data = self.render_cloud_init()?;
        Ok(CreateServerRequest::from_cloud_vm(
            self, region, size, user_data,
        ))
    }
}

/// Renders the deterministic `#cloud-config` user data for a [`CloudVmProfile`].
///
/// The document:
///
/// - disables SSH password login, locks the root account, omits `ssh_authorized_keys`, and
///   disables and masks `ssh` / `sshd`;
/// - enables `UFW` with default deny incoming, zero `ufw allow` rules, and optional blocking of
///   the link-local metadata IP (`169.254.169.254`);
/// - enables unattended security upgrades;
/// - writes a root-only non-secret settings file deleted by `cloud-vm-bootstrap.sh` on exit;
/// - configures `opensecond-server` for loopback-only binding and outbound-only relay uplink;
/// - invokes `opensecond-server claim --stdin` so no reusable secret sits in user data;
/// - optionally configures the virtual display and `Selkies` sidecar strictly on loopback TCP or
///   an internal Unix socket with ephemeral relay-minted tokens.
///
/// # Errors
///
/// [`ProvisionError::Invalid`] when `profile` fails [`CloudVmProfile::validate`] or the rendered
/// document exceeds [`MAX_USER_DATA_BYTES`].
pub fn render_cloud_vm_cloud_init(profile: &CloudVmProfile) -> Result<String, ProvisionError> {
    profile.validate()?;
    let mut doc = Doc::default();
    write_header(&mut doc, profile);
    write_files(&mut doc, profile);
    write_commands(&mut doc, profile);
    let rendered = doc.finish();
    if rendered.len() > MAX_USER_DATA_BYTES {
        return Err(ValidationError::UserDataTooLarge {
            size: rendered.len(),
            max: MAX_USER_DATA_BYTES,
        }
        .into());
    }
    Ok(rendered)
}

fn write_header(doc: &mut Doc, profile: &CloudVmProfile) {
    doc.line("#cloud-config");
    doc.line(
        "# Rendered by opensecond-provisioner (cloud VM profile). Zero inbound ports, SSH disabled, relay uplink only.",
    );
    match profile.hostname.split_once('.') {
        Some((short, _)) => {
            doc.line(format!("hostname: {}", crate::cloud_init::quote(short)));
            doc.line(format!(
                "fqdn: {}",
                crate::cloud_init::quote(&profile.hostname)
            ));
        }
        None => doc.line(format!(
            "hostname: {}",
            crate::cloud_init::quote(&profile.hostname)
        )),
    }
    doc.line("preserve_hostname: false");
    doc.line("ssh_pwauth: false");
    doc.line("disable_root: true");
    doc.line("package_update: true");
    doc.line("package_upgrade: true");
    doc.line("packages:");
    let mut packages = vec!["ca-certificates", "curl", "ufw", "unattended-upgrades"];
    if matches!(
        profile.volume_encryption,
        VolumeEncryption::Luks2WithKmsUnwrap { .. } | VolumeEncryption::Luks2LocalKeyfile
    ) {
        packages.push("cryptsetup");
    }
    if profile.display_sidecar.is_some() {
        packages.push("openbox");
        packages.push("xvfb");
    }
    packages.sort_unstable();
    for package in packages {
        doc.line(format!("  - {}", crate::cloud_init::quote(package)));
    }
}

fn write_files(doc: &mut Doc, profile: &CloudVmProfile) {
    doc.line("write_files:");
    doc.file(
        "/etc/apt/apt.conf.d/20auto-upgrades",
        "0644",
        "APT::Periodic::Update-Package-Lists \"1\";\n\
         APT::Periodic::Unattended-Upgrade \"1\";\n",
    );
    doc.file(
        &format!("{LIB_DIR}/install-server.sh"),
        "0755",
        INSTALL_SERVER_SH,
    );
    if matches!(
        profile.volume_encryption,
        VolumeEncryption::Luks2LocalKeyfile
    ) {
        doc.file(
            &format!("{LIB_DIR}/setup-data-volume.sh"),
            "0700",
            SETUP_DATA_VOLUME_SH,
        );
    }
    doc.file(
        &format!("{LIB_DIR}/cloud-vm-bootstrap.sh"),
        "0700",
        CLOUD_VM_BOOTSTRAP_SH,
    );
    doc.file(SETTINGS_FILE, "0600", &cloud_vm_settings(profile));
    let escaped_endpoint = profile.relay_uplink.endpoint.replace('%', "%%");
    doc.file(
        "/etc/systemd/system/opensecond-server.service.d/10-cloud-vm.conf",
        "0644",
        &format!(
            "[Service]\n\
             Environment=OPENSECOND_BIND={SERVER_LISTEN}\n\
             Environment=OPENSECOND_RELAY_UPLINK={escaped_endpoint}\n\
             Environment=OPENSECOND_INBOUND_MODE=none\n"
        ),
    );
    if let Some(display) = &profile.display_sidecar {
        let webrtc = if display.enable_webrtc { "1" } else { "0" };
        doc.file(
            DISPLAY_CONFIG_FILE,
            "0640",
            &format!(
                "SELKIES_BIND={}\n\
                 DISPLAY_GEOMETRY={}x{}\n\
                 SELKIES_MAX_FPS={}\n\
                 SELKIES_WEBRTC={webrtc}\n\
                 SELKIES_AUTH_MODE=ephemeral-relay-token\n",
                display.bind.as_bind_string(),
                display.width,
                display.height,
                display.max_fps,
            ),
        );
        doc.file(
            "/etc/systemd/system/opensecond-display.service",
            "0644",
            &format!(
                "[Unit]\n\
                 Description=OpenSecond internal display sidecar\n\
                 After=opensecond-server.service\n\
                 \n\
                 [Service]\n\
                 User=opensecond\n\
                 Group=opensecond\n\
                 RuntimeDirectory=opensecond\n\
                 RuntimeDirectoryMode=0750\n\
                 EnvironmentFile={DISPLAY_CONFIG_FILE}\n\
                 ExecStart=/usr/local/bin/opensecond-display --bind ${{SELKIES_BIND}}\n\
                 NoNewPrivileges=true\n\
                 PrivateTmp=true\n\
                 Restart=on-failure\n\
                 RestartSec=5\n\
                 \n\
                 [Install]\n\
                 WantedBy=multi-user.target\n"
            ),
        );
    }
}

fn write_commands(doc: &mut Doc, profile: &CloudVmProfile) {
    doc.line("runcmd:");
    doc.command(&["ufw", "default", "deny", "incoming"]);
    doc.command(&["ufw", "default", "allow", "outgoing"]);
    if profile.block_metadata_service {
        doc.command(&["ufw", "deny", "out", "to", METADATA_IP]);
    }
    doc.command(&["ufw", "--force", "enable"]);
    doc.command(&[
        "sh",
        "-c",
        "systemctl disable --now ssh sshd 2>/dev/null || true",
    ]);
    doc.command(&["sh", "-c", "systemctl mask ssh sshd 2>/dev/null || true"]);
    doc.command(&["passwd", "--lock", "root"]);
    doc.command(&[&format!("{LIB_DIR}/cloud-vm-bootstrap.sh")]);
}

fn cloud_vm_settings(profile: &CloudVmProfile) -> String {
    let mut out = String::from("# Non-secret bootstrap settings; deleted on exit.\n");
    let mut export = |name: &str, value: &str| {
        for part in ["export ", name, "='", value, "'\n"] {
            out.push_str(part);
        }
    };
    export("OPENSECOND_RELAY_UPLINK", &profile.relay_uplink.endpoint);
    if let Some(key) = &profile.relay_uplink.relay_public_key {
        export("OPENSECOND_RELAY_PUBLIC_KEY", key);
    }
    if let Some(region) = &profile.relay_uplink.region_hint {
        export("OPENSECOND_RELAY_REGION_HINT", region);
    }
    export(
        "OPENSECOND_RELAY_KEEPALIVE_SECS",
        &profile.relay_uplink.keepalive_secs.to_string(),
    );
    export(
        "OPENSECOND_RELAY_MAX_STREAMS",
        &profile.relay_uplink.max_streams.to_string(),
    );
    export("OPENSECOND_CLAIM_ID", &profile.claim.claim_id);
    export("OPENSECOND_CLAIM_DELIVERY", profile.claim.delivery.as_str());
    export(
        "OPENSECOND_CLAIM_TTL_SECS",
        &profile.claim.ttl_secs.to_string(),
    );
    match &profile.claim.delivery {
        ClaimDelivery::Stdin => {}
        ClaimDelivery::SecretFile { path } => export("OPENSECOND_CLAIM_SECRET_FILE", path),
        ClaimDelivery::OneTimeEndpoint { url } => export("OPENSECOND_CLAIM_ENDPOINT", url),
    }
    export(
        "OPENSECOND_STORAGE_ENCRYPTION",
        profile.volume_encryption.as_str(),
    );
    match &profile.volume_encryption {
        VolumeEncryption::KmsManaged {
            key_ref,
            require_boot_verification,
        } => {
            export("OPENSECOND_KMS_KEY_REF", key_ref);
            export(
                "OPENSECOND_VERIFY_VOLUME_ENCRYPTION",
                if *require_boot_verification { "1" } else { "0" },
            );
            export("OPENSECOND_DATA_MOUNT", DEFAULT_DATA_MOUNT);
        }
        VolumeEncryption::Luks2WithKmsUnwrap {
            key_ref,
            mount_path,
        } => {
            export("OPENSECOND_KMS_KEY_REF", key_ref);
            export("OPENSECOND_VERIFY_VOLUME_ENCRYPTION", "1");
            export("OPENSECOND_DATA_MOUNT", mount_path);
        }
        VolumeEncryption::Luks2LocalKeyfile => {
            export("OPENSECOND_VERIFY_VOLUME_ENCRYPTION", "1");
            export("OPENSECOND_DATA_MOUNT", DEFAULT_DATA_MOUNT);
        }
    }
    export(
        "OPENSECOND_ENABLE_RUNNER",
        if profile.enable_runner { "1" } else { "0" },
    );
    export(
        "OPENSECOND_DISPLAY_ENABLED",
        if profile.display_sidecar.is_some() {
            "1"
        } else {
            "0"
        },
    );
    if let Some(version) = &profile.opensecond_version {
        export("OPENSECOND_VERSION", version);
    }
    out
}

/// Narrow URL byte check that excludes quotes, shell separators (`$`, `;`, `&`, `|`, `` ` ``),
/// backslashes, whitespace, and control characters.
fn is_safe_url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~:/?#[]@!+,=%".contains(&b)
}

fn validate_url_with_scheme(
    url: &str,
    scheme: &'static str,
    err: impl Fn(&'static str) -> ValidationError,
) -> Result<(), ValidationError> {
    if url.is_empty() {
        return Err(err("URL must not be empty"));
    }
    if url.len() > 2048 {
        return Err(err("URL must be at most 2048 bytes"));
    }
    if !url.bytes().all(is_safe_url_byte) {
        return Err(err("URL holds a disallowed character"));
    }
    if url.contains(['?', '#', '@']) {
        return Err(err("URL must not carry a query, fragment, or credentials"));
    }
    let Some(rest) = url.strip_prefix(scheme) else {
        return Err(err(if scheme == "wss://" {
            "endpoint must start with wss://"
        } else {
            "URL must start with https://"
        }));
    };
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() {
        return Err(err("URL is missing a host"));
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((ipv6, suffix)) = bracketed.split_once(']') else {
            return Err(err("malformed IPv6 host in URL"));
        };
        if ipv6.is_empty()
            || (!suffix.is_empty()
                && !suffix
                    .strip_prefix(':')
                    .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())))
        {
            return Err(err("malformed IPv6 host or port in URL"));
        }
        ipv6
    } else {
        authority
            .rsplit_once(':')
            .filter(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
            .map_or(authority, |(host, _)| host)
    };
    if host.is_empty() {
        return Err(err("URL is missing a host"));
    }
    Ok(())
}

fn validate_runtime_path(
    path: &str,
    prefixes: &[&str],
    suffix: Option<&str>,
    prefix_error: &'static str,
    err: impl Fn(&'static str) -> ValidationError,
) -> Result<(), ValidationError> {
    if path.is_empty() {
        return Err(err("path must not be empty"));
    }
    if path.len() > 256 {
        return Err(err("path must be at most 256 bytes"));
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
    {
        return Err(err(
            "path may only hold ASCII letters, digits, dots, underscores, slashes, and hyphens",
        ));
    }
    if path.ends_with('/') {
        return Err(err("path must not end with a trailing slash"));
    }
    if path.split('/').any(|seg| seg == "..") {
        return Err(err("path must not contain parent-directory traversal"));
    }
    if !prefixes.iter().any(|prefix| path.starts_with(prefix)) {
        return Err(err(prefix_error));
    }
    if let Some(required_suffix) = suffix
        && !path.ends_with(required_suffix)
    {
        return Err(err(prefix_error));
    }
    Ok(())
}

fn validate_key_ref(key_ref: &str) -> Result<(), ValidationError> {
    if key_ref.is_empty() {
        return Err(ValidationError::InvalidEncryptionPolicy {
            reason: "key_ref must not be empty",
        });
    }
    if key_ref.len() < 4 || key_ref.len() > 256 {
        return Err(ValidationError::InvalidEncryptionPolicy {
            reason: "key_ref must be between 4 and 256 bytes",
        });
    }
    if !key_ref
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b":._/@-".contains(&b))
    {
        return Err(ValidationError::InvalidEncryptionPolicy {
            reason: "key_ref holds a disallowed character",
        });
    }
    Ok(())
}

fn validate_mount_path(mount_path: &str) -> Result<(), ValidationError> {
    if mount_path.is_empty() {
        return Err(ValidationError::InvalidEncryptionPolicy {
            reason: "mount_path must not be empty",
        });
    }
    if mount_path.len() > 256 {
        return Err(ValidationError::InvalidEncryptionPolicy {
            reason: "mount_path must be at most 256 bytes",
        });
    }
    if !mount_path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
    {
        return Err(ValidationError::InvalidEncryptionPolicy {
            reason: "mount_path holds a disallowed character",
        });
    }
    if mount_path.split('/').any(|seg| seg == "..") {
        return Err(ValidationError::InvalidEncryptionPolicy {
            reason: "mount_path must not contain parent-directory traversal",
        });
    }
    let under_root = mount_path == DEFAULT_DATA_MOUNT
        || mount_path
            .strip_prefix(DEFAULT_DATA_MOUNT)
            .is_some_and(|rest| rest.starts_with('/') && rest.len() > 1);
    if !under_root || mount_path.ends_with('/') {
        return Err(ValidationError::InvalidEncryptionPolicy {
            reason: "mount_path must be /var/lib/opensecond or a subdirectory beneath it",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{CLOUD_VM_BOOTSTRAP_SH, validate_url_with_scheme};
    use crate::error::ValidationError;

    #[test]
    fn bootstrap_script_starts_with_shebang_and_uses_no_tabs() {
        assert!(CLOUD_VM_BOOTSTRAP_SH.starts_with("#!/bin/sh\n"));
        assert!(
            !CLOUD_VM_BOOTSTRAP_SH.contains('\t'),
            "YAML literal blocks may not hold tabs"
        );
    }

    #[test]
    fn url_validation_rejects_shell_separators_and_malformed_ipv6() {
        for bad in [
            "wss://relay.example.com/$x",
            "wss://relay.example.com/a;b",
            "wss://relay.example.com/a&b",
            "wss://[::1/uplink",
            "wss://[::1]:abc/uplink",
            "wss://:443/uplink",
            "ws://relay.example.com/uplink",
        ] {
            assert!(
                validate_url_with_scheme(bad, "wss://", |reason| {
                    ValidationError::InvalidRelayUplink { reason }
                })
                .is_err(),
                "{bad:?} should be rejected"
            );
        }
        validate_url_with_scheme("wss://[::1]:8443/uplink", "wss://", |reason| {
            ValidationError::InvalidRelayUplink { reason }
        })
        .unwrap();
    }
}
