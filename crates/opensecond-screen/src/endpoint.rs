//! Display sidecar endpoint and binding policy.
//!
//! Matches the local-only contract of `CloudVmProfile::DisplaySidecarConfig`: a `Selkies` display
//! sidecar may bind **only** to an unprivileged loopback TCP address (`127.0.0.1`, `::1`, or
//! `localhost`, port `>= 1024`) or to an internal Unix domain socket under `/run/opensecond/` or
//! `/var/run/opensecond/` ending in `.sock`. Wildcard binds, public/LAN addresses, privileged
//! ports, traversal paths, and static `Basic` authentication are rejected unconditionally.

use serde::{Deserialize, Serialize};

use crate::error::EndpointError;

/// Lowest allowed unprivileged TCP port for local display sidecar bindings.
pub const MIN_UNPRIVILEGED_PORT: u16 = 1024;
/// Minimum supported virtual display width in pixels.
pub const MIN_DISPLAY_WIDTH: u16 = 640;
/// Maximum supported virtual display width in pixels.
pub const MAX_DISPLAY_WIDTH: u16 = 3840;
/// Default virtual display width in pixels.
pub const DEFAULT_DISPLAY_WIDTH: u16 = 1440;
/// Minimum supported virtual display height in pixels.
pub const MIN_DISPLAY_HEIGHT: u16 = 480;
/// Maximum supported virtual display height in pixels.
pub const MAX_DISPLAY_HEIGHT: u16 = 2160;
/// Default virtual display height in pixels.
pub const DEFAULT_DISPLAY_HEIGHT: u16 = 900;
/// Minimum supported maximum frame rate (`fps`).
pub const MIN_DISPLAY_FPS: u8 = 1;
/// Maximum supported maximum frame rate (`fps`).
pub const MAX_DISPLAY_FPS: u8 = 60;
/// Default maximum frame rate (`fps`).
pub const DEFAULT_DISPLAY_MAX_FPS: u8 = 30;
/// Permitted internal runtime prefixes for Unix domain sockets.
pub const ALLOWED_UNIX_SOCKET_PREFIXES: [&str; 2] = ["/run/opensecond/", "/var/run/opensecond/"];
/// Required filename suffix for Unix domain sockets.
pub const UNIX_SOCKET_SUFFIX: &str = ".sock";
/// Maximum allowed byte length for a Unix domain socket path.
pub const MAX_SOCKET_PATH_LEN: usize = 256;

/// Authentication mode configured for a display sidecar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidecarAuthMode {
    /// Short-lived, single-use, relay-minted viewer tokens (the only accepted mode).
    #[default]
    EphemeralRelayToken,
    /// Legacy static HTTP `Basic` auth — always rejected by [`DisplayEndpointConfig::validate`].
    StaticBasicAuth,
}

/// Listen target for a local `Selkies` display sidecar.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SidecarBind {
    /// Loopback TCP socket (`127.0.0.1`, `::1`, or `localhost`) on an unprivileged port.
    LoopbackTcp {
        /// Strict loopback host literal.
        host: String,
        /// Unprivileged TCP port (`>= 1024`).
        port: u16,
    },
    /// Internal Unix domain socket under `/run/opensecond/` or `/var/run/opensecond/`.
    UnixSocket {
        /// Absolute socket path ending in `.sock`.
        path: String,
    },
}

impl SidecarBind {
    /// Constructs a validated `127.0.0.1:<port>` loopback bind.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError::PrivilegedPort`] when `port < 1024`.
    pub fn loopback_ipv4(port: u16) -> Result<Self, EndpointError> {
        let bind = Self::LoopbackTcp {
            host: "127.0.0.1".to_owned(),
            port,
        };
        bind.validate()?;
        Ok(bind)
    }

    /// Constructs a validated `[::1]:<port>` loopback bind.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError::PrivilegedPort`] when `port < 1024`.
    pub fn loopback_ipv6(port: u16) -> Result<Self, EndpointError> {
        let bind = Self::LoopbackTcp {
            host: "::1".to_owned(),
            port,
        };
        bind.validate()?;
        Ok(bind)
    }

    /// Constructs a validated `localhost:<port>` loopback bind.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError::PrivilegedPort`] when `port < 1024`.
    pub fn localhost(port: u16) -> Result<Self, EndpointError> {
        let bind = Self::LoopbackTcp {
            host: "localhost".to_owned(),
            port,
        };
        bind.validate()?;
        Ok(bind)
    }

    /// Constructs a validated internal Unix domain socket bind.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError::UnsafeUnixSocketPath`] if `path` violates runtime prefix, suffix,
    /// character-set, or traversal checks.
    pub fn unix_socket(path: impl Into<String>) -> Result<Self, EndpointError> {
        let bind = Self::UnixSocket { path: path.into() };
        bind.validate()?;
        Ok(bind)
    }

    /// Formats the bind target into canonical sidecar notation.
    pub fn as_bind_string(&self) -> String {
        match self {
            Self::LoopbackTcp { host, port } if host == "::1" => format!("[::1]:{port}"),
            Self::LoopbackTcp { host, port } => format!("{host}:{port}"),
            Self::UnixSocket { path } => format!("unix://{path}"),
        }
    }

    /// Parses and strictly validates a raw sidecar bind string.
    ///
    /// Accepts `"127.0.0.1:<port>"`, `"[::1]:<port>"`, `"localhost:<port>"`, and
    /// `"unix://<path>"`. Rejects embedded credentials, static `Basic` auth prefixes, schemes
    /// other than `unix://`, wildcard/public hosts, privileged ports, and unsafe socket paths.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError`] when the input is malformed or unsafe.
    pub fn parse_bind_string(raw: &str) -> Result<Self, EndpointError> {
        if raw.is_empty() {
            return Err(EndpointError::InvalidBindString {
                reason: "bind string must not be empty",
            });
        }
        if raw.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
            return Err(EndpointError::InvalidBindString {
                reason: "bind string must not contain whitespace or control characters",
            });
        }
        reject_static_basic_auth(raw)?;

        if let Some(path) = raw.strip_prefix("unix://") {
            return Self::unix_socket(path);
        }
        if raw.contains("://") {
            return Err(EndpointError::InvalidBindString {
                reason: "unsupported bind scheme; only unix:// or host:port is permitted",
            });
        }

        let (host, port_str) = if let Some(rest) = raw.strip_prefix('[') {
            let (host, tail) = rest
                .split_once(']')
                .ok_or(EndpointError::InvalidBindString {
                    reason: "unclosed IPv6 bracket in bind string",
                })?;
            let port_str = tail
                .strip_prefix(':')
                .ok_or(EndpointError::InvalidBindString {
                    reason: "bracketed IPv6 bind must include :<port>",
                })?;
            if host != "::1" {
                return Err(EndpointError::NonLoopbackHost {
                    host: host.to_owned(),
                });
            }
            (host, port_str)
        } else {
            let (host, port_str) =
                raw.rsplit_once(':')
                    .ok_or(EndpointError::InvalidBindString {
                        reason: "TCP bind string must be <host>:<port>",
                    })?;
            if host == "::1" {
                return Err(EndpointError::InvalidBindString {
                    reason: "IPv6 loopback address must be bracketed as [::1]:<port>",
                });
            }
            (host, port_str)
        };

        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(EndpointError::InvalidBindString {
                reason: "port must be an unsigned decimal integer",
            });
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| EndpointError::InvalidBindString {
                reason: "port exceeds 65535",
            })?;

        let bind = Self::LoopbackTcp {
            host: host.to_owned(),
            port,
        };
        bind.validate()?;
        Ok(bind)
    }

    /// Rejects wildcard, non-loopback, privileged-port, and traversal-prone bind targets.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError`] if the bind target could expose the display sidecar beyond the
    /// VM itself.
    pub fn validate(&self) -> Result<(), EndpointError> {
        match self {
            Self::LoopbackTcp { host, port } => {
                if !matches!(host.as_str(), "127.0.0.1" | "::1" | "localhost") {
                    return Err(EndpointError::NonLoopbackHost { host: host.clone() });
                }
                if *port < MIN_UNPRIVILEGED_PORT {
                    return Err(EndpointError::PrivilegedPort {
                        port: *port,
                        min_port: MIN_UNPRIVILEGED_PORT,
                    });
                }
                Ok(())
            }
            Self::UnixSocket { path } => validate_unix_socket_path(path),
        }
    }
}

fn validate_unix_socket_path(path: &str) -> Result<(), EndpointError> {
    if path.is_empty() {
        return Err(EndpointError::UnsafeUnixSocketPath {
            reason: "path must not be empty",
        });
    }
    if path.len() > MAX_SOCKET_PATH_LEN {
        return Err(EndpointError::UnsafeUnixSocketPath {
            reason: "path must be at most 256 bytes",
        });
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
    {
        return Err(EndpointError::UnsafeUnixSocketPath {
            reason: "path may only contain ASCII letters, digits, dots, underscores, slashes, and hyphens",
        });
    }
    if path.ends_with('/') {
        return Err(EndpointError::UnsafeUnixSocketPath {
            reason: "path must not end with a trailing slash",
        });
    }
    let Some(without_root) = path.strip_prefix('/') else {
        return Err(EndpointError::UnsafeUnixSocketPath {
            reason: "path must be absolute",
        });
    };
    if without_root
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(EndpointError::UnsafeUnixSocketPath {
            reason: "path must not contain empty, '.', or '..' segments",
        });
    }
    if !ALLOWED_UNIX_SOCKET_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
    {
        return Err(EndpointError::UnsafeUnixSocketPath {
            reason: "unix socket must live under /run/opensecond/ or /var/run/opensecond/",
        });
    }
    let Some(filename) = path.rsplit('/').next() else {
        return Err(EndpointError::UnsafeUnixSocketPath {
            reason: "unix socket filename must not be empty",
        });
    };
    let Some(stem) = filename.strip_suffix(UNIX_SOCKET_SUFFIX) else {
        return Err(EndpointError::UnsafeUnixSocketPath {
            reason: "unix socket must end in .sock",
        });
    };
    if stem.is_empty() || stem == "." || stem == ".." {
        return Err(EndpointError::UnsafeUnixSocketPath {
            reason: "unix socket filename must have a valid stem before .sock",
        });
    }
    Ok(())
}

/// Rejects HTTP `Basic` authorization headers, `basic:` schemes, and embedded `user:pass@` URIs.
///
/// # Errors
///
/// Returns [`EndpointError::StaticBasicAuthForbidden`] if static `Basic` auth or embedded
/// credential syntax is detected.
pub fn reject_static_basic_auth(value: &str) -> Result<(), EndpointError> {
    let trimmed = value.trim();
    if trimmed.contains('@') {
        return Err(EndpointError::StaticBasicAuthForbidden);
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "basic" || lower.starts_with("basic ") || lower.starts_with("basic:") {
        return Err(EndpointError::StaticBasicAuthForbidden);
    }
    Ok(())
}

/// Display sidecar endpoint configuration matching `CloudVmProfile::DisplaySidecarConfig`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DisplayEndpointConfig {
    /// Strictly local TCP or internal Unix domain socket bind target.
    pub bind: SidecarBind,
    /// Virtual framebuffer width in pixels (`640..=3840`).
    pub width: u16,
    /// Virtual framebuffer height in pixels (`480..=2160`).
    pub height: u16,
    /// Maximum encoded frame rate (`1..=60`).
    pub max_fps: u8,
    /// Prefer `WebRTC` (`DTLS-SRTP`) with signaling over the relay.
    pub enable_webrtc: bool,
    /// Authentication mode; only [`SidecarAuthMode::EphemeralRelayToken`] passes validation.
    #[serde(default)]
    pub auth_mode: SidecarAuthMode,
}

impl DisplayEndpointConfig {
    /// Builds a display endpoint config bound to `127.0.0.1:<port>` with defaults.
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
            auth_mode: SidecarAuthMode::EphemeralRelayToken,
        }
    }

    /// Builds a display endpoint config bound to an internal Unix domain socket with defaults.
    pub fn unix_socket(path: impl Into<String>) -> Self {
        Self {
            bind: SidecarBind::UnixSocket { path: path.into() },
            width: DEFAULT_DISPLAY_WIDTH,
            height: DEFAULT_DISPLAY_HEIGHT,
            max_fps: DEFAULT_DISPLAY_MAX_FPS,
            enable_webrtc: true,
            auth_mode: SidecarAuthMode::EphemeralRelayToken,
        }
    }

    /// Sets the virtual framebuffer dimensions.
    #[must_use]
    pub const fn with_dimensions(mut self, width: u16, height: u16) -> Self {
        self.width = width;
        self.height = height;
        self
    }

    /// Sets the maximum encoded frame rate.
    #[must_use]
    pub const fn with_max_fps(mut self, max_fps: u8) -> Self {
        self.max_fps = max_fps;
        self
    }

    /// Sets whether `WebRTC` (`DTLS-SRTP`) is enabled.
    #[must_use]
    pub const fn with_webrtc(mut self, enable_webrtc: bool) -> Self {
        self.enable_webrtc = enable_webrtc;
        self
    }

    /// Sets the authentication mode (only [`SidecarAuthMode::EphemeralRelayToken`] is valid).
    #[must_use]
    pub const fn with_auth_mode(mut self, auth_mode: SidecarAuthMode) -> Self {
        self.auth_mode = auth_mode;
        self
    }

    /// Validates bind safety, authentication mode, framebuffer geometry, and frame rate.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError`] on any unsafe bind target, static `Basic` auth mode, invalid
    /// display geometry, or out-of-range frame rate.
    pub fn validate(&self) -> Result<(), EndpointError> {
        self.bind.validate()?;
        if self.auth_mode != SidecarAuthMode::EphemeralRelayToken {
            return Err(EndpointError::StaticBasicAuthForbidden);
        }
        if !(MIN_DISPLAY_WIDTH..=MAX_DISPLAY_WIDTH).contains(&self.width) {
            return Err(EndpointError::InvalidGeometry {
                reason: "width must be between 640 and 3840 pixels",
            });
        }
        if !(MIN_DISPLAY_HEIGHT..=MAX_DISPLAY_HEIGHT).contains(&self.height) {
            return Err(EndpointError::InvalidGeometry {
                reason: "height must be between 480 and 2160 pixels",
            });
        }
        if !(MIN_DISPLAY_FPS..=MAX_DISPLAY_FPS).contains(&self.max_fps) {
            return Err(EndpointError::InvalidFrameRate {
                fps: self.max_fps,
                min: MIN_DISPLAY_FPS,
                max: MAX_DISPLAY_FPS,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_loopback_tcp_and_internal_unix_sockets() {
        let v4 = SidecarBind::loopback_ipv4(8080).unwrap();
        assert_eq!(v4.as_bind_string(), "127.0.0.1:8080");
        assert_eq!(
            SidecarBind::parse_bind_string("127.0.0.1:8080").unwrap(),
            v4
        );

        let v6 = SidecarBind::loopback_ipv6(8081).unwrap();
        assert_eq!(v6.as_bind_string(), "[::1]:8081");
        assert_eq!(SidecarBind::parse_bind_string("[::1]:8081").unwrap(), v6);

        let local = SidecarBind::localhost(1024).unwrap();
        assert_eq!(local.as_bind_string(), "localhost:1024");
        assert_eq!(
            SidecarBind::parse_bind_string("localhost:1024").unwrap(),
            local
        );

        let sock1 = SidecarBind::unix_socket("/run/opensecond/display-1.sock").unwrap();
        assert_eq!(
            sock1.as_bind_string(),
            "unix:///run/opensecond/display-1.sock"
        );
        assert_eq!(
            SidecarBind::parse_bind_string("unix:///run/opensecond/display-1.sock").unwrap(),
            sock1
        );

        let sock2 = SidecarBind::unix_socket("/var/run/opensecond/nested/screen.sock").unwrap();
        assert!(sock2.validate().is_ok());
    }

    #[test]
    fn rejects_wildcard_public_privileged_and_mapped_ipv6_binds() {
        for bad in [
            "0.0.0.0:8080",
            "[::]:8080",
            "192.168.1.10:8080",
            "10.0.0.5:8080",
            "203.0.113.5:8080",
            "example.com:8080",
            "[::ffff:127.0.0.1]:8080",
            "127.0.0.1:80",
            "127.0.0.1:1023",
            "[::1]:443",
            "localhost:0",
            "::1:8080",
            "http://127.0.0.1:8080",
            "127.0.0.1:70000",
        ] {
            assert!(
                SidecarBind::parse_bind_string(bad).is_err(),
                "accepted {bad}"
            );
        }
        assert!(matches!(
            SidecarBind::loopback_ipv4(1023),
            Err(EndpointError::PrivilegedPort { port: 1023, .. })
        ));
    }

    #[test]
    fn rejects_unsafe_unix_socket_paths() {
        for bad in [
            "",
            "/tmp/display.sock",
            "/run/other/display.sock",
            "/run/opensecond/display.socket",
            "/run/opensecond/.sock",
            "/run/opensecond/..sock",
            "/run/opensecond/../escape.sock",
            "/run/opensecond/./display.sock",
            "/run/opensecond//display.sock",
            "/run/opensecond/dir/",
            "/run/opensecond/bad space.sock",
            "run/opensecond/display.sock",
            "/run/opensecond/sub/..",
        ] {
            assert!(
                SidecarBind::unix_socket(bad).is_err(),
                "accepted unsafe socket path {bad}"
            );
        }
    }

    #[test]
    fn rejects_static_basic_auth_and_embedded_credentials() {
        for bad in [
            "Basic dXNlcjpwYXNz",
            "basic abc",
            "BASIC",
            "basic:user:pass",
            "user:pass@127.0.0.1:8080",
            "http://admin:secret@127.0.0.1:8080",
        ] {
            assert_eq!(
                reject_static_basic_auth(bad),
                Err(EndpointError::StaticBasicAuthForbidden)
            );
        }
        assert_eq!(
            SidecarBind::parse_bind_string("user:pass@127.0.0.1:8080"),
            Err(EndpointError::StaticBasicAuthForbidden)
        );
        let cfg = DisplayEndpointConfig::loopback_tcp(8080)
            .with_auth_mode(SidecarAuthMode::StaticBasicAuth);
        assert_eq!(cfg.validate(), Err(EndpointError::StaticBasicAuthForbidden));
    }

    #[test]
    fn validates_geometry_and_fps_bounds() {
        let ok = DisplayEndpointConfig::loopback_tcp(8080)
            .with_dimensions(1920, 1080)
            .with_max_fps(60);
        assert!(ok.validate().is_ok());

        assert!(matches!(
            DisplayEndpointConfig::loopback_tcp(8080)
                .with_dimensions(639, 480)
                .validate(),
            Err(EndpointError::InvalidGeometry { .. })
        ));
        assert!(matches!(
            DisplayEndpointConfig::loopback_tcp(8080)
                .with_dimensions(3841, 1080)
                .validate(),
            Err(EndpointError::InvalidGeometry { .. })
        ));
        assert!(matches!(
            DisplayEndpointConfig::loopback_tcp(8080)
                .with_dimensions(1280, 479)
                .validate(),
            Err(EndpointError::InvalidGeometry { .. })
        ));
        assert!(matches!(
            DisplayEndpointConfig::loopback_tcp(8080)
                .with_dimensions(1280, 2161)
                .validate(),
            Err(EndpointError::InvalidGeometry { .. })
        ));
        assert!(matches!(
            DisplayEndpointConfig::loopback_tcp(8080)
                .with_max_fps(0)
                .validate(),
            Err(EndpointError::InvalidFrameRate { fps: 0, .. })
        ));
        assert!(matches!(
            DisplayEndpointConfig::loopback_tcp(8080)
                .with_max_fps(61)
                .validate(),
            Err(EndpointError::InvalidFrameRate { fps: 61, .. })
        ));
    }
}
