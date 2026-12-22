//! Zero-open-ports cloud VM profile tests: determinism, firewall and SSH hardening, claim
//! bootstrap safety, relay uplink rules, display sidecar bind validation, volume encryption
//! policies, JSON round-tripping, and provider-agnostic request construction.
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use opensecond_provisioner::cloud_vm::CLOUD_VM_BOOTSTRAP_SH;
use opensecond_provisioner::fake::{FakeProvider, ProviderCall, block_on};
use opensecond_provisioner::{
    CLOUD_VM_OPEN_TCP_PORTS, ClaimBootstrap, ClaimDelivery, CloudProvider, CloudVmProfile,
    DisplaySidecarConfig, MAX_USER_DATA_BYTES, ProviderKind, ProvisionError, RelayUplinkConfig,
    SidecarBind, ValidationError, VolumeEncryption, render_cloud_vm_cloud_init,
};

fn base_profile() -> CloudVmProfile {
    CloudVmProfile::new(
        "cloud-vm-01.internal.example",
        RelayUplinkConfig::new("wss://relay.example.com/v1/uplink")
            .with_public_key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .with_region_hint("eu-central"),
        ClaimBootstrap::stdin("claim-9f8e7d6c5b4a"),
        VolumeEncryption::KmsManaged {
            key_ref: "kms:region-a/key/01234567-89ab".to_owned(),
            require_boot_verification: true,
        },
    )
    .with_display_sidecar(DisplaySidecarConfig::loopback_tcp(8081))
    .with_version("0.1.0-alpha.19")
}

#[allow(clippy::panic, reason = "a failed check is a failed test")]
fn invalid(profile: &CloudVmProfile) -> ValidationError {
    match render_cloud_vm_cloud_init(profile) {
        Err(ProvisionError::Invalid(error)) => error,
        other => panic!("expected validation error, got {other:?}"),
    }
}

#[test]
fn rendered_cloud_vm_document_is_deterministic_bounded_and_zero_open_ports() {
    assert_eq!(CLOUD_VM_OPEN_TCP_PORTS, [0u16; 0]);
    let profile = base_profile();
    let yaml = profile.render_cloud_init().unwrap();
    assert_eq!(yaml, render_cloud_vm_cloud_init(&profile).unwrap());
    assert!(yaml.len() <= MAX_USER_DATA_BYTES);
    assert!(yaml.starts_with("#cloud-config\n"));

    for needle in [
        "hostname: \"cloud-vm-01\"\n",
        "fqdn: \"cloud-vm-01.internal.example\"\n",
        "ssh_pwauth: false\n",
        "disable_root: true\n",
        "  - [\"ufw\", \"default\", \"deny\", \"incoming\"]\n",
        "  - [\"ufw\", \"default\", \"allow\", \"outgoing\"]\n",
        "  - [\"ufw\", \"deny\", \"out\", \"to\", \"169.254.169.254\"]\n",
        "  - [\"ufw\", \"--force\", \"enable\"]\n",
        "systemctl disable --now ssh sshd",
        "systemctl mask ssh sshd",
        "  - [\"passwd\", \"--lock\", \"root\"]\n",
        "  - [\"/usr/local/lib/opensecond/cloud-vm-bootstrap.sh\"]\n",
        "      Environment=OPENSECOND_BIND=127.0.0.1:18990\n",
        "      Environment=OPENSECOND_RELAY_UPLINK=wss://relay.example.com/v1/uplink\n",
        "      Environment=OPENSECOND_INBOUND_MODE=none\n",
        "      export OPENSECOND_CLAIM_DELIVERY='stdin'\n",
        "      export OPENSECOND_CLAIM_ID='claim-9f8e7d6c5b4a'\n",
        "      SELKIES_BIND=127.0.0.1:8081\n",
        "      SELKIES_AUTH_MODE=ephemeral-relay-token\n",
        "      EnvironmentFile=/etc/opensecond/display-sidecar.conf\n",
        "  - \"openbox\"\n",
        "  - \"xvfb\"\n",
    ] {
        assert!(yaml.contains(needle), "missing {needle:?}");
    }

    let allow_rules: Vec<&str> = yaml
        .lines()
        .filter(|line| line.starts_with("  - [\"ufw\", \"allow\""))
        .collect();
    assert!(
        allow_rules.is_empty(),
        "unexpected allow rules: {allow_rules:?}"
    );
    assert!(!yaml.contains("ssh_authorized_keys"));
    assert!(!yaml.contains("caddy"));
    assert!(!yaml.contains("OPENSECOND_PUBLIC_URL"));
    assert!(!yaml.contains("OPENSECOND_JOIN_PRIMARY="));
    assert!(!CLOUD_VM_BOOTSTRAP_SH.contains("--join-primary"));
    assert!(!yaml.contains("Basic "));
    assert!(!yaml.contains("browser-control"));
    assert!(!yaml.contains("browser-view"));

    let indented_bootstrap: String = CLOUD_VM_BOOTSTRAP_SH
        .lines()
        .map(|line| {
            if line.is_empty() {
                "\n".to_owned()
            } else {
                format!("      {line}\n")
            }
        })
        .collect();
    assert!(yaml.contains(&indented_bootstrap));
    assert!(yaml.contains(
        "claim --id \"$OPENSECOND_CLAIM_ID\" --ttl-secs \"$OPENSECOND_CLAIM_TTL_SECS\" --stdin"
    ));
}

#[test]
fn metadata_block_and_optional_display_toggle_cleanly() {
    let profile = base_profile().with_block_metadata_service(false);
    let mut headless = profile;
    headless.display_sidecar = None;
    let yaml = headless.render_cloud_init().unwrap();
    assert!(!yaml.contains("169.254.169.254"));
    assert!(!yaml.contains("xvfb"));
    assert!(!yaml.contains("openbox"));
    assert!(!yaml.contains("path: \"/etc/systemd/system/opensecond-display.service\""));
    assert!(!yaml.contains("path: \"/etc/opensecond/display-sidecar.conf\""));
    assert!(yaml.contains("      export OPENSECOND_DISPLAY_ENABLED='0'\n"));
}

#[test]
fn unsafe_public_ports_are_rejected_including_from_json() {
    for port in [0u16, 22, 80, 443, 5900, 8080] {
        let mut profile = base_profile();
        profile.public_inbound_ports = vec![port];
        assert_eq!(
            invalid(&profile),
            ValidationError::UnsafePublicPort { port }
        );
    }

    let mut json_value = serde_json::to_value(base_profile()).unwrap();
    json_value["public_inbound_ports"] = serde_json::json!([22, 443]);
    let decoded: CloudVmProfile = serde_json::from_value(json_value).unwrap();
    assert_eq!(
        invalid(&decoded),
        ValidationError::UnsafePublicPort { port: 22 }
    );
}

#[test]
fn claim_bootstrap_enforces_id_ttl_and_safe_delivery() {
    for bad_id in ["", "short", "bad id!!", "claim'inject", &"a".repeat(129)] {
        let mut profile = base_profile();
        profile.claim.claim_id = bad_id.to_owned();
        assert!(
            matches!(
                invalid(&profile),
                ValidationError::InvalidClaimConfig { .. }
            ),
            "{bad_id:?} should be rejected"
        );
    }
    for bad_ttl in [0, 3601] {
        let mut profile = base_profile();
        profile.claim = profile.claim.with_ttl_secs(bad_ttl);
        assert!(
            matches!(
                invalid(&profile),
                ValidationError::InvalidClaimConfig { .. }
            ),
            "{bad_ttl} should be rejected"
        );
    }

    let mut secret_file = base_profile();
    secret_file.claim =
        ClaimBootstrap::secret_file("claim-9f8e7d6c5b4a", "/run/opensecond/claim.secret");
    let yaml = secret_file.render_cloud_init().unwrap();
    assert!(yaml.contains("      export OPENSECOND_CLAIM_DELIVERY='secret_file'\n"));
    assert!(
        yaml.contains("      export OPENSECOND_CLAIM_SECRET_FILE='/run/opensecond/claim.secret'\n")
    );

    for bad_path in [
        "",
        "/tmp/claim.secret",
        "/etc/opensecond/claim.secret",
        "/run/../etc/shadow",
        "/run/opensecond/",
        "/run/claim secret",
    ] {
        let mut profile = base_profile();
        profile.claim.delivery = ClaimDelivery::SecretFile {
            path: bad_path.to_owned(),
        };
        assert!(
            matches!(
                invalid(&profile),
                ValidationError::InvalidClaimConfig { .. }
            ),
            "{bad_path:?} should be rejected"
        );
    }

    let mut one_time = base_profile();
    one_time.claim = ClaimBootstrap::one_time_endpoint(
        "claim-9f8e7d6c5b4a",
        "https://claims.example.com/v1/redeem",
    );
    let yaml = one_time.render_cloud_init().unwrap();
    assert!(yaml.contains("      export OPENSECOND_CLAIM_DELIVERY='one_time_endpoint'\n"));
    assert!(yaml.contains(
        "      export OPENSECOND_CLAIM_ENDPOINT='https://claims.example.com/v1/redeem'\n"
    ));

    for bad_url in [
        "http://claims.example.com/v1/redeem",
        "http://127.0.0.1:8080/redeem",
        "https://claims.example.com/redeem?token=secret",
        "https://user:pass@claims.example.com/redeem",
        "https://claims.example.com/redeem#frag",
        "https://claims.example.com/a;b",
    ] {
        let mut profile = base_profile();
        profile.claim.delivery = ClaimDelivery::OneTimeEndpoint {
            url: bad_url.to_owned(),
        };
        assert!(
            matches!(
                invalid(&profile),
                ValidationError::InvalidClaimConfig { .. }
            ),
            "{bad_url:?} should be rejected"
        );
    }
}

#[test]
fn relay_uplink_requires_wss_and_valid_parameters() {
    for bad_endpoint in [
        "",
        "ws://relay.example.com/v1/uplink",
        "http://relay.example.com/v1/uplink",
        "https://relay.example.com/v1/uplink",
        "wss://",
        "wss://relay.example.com/v1/uplink?token=abc",
        "wss://user:pass@relay.example.com/v1/uplink",
        "wss://relay.example.com/v1/$bad",
    ] {
        let mut profile = base_profile();
        profile.relay_uplink.endpoint = bad_endpoint.to_owned();
        assert!(
            matches!(
                invalid(&profile),
                ValidationError::InvalidRelayUplink { .. }
            ),
            "{bad_endpoint:?} should be rejected"
        );
    }

    let mut bad_key = base_profile();
    bad_key.relay_uplink.relay_public_key = Some("too-short".to_owned());
    assert!(matches!(
        invalid(&bad_key),
        ValidationError::InvalidRelayUplink { .. }
    ));

    let mut bad_keepalive = base_profile();
    bad_keepalive.relay_uplink.keepalive_secs = 4;
    assert!(matches!(
        invalid(&bad_keepalive),
        ValidationError::InvalidRelayUplink { .. }
    ));

    let mut bad_streams = base_profile();
    bad_streams.relay_uplink.max_streams = 0;
    assert!(matches!(
        invalid(&bad_streams),
        ValidationError::InvalidRelayUplink { .. }
    ));

    let mut bad_region = base_profile();
    bad_region.relay_uplink.region_hint = Some("EU_WEST".to_owned());
    assert!(matches!(
        invalid(&bad_region),
        ValidationError::InvalidCharacter {
            field: "relay_region_hint",
            ..
        }
    ));
}

#[test]
fn display_sidecar_allows_only_loopback_tcp_or_internal_unix_socket() {
    for bind in [
        SidecarBind::LoopbackTcp {
            host: "127.0.0.1".to_owned(),
            port: 8081,
        },
        SidecarBind::LoopbackTcp {
            host: "::1".to_owned(),
            port: 1024,
        },
        SidecarBind::LoopbackTcp {
            host: "localhost".to_owned(),
            port: 9000,
        },
        SidecarBind::UnixSocket {
            path: "/run/opensecond/selkies.sock".to_owned(),
        },
        SidecarBind::UnixSocket {
            path: "/var/run/opensecond/display.sock".to_owned(),
        },
    ] {
        let mut profile = base_profile();
        let expected = bind.as_bind_string();
        profile.display_sidecar = Some(DisplaySidecarConfig {
            bind,
            ..DisplaySidecarConfig::loopback_tcp(8081)
        });
        let yaml = profile.render_cloud_init().unwrap();
        assert!(yaml.contains(&format!("SELKIES_BIND={expected}\n")));
    }

    for bad_bind in [
        SidecarBind::LoopbackTcp {
            host: "0.0.0.0".to_owned(),
            port: 8081,
        },
        SidecarBind::LoopbackTcp {
            host: "::".to_owned(),
            port: 8081,
        },
        SidecarBind::LoopbackTcp {
            host: "192.0.2.10".to_owned(),
            port: 8081,
        },
        SidecarBind::LoopbackTcp {
            host: "127.0.0.1".to_owned(),
            port: 0,
        },
        SidecarBind::LoopbackTcp {
            host: "127.0.0.1".to_owned(),
            port: 443,
        },
        SidecarBind::UnixSocket {
            path: "/tmp/selkies.sock".to_owned(),
        },
        SidecarBind::UnixSocket {
            path: "/run/opensecond/../other.sock".to_owned(),
        },
        SidecarBind::UnixSocket {
            path: "/run/opensecond/selkies.txt".to_owned(),
        },
        SidecarBind::UnixSocket {
            path: "/run/opensecond/.sock".to_owned(),
        },
    ] {
        let mut profile = base_profile();
        profile.display_sidecar = Some(DisplaySidecarConfig {
            bind: bad_bind.clone(),
            ..DisplaySidecarConfig::loopback_tcp(8081)
        });
        assert!(
            matches!(invalid(&profile), ValidationError::UnsafeSidecarBind { .. }),
            "{bad_bind:?} should be rejected"
        );
    }

    let mut bad_fps = base_profile();
    bad_fps.display_sidecar.as_mut().unwrap().max_fps = 61;
    assert!(matches!(
        invalid(&bad_fps),
        ValidationError::InvalidDisplayConfig { .. }
    ));

    let mut bad_width = base_profile();
    bad_width.display_sidecar.as_mut().unwrap().width = 320;
    assert!(matches!(
        invalid(&bad_width),
        ValidationError::InvalidDisplayConfig { .. }
    ));

    let mut bad_height = base_profile();
    bad_height.display_sidecar.as_mut().unwrap().height = 240;
    assert!(matches!(
        invalid(&bad_height),
        ValidationError::InvalidDisplayConfig { .. }
    ));
}

#[test]
fn volume_encryption_modes_validate_and_render_expected_tooling() {
    let mut luks_kms = base_profile();
    luks_kms.volume_encryption = VolumeEncryption::Luks2WithKmsUnwrap {
        key_ref: "vault://keys/storage/vm-01".to_owned(),
        mount_path: "/var/lib/opensecond/data".to_owned(),
    };
    assert!(luks_kms.volume_encryption.requires_kms());
    assert_eq!(
        luks_kms.volume_encryption.key_ref(),
        Some("vault://keys/storage/vm-01")
    );
    let yaml = luks_kms.render_cloud_init().unwrap();
    assert!(yaml.contains("  - \"cryptsetup\"\n"));
    assert!(yaml.contains("      export OPENSECOND_STORAGE_ENCRYPTION='luks2_kms_unwrap'\n"));
    assert!(yaml.contains("      export OPENSECOND_DATA_MOUNT='/var/lib/opensecond/data'\n"));
    assert!(!yaml.contains("path: \"/usr/local/lib/opensecond/setup-data-volume.sh\""));

    let mut local = base_profile();
    local.volume_encryption = VolumeEncryption::Luks2LocalKeyfile;
    assert!(!local.volume_encryption.requires_kms());
    assert_eq!(local.volume_encryption.key_ref(), None);
    let yaml = local.render_cloud_init().unwrap();
    assert!(yaml.contains("  - \"cryptsetup\"\n"));
    assert!(yaml.contains("/usr/local/lib/opensecond/setup-data-volume.sh"));
    assert!(yaml.contains("      export OPENSECOND_STORAGE_ENCRYPTION='luks2_local_keyfile'\n"));

    let mut bad_key = base_profile();
    bad_key.volume_encryption = VolumeEncryption::KmsManaged {
        key_ref: "k".to_owned(),
        require_boot_verification: true,
    };
    assert!(matches!(
        invalid(&bad_key),
        ValidationError::InvalidEncryptionPolicy { .. }
    ));

    let mut bad_mount = base_profile();
    bad_mount.volume_encryption = VolumeEncryption::Luks2WithKmsUnwrap {
        key_ref: "kms:key-1234".to_owned(),
        mount_path: "/var/lib/opensecond-other".to_owned(),
    };
    assert!(matches!(
        invalid(&bad_mount),
        ValidationError::InvalidEncryptionPolicy { .. }
    ));
}

#[test]
fn cloud_vm_profile_plugs_into_create_server_and_round_trips_json() {
    let profile = base_profile();
    let json = serde_json::to_string(&profile).unwrap();
    let round_tripped: CloudVmProfile = serde_json::from_str(&json).unwrap();
    assert_eq!(round_tripped, profile);

    let request = profile.to_create_request("eu-central", "vm-4c-8g").unwrap();
    assert_eq!(request.name, profile.hostname);
    assert_eq!(request.region, "eu-central");
    assert_eq!(request.size, "vm-4c-8g");
    assert!(!format!("{request:?}").contains("claim-9f8e7d6c5b4a"));

    let provider = FakeProvider::new(ProviderKind::Hetzner);
    let info = block_on(provider.create_server(&request)).unwrap();
    assert_eq!(info.id, FakeProvider::default_id());
    assert_eq!(
        provider.calls(),
        vec![ProviderCall::Create(profile.hostname.clone())]
    );
    assert_eq!(provider.user_data(), vec![request.user_data]);
}
