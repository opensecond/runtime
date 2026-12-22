//! Property tests: no input string survives validation carrying a quote, `$`, backslash, or
//! line break, and for any scripted mix of provider and probe answers the orchestrator either
//! ends `Ready` with nothing destroyed or ends `Failed` with the created server destroyed (or
//! reported as still running).
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use std::net::Ipv4Addr;
use std::time::Duration;

use opensecond_provisioner::fake::{FakeClock, FakeProvider, ScriptedProbe, block_on};
use opensecond_provisioner::{
    ActivityKind, ClaimBootstrap, CloudVmProfile, DisplaySidecarConfig, GenericLinuxSpec,
    OrchestratorConfig, ProbeError, ProbeStatus, ProgressEvent, ProviderError, ProviderKind,
    ProvisionOrchestrator, ProvisionSpec, ProvisionStage, RelayUplinkConfig, RollbackOutcome,
    ServerInfo, ServerStatus, SidecarBind, TransportError, ValidationError, VmCommand, VmEvent,
    VmSleepConfig, VmSleepMachine, VmState, VolumeEncryption, render_cloud_init,
    render_cloud_vm_cloud_init, render_generic_linux_command,
};
use proptest::prelude::*;

const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKksNuZqJe6Z/4Yvqo6HmHvmx80Tw+5mHEAKRbDx47Ey ops@example.com";
const DANGEROUS: [char; 9] = ['"', '\'', '\\', '$', '`', '\n', '\r', ';', '|'];

fn spec() -> ProvisionSpec {
    ProvisionSpec {
        provider: ProviderKind::Hetzner,
        region: "hil".to_owned(),
        size: "cpx11".to_owned(),
        hostname: "opensecond-hil".to_owned(),
        ssh_public_keys: vec![KEY.to_owned()],
        join_primary_code: None,
        enable_encrypted_data_volume: false,
        enable_backups: true,
        opensecond_version: None,
    }
}

fn text() -> impl Strategy<Value = String> {
    prop_oneof![
        any::<String>(),
        "[a-z0-9.$'\"`;| \\-]{0,24}",
        "[A-Za-z0-9_-]{0,40}",
    ]
}

proptest! {
    #[test]
    fn accepted_values_never_carry_shell_or_yaml_syntax(
        hostname in text(),
        code in text(),
        version in text(),
        region in text(),
    ) {
        let mut candidate = spec();
        candidate.hostname = hostname.clone();
        candidate.join_primary_code = Some(code.clone());
        candidate.opensecond_version = Some(version.clone());
        candidate.region = region.clone();
        if let Ok(yaml) = render_cloud_init(&candidate) {
            for value in [&hostname, &code, &version, &region] {
                prop_assert!(!value.contains(DANGEROUS), "{value:?} was accepted");
            }
            for value in [&hostname, &code, &version] {
                prop_assert!(yaml.contains(value.as_str()));
            }
        }
        let generic = GenericLinuxSpec {
            opensecond_version: Some(version.clone()),
            join_primary_code: Some(code.clone()),
            installer_url: None,
        };
        if let Ok(command) = render_generic_linux_command(&generic) {
            prop_assert!(!code.contains(DANGEROUS) && !version.contains(DANGEROUS));
            // Exactly the quotes the template adds: two for --proto, two each for the URL,
            // the version, and the code.
            prop_assert_eq!(command.matches('\'').count(), 8);
        }
    }

    #[test]
    fn arbitrary_ssh_key_lines_never_reach_the_document_unless_well_formed(line in text()) {
        let mut candidate = spec();
        candidate.ssh_public_keys = vec![line.clone()];
        if render_cloud_init(&candidate).is_ok() {
            prop_assert!(line.starts_with("ssh-") || line.starts_with("ecdsa-") || line.starts_with("sk-"));
            prop_assert!(!line.contains(DANGEROUS));
        }
    }
}

#[derive(Debug, Clone)]
enum Get {
    Booting,
    Running,
    Stopped,
    Transient,
    Fatal,
}

#[derive(Debug, Clone)]
enum Probe {
    Unreachable,
    Starting,
    Healthy,
    Failed,
    Error,
}

fn get_strategy() -> impl Strategy<Value = Get> {
    prop_oneof![
        4 => Just(Get::Booting),
        4 => Just(Get::Running),
        1 => Just(Get::Stopped),
        2 => Just(Get::Transient),
        1 => Just(Get::Fatal),
    ]
}

fn probe_strategy() -> impl Strategy<Value = Probe> {
    prop_oneof![
        3 => Just(Probe::Unreachable),
        3 => Just(Probe::Starting),
        3 => Just(Probe::Healthy),
        1 => Just(Probe::Failed),
        2 => Just(Probe::Error),
    ]
}

fn api(status: u16) -> ProviderError {
    ProviderError::Api {
        status,
        code: None,
        message: "scripted".to_owned(),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn a_created_server_is_destroyed_on_every_failure(
        gets in prop::collection::vec(get_strategy(), 1..8),
        probes in prop::collection::vec(probe_strategy(), 1..8),
        destroys in prop::collection::vec(prop_oneof![Just(0u16), Just(503u16), Just(403u16)], 1..4),
        backups_fail in any::<bool>(),
        auto_delete in any::<bool>(),
        poll_secs in 1u64..120,
    ) {
        let id = FakeProvider::default_id();
        let info = |status, ipv4| Ok(ServerInfo { id: id.clone(), status, ipv4 });
        let ip = Some(Ipv4Addr::new(203, 0, 113, 10));
        let provider = FakeProvider::new(ProviderKind::Hetzner)
            .with_gets(gets.iter().map(|get| match get {
                Get::Booting => info(ServerStatus::Provisioning, None),
                Get::Running => info(ServerStatus::Running, ip),
                Get::Stopped => info(ServerStatus::Stopped, ip),
                Get::Transient => Err(TransportError::new("reset").into()),
                Get::Fatal => Err(api(401)),
            }))
            .with_destroys(destroys.iter().map(|status| match status {
                0 => Ok(()),
                status => Err(api(*status)),
            }))
            .with_backups([if backups_fail { Err(api(422)) } else { Ok(()) }]);
        let probe = ScriptedProbe::new(probes.iter().map(|probe| match probe {
            Probe::Unreachable => Ok(ProbeStatus::Unreachable),
            Probe::Starting => Ok(ProbeStatus::Starting),
            Probe::Healthy => Ok(ProbeStatus::Healthy),
            Probe::Failed => Ok(ProbeStatus::Failed { reason: "scripted".to_owned() }),
            Probe::Error => Err(ProbeError::new("refused")),
        }));
        let config = OrchestratorConfig {
            auto_delete_on_failure: auto_delete,
            poll_interval: Duration::from_secs(poll_secs),
            ..OrchestratorConfig::default()
        };
        let orchestrator = ProvisionOrchestrator::with_config(provider, probe, FakeClock::new(), config);
        let mut events = Vec::new();
        let outcome = block_on(orchestrator.provision(&spec(), |p| events.push(p.clone())));
        let destroyed = orchestrator.provider().destroy_calls();

        for pair in events.windows(2) {
            if pair[0].stage != pair[1].stage {
                prop_assert!(pair[0].stage.can_advance_to(pair[1].stage));
            }
        }
        let rolled_back = events.iter().any(|e| e.stage == ProvisionStage::RollingBack);
        match outcome {
            Ok(server) => {
                prop_assert!(destroyed.is_empty());
                prop_assert!(!rolled_back);
                prop_assert_eq!(server.server_id, id);
            }
            Err(failure) => {
                prop_assert!(destroyed.iter().all(|d| *d == id));
                match &failure.rollback {
                    RollbackOutcome::Destroyed { server_id } => {
                        prop_assert!(auto_delete && rolled_back);
                        prop_assert_eq!(server_id, &id);
                        prop_assert!(!destroyed.is_empty());
                    }
                    RollbackOutcome::DestroyFailed { server_id, .. } => {
                        prop_assert!(auto_delete && rolled_back);
                        prop_assert_eq!(server_id, &id);
                        prop_assert!(!destroyed.is_empty() && destroyed.len() <= 5);
                    }
                    RollbackOutcome::KeptByRequest { server_id } => {
                        prop_assert!(!auto_delete && !rolled_back);
                        prop_assert_eq!(server_id, &id);
                        prop_assert!(destroyed.is_empty());
                    }
                    other => prop_assert!(false, "a created server cannot end as {other:?}"),
                }
                let last = events.last().unwrap();
                let is_failed_event = matches!(last.event, ProgressEvent::Failed { .. });
                prop_assert!(is_failed_event);
            }
        }
    }

    #[test]
    fn cloud_vm_profile_never_accepts_dangerous_chars_or_public_ports(
        hostname in text(),
        endpoint in text(),
        claim_id in text(),
        key_ref in text(),
        ports in prop::collection::vec(any::<u16>(), 0..4),
    ) {
        let mut profile = CloudVmProfile::new(
            hostname.clone(),
            RelayUplinkConfig::new(endpoint.clone()),
            ClaimBootstrap::stdin(claim_id.clone()),
            VolumeEncryption::KmsManaged {
                key_ref: key_ref.clone(),
                require_boot_verification: true,
            },
        )
        .with_display_sidecar(DisplaySidecarConfig {
            bind: SidecarBind::LoopbackTcp {
                host: "127.0.0.1".to_owned(),
                port: 8081,
            },
            ..DisplaySidecarConfig::loopback_tcp(8081)
        });
        profile.public_inbound_ports = ports.clone();

        if !ports.is_empty() {
            let err = render_cloud_vm_cloud_init(&profile);
            prop_assert!(err.is_err());
            let mut only_port = CloudVmProfile::new(
                "cloud-vm-01",
                RelayUplinkConfig::new("wss://relay.example.com/v1/uplink"),
                ClaimBootstrap::stdin("claim-9f8e7d6c5b4a"),
                VolumeEncryption::Luks2LocalKeyfile,
            );
            only_port.public_inbound_ports = ports;
            let is_unsafe_port = matches!(
                only_port.validate(),
                Err(ValidationError::UnsafePublicPort { .. })
            );
            prop_assert!(is_unsafe_port);
        } else if render_cloud_vm_cloud_init(&profile).is_ok() {
            for value in [&hostname, &endpoint, &claim_id, &key_ref] {
                prop_assert!(!value.contains(DANGEROUS), "{value:?} was accepted");
            }
        }
    }

    #[test]
    fn sleep_machine_preserves_guards_transitions_and_determinism(
        steps in prop::collection::vec((0u8..16, 0u64..1200), 1..48),
        has_display in any::<bool>(),
    ) {
        let cfg = VmSleepConfig {
            has_display,
            ..VmSleepConfig::default()
        };
        let mut a = VmSleepMachine::new(cfg, Duration::ZERO).unwrap();
        let mut b = VmSleepMachine::new(cfg, Duration::ZERO).unwrap();
        let mut now = Duration::ZERO;

        for (tag, delta_secs) in steps {
            now = now.saturating_add(Duration::from_secs(delta_secs));
            let event = match tag {
                0 => VmEvent::Provisioned,
                1 => VmEvent::Activity(ActivityKind::Mutating),
                2 => VmEvent::Activity(ActivityKind::DisplayInteraction),
                3 => VmEvent::Activity(ActivityKind::BackgroundPoll),
                4 => VmEvent::Tick,
                5 => VmEvent::DisplayIdleTimeout,
                6 => VmEvent::TrueIdleTimeout,
                7 => VmEvent::ScheduledPreWake { wake_for: None },
                8 => VmEvent::ScheduledPreWake {
                    wake_for: Some(now.saturating_add(Duration::from_secs(300))),
                },
                9 => VmEvent::KnockToWake,
                10 => VmEvent::ActiveTaskStarted,
                11 => VmEvent::ActiveTaskFinished,
                12 => VmEvent::ViewerAttached,
                13 => VmEvent::ViewerDetached,
                14 => VmEvent::HibernationCompleted,
                _ => match a.state() {
                    VmState::Waking => VmEvent::WakeCompleted,
                    VmState::Stopping => VmEvent::DestroyCompleted,
                    _ => VmEvent::Shutdown,
                },
            };

            let prev = a.state();
            let res_a = a.handle(event, now);
            let res_b = b.handle(event, now);
            prop_assert_eq!(&res_a, &res_b);
            prop_assert_eq!(a.state(), b.state());

            if let Ok(tr) = res_a {
                prop_assert_eq!(tr.previous, prev);
                prop_assert_eq!(tr.current, a.state());
                if prev != tr.current {
                    prop_assert!(prev.can_transition_to(tr.current));
                }
                if a.active_tasks() > 0 || a.active_viewers() > 0 {
                    prop_assert!(!tr.commands.contains(&VmCommand::SuspendVm));
                }
                if a.active_viewers() > 0 && tr.current != VmState::Stopping {
                    prop_assert!(!tr.commands.contains(&VmCommand::SleepDisplay));
                }
                if prev == VmState::Destroyed {
                    prop_assert!(false, "destroyed state must never accept events");
                }
            } else {
                prop_assert_eq!(a.state(), prev);
            }
        }
    }
}
