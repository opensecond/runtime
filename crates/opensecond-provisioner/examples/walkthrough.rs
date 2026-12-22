//! Walkthrough: render the generic install command and a hardened cloud-init document, read a
//! DigitalOcean catalog through a mock HTTP transport, then run three provisioning scenarios with
//! every progress event printed: a healthy server, a health timeout that rolls back, and a
//! rollback whose destroy call keeps failing.
//!
//! ```text
//! cargo run -p opensecond-provisioner --example walkthrough
//! ```
#![allow(clippy::unwrap_used, reason = "an example stops on the first surprise")]

use std::time::Duration;

use opensecond_provisioner::fake::{
    FakeClock, FakeProvider, MockTransport, ScriptedProbe, block_on,
};
use opensecond_provisioner::{
    ApiToken, ClaimBootstrap, CloudProvider as _, CloudVmProfile, DigitalOceanProvider,
    DisplaySidecarConfig, GenericLinuxSpec, Method, ProbeStatus, ProgressEvent, ProviderError,
    ProviderKind, ProvisionOrchestrator, ProvisionProgress, ProvisionSpec, RelayUplinkConfig,
    VmEvent, VmSleepConfig, VmSleepMachine, VolumeEncryption, render_cloud_init,
    render_generic_linux_command,
};

const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKksNuZqJe6Z/4Yvqo6HmHvmx80Tw+5mHEAKRbDx47Ey ops@example.com";

fn print_progress(progress: &ProvisionProgress) {
    let what = match &progress.event {
        ProgressEvent::Entered => "entered".to_owned(),
        ProgressEvent::Waiting { attempt, observed } => format!("poll {attempt}: {observed}"),
        ProgressEvent::RetryingDestroy { attempt, error } => {
            format!("destroy attempt {attempt} failed, retrying: {error}")
        }
        ProgressEvent::Failed {
            failed_stage,
            rollback,
            ..
        } => format!("failed in {failed_stage}; {rollback}"),
    };
    println!(
        "  #{:<3} t={:>6.1}s {:<18} {what}",
        progress.sequence,
        f64::from(u32::try_from(progress.elapsed_ms).unwrap_or(u32::MAX)) / 1000.0,
        progress.stage.as_str(),
    );
}

#[allow(clippy::too_many_lines, reason = "a walkthrough reads top to bottom")]
fn main() {
    println!("== 1. A machine you already have: one command ==");
    let command = render_generic_linux_command(&GenericLinuxSpec {
        opensecond_version: Some("0.1.0-alpha.19".to_owned()),
        join_primary_code: None,
        installer_url: None,
    })
    .unwrap();
    println!("{command}\n");

    println!("== 2. A new cloud server: hardened cloud-init ==");
    let spec = ProvisionSpec {
        provider: ProviderKind::DigitalOcean,
        region: "sfo3".to_owned(),
        size: "s-2vcpu-4gb".to_owned(),
        hostname: "opensecond.example.com".to_owned(),
        ssh_public_keys: vec![KEY.to_owned()],
        join_primary_code: None,
        enable_encrypted_data_volume: true,
        enable_backups: true,
        opensecond_version: Some("0.1.0-alpha.19".to_owned()),
    };
    let yaml = render_cloud_init(&spec).unwrap();
    println!(
        "{} bytes of user data; the lines that are not embedded files:",
        yaml.len()
    );
    let mut in_block = false;
    for line in yaml.lines() {
        if line.starts_with("    content: |") {
            in_block = true;
            continue;
        }
        if in_block && (line.is_empty() || line.starts_with("      ")) {
            continue;
        }
        in_block = false;
        println!("  {line}");
    }

    println!("\n== 3. What DigitalOcean sells (through a mock transport) ==");
    let transport = MockTransport::new();
    transport
        .on(
            Method::Get,
            "/v2/regions",
            200,
            r#"{"regions":[{"slug":"nyc3","name":"New York 3","available":true},
                           {"slug":"sfo3","name":"San Francisco 3","available":true},
                           {"slug":"tor1","name":"Toronto 1","available":true}],"links":{}}"#,
        )
        .on(
            Method::Get,
            "/v2/sizes",
            200,
            r#"{"sizes":[{"slug":"s-1vcpu-1gb","memory":1024,"vcpus":1,"disk":25,"price_monthly":6.0,
                          "regions":["nyc3","sfo3","tor1"],"available":true,"description":"Basic"},
                         {"slug":"s-2vcpu-4gb","memory":4096,"vcpus":2,"disk":80,"price_monthly":24.0,
                          "regions":["nyc3","sfo3","tor1"],"available":true,"description":"Basic"}],"links":{}}"#,
        );
    let provider = DigitalOceanProvider::new(transport, ApiToken::new("dop_v1_example").unwrap())
        .with_base_url("http://127.0.0.1:4010")
        .unwrap();
    let catalog = block_on(provider.list_offers()).unwrap();
    for size in catalog.sizes_in("sfo3") {
        println!(
            "  {:<12} {} vCPU, {:>5} MiB, {:>3} GB  ${}.{:02}/month",
            size.id,
            size.vcpus,
            size.memory_mb,
            size.disk_gb,
            size.monthly_price_cents / 100,
            size.monthly_price_cents % 100
        );
    }
    let first = &provider.transport().requests()[0];
    println!("  first request: {first:?}");

    println!("\n== 4. A healthy run ==");
    let healthy = ProvisionOrchestrator::new(
        FakeProvider::new(ProviderKind::DigitalOcean),
        ScriptedProbe::new([
            Ok(ProbeStatus::Unreachable),
            Ok(ProbeStatus::Starting),
            Ok(ProbeStatus::Healthy),
        ]),
        FakeClock::new(),
    );
    let server = block_on(healthy.provision(&spec, print_progress)).unwrap();
    println!("  ready: server {} at {}", server.server_id, server.ipv4);

    println!("\n== 5. The server never turns healthy: roll back ==");
    let stuck = ProvisionOrchestrator::new(
        FakeProvider::new(ProviderKind::DigitalOcean),
        ScriptedProbe::new([Ok(ProbeStatus::Starting)]),
        FakeClock::new(),
    );
    let mut last = None;
    let failure = block_on(stuck.provision(&spec, |p| last = Some(p.clone()))).unwrap_err();
    print_progress(&last.unwrap());
    println!("  destroy calls: {:?}", stuck.provider().destroy_calls());
    println!("  error: {failure}");

    println!("\n== 6. Rollback cannot destroy the server: say which one is still billing ==");
    let unlucky = ProvisionOrchestrator::new(
        FakeProvider::new(ProviderKind::DigitalOcean).with_destroys([Err(ProviderError::Api {
            status: 503,
            code: Some("service_unavailable".to_owned()),
            message: "try again later".to_owned(),
        })]),
        ScriptedProbe::new([Ok(ProbeStatus::Failed {
            reason: "SHA-256 mismatch on the release download".to_owned(),
        })]),
        FakeClock::new(),
    );
    let failure = block_on(unlucky.provision(&spec, |p| {
        if !matches!(p.event, ProgressEvent::Entered) || p.stage.holds_server() {
            print_progress(p);
        }
    }))
    .unwrap_err();
    println!(
        "  leaked server: {:?}, needs the operator: {}",
        failure.rollback.leaked_server().map(ToString::to_string),
        failure.rollback.needs_operator()
    );

    println!("\n== 7. Zero-open-ports managed cloud VM profile ==");
    let vm_profile = CloudVmProfile::new(
        "cloud-vm-01",
        RelayUplinkConfig::new("wss://relay.example.com/v1/uplink"),
        ClaimBootstrap::stdin("claim-9f8e7d6c5b4a"),
        VolumeEncryption::KmsManaged {
            key_ref: "kms:region-a/key/01234567".to_owned(),
            require_boot_verification: true,
        },
    )
    .with_display_sidecar(DisplaySidecarConfig::loopback_tcp(8081));
    let vm_yaml = vm_profile.render_cloud_init().unwrap();
    let allow_count = vm_yaml
        .lines()
        .filter(|line| line.starts_with("  - [\"ufw\", \"allow\""))
        .count();
    println!(
        "  {} bytes of user data, {} ufw allow rules",
        vm_yaml.len(),
        allow_count
    );

    println!("\n== 8. Sleep and hibernation state machine trace ==");
    let mut vm = VmSleepMachine::running(VmSleepConfig::default(), Duration::ZERO).unwrap();
    for (label, event, at) in [
        ("start task", VmEvent::ActiveTaskStarted, 10),
        ("tick @2m", VmEvent::Tick, 120),
        ("tick @20m (guarded)", VmEvent::Tick, 1200),
        ("finish task", VmEvent::ActiveTaskFinished, 1200),
        ("tick @35m", VmEvent::Tick, 2100),
        ("hibernated", VmEvent::HibernationCompleted, 2105),
        ("knock-to-wake", VmEvent::KnockToWake, 2400),
        ("woke", VmEvent::WakeCompleted, 2401),
    ] {
        let transition = vm.handle(event, Duration::from_secs(at)).unwrap();
        println!(
            "  t={at:>4}s {:<20} {} -> {} ({} cmds)",
            label,
            transition.previous,
            transition.current,
            transition.commands.len()
        );
    }
}
