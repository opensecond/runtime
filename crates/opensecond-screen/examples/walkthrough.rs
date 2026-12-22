//! Runnable walkthrough tracing `opensecond-screen` end to end without I/O.

use opensecond_screen::{
    AccessMode, DisplayEndpointConfig, ExpectedTokenScope, HeartbeatPayload, HmacSha256Auth,
    HumanId, IceCandidatePayload, Principal, QualityProfilePayload, ScreenCommand,
    ScreenSessionConfig, ScreenSessionMachine, SdpPayload, SessionId, SidecarBind, SignalEnvelope,
    SignalMessage, SigningKey, TokenId, TokenPolicy, TokenRegistry, ViewerId, ViewerLease,
    ViewerTokenClaims, ViewportResizePayload, VmId, reject_static_basic_auth,
};

type WalkResult<T> = Result<T, Box<dyn std::error::Error>>;

fn main() -> WalkResult<()> {
    let endpoint = demo_endpoint_policy()?;
    let (vm_id, session_id, owner, auth, policy, mut registry, agent_lease) = demo_tokens()?;
    demo_session_and_sleep(
        endpoint,
        vm_id,
        session_id,
        owner,
        &auth,
        policy,
        &mut registry,
        agent_lease,
    )
}

fn demo_endpoint_policy() -> WalkResult<DisplayEndpointConfig> {
    println!("=== 1. Display Endpoint Policy ===");
    let endpoint = DisplayEndpointConfig::unix_socket("/run/opensecond/cloud-01.sock")
        .with_dimensions(1440, 900)
        .with_max_fps(30);
    endpoint.validate()?;
    println!("Accepted bind: {}", endpoint.bind.as_bind_string());
    println!(
        "Rejected wildcard bind: {:?}",
        SidecarBind::parse_bind_string("0.0.0.0:8080")
    );
    println!(
        "Rejected static Basic auth: {:?}",
        reject_static_basic_auth("Basic dXNlcjpwYXNz")
    );
    Ok(endpoint)
}

type TokenSetup = (
    VmId,
    SessionId,
    HumanId,
    HmacSha256Auth,
    TokenPolicy,
    TokenRegistry,
    ViewerLease,
);

fn demo_tokens() -> WalkResult<TokenSetup> {
    println!("\n=== 2. Ephemeral Single-Use Viewer Tokens ===");
    let vm_id = VmId::new("vm-cloud-01")?;
    let session_id = SessionId::new("sess-walkthrough")?;
    let owner = HumanId::new("alice")?;
    let policy = TokenPolicy::default();
    let auth = HmacSha256Auth::new(SigningKey::new(*b"example-screen-signing-key-00001")?);
    let mut registry = TokenRegistry::new(policy)?;

    let agent_token = auth.issue(
        ViewerTokenClaims {
            token_id: TokenId::new("tok-agent-01")?,
            vm_id: vm_id.clone(),
            session_id: session_id.clone(),
            viewer_id: ViewerId::new("agent-tab")?,
            principal: Principal::agent("runner-bot")?,
            mode: AccessMode::Interactive,
            issued_at: 1_000,
            expires_at: 1_120,
        },
        &policy,
    )?;
    let scope = ExpectedTokenScope {
        vm_id: vm_id.clone(),
        session_id: session_id.clone(),
        required_mode: AccessMode::Interactive,
        expected_viewer_id: None,
    };
    let agent_lease = registry.redeem(&agent_token, &scope, &auth, 1_005)?;
    println!("Redeemed agent token MAC: {:?}", agent_token.mac);
    println!(
        "Replay rejected: {:?}",
        registry.redeem(&agent_token, &scope, &auth, 1_006)
    );
    registry.revoke(TokenId::new("tok-revoked-01")?, Some(1_120), 1_006)?;
    println!("Revocation count: {}", registry.revoked_count());
    Ok((
        vm_id,
        session_id,
        owner,
        auth,
        policy,
        registry,
        agent_lease,
    ))
}

#[expect(
    clippy::too_many_arguments,
    reason = "walkthrough passes explicit state without wrapper boilerplate"
)]
fn demo_session_and_sleep(
    endpoint: DisplayEndpointConfig,
    vm_id: VmId,
    session_id: SessionId,
    owner: HumanId,
    auth: &HmacSha256Auth,
    policy: TokenPolicy,
    registry: &mut TokenRegistry,
    agent_lease: ViewerLease,
) -> WalkResult<()> {
    println!("\n=== 3. Session Start, Signaling & Owner Preemption ===");
    let mut session = ScreenSessionMachine::new(ScreenSessionConfig::new(
        vm_id.clone(),
        session_id.clone(),
        owner.clone(),
        endpoint,
    ))?;
    let agent_id = ViewerId::new("agent-tab")?;
    for cmd in session.attach_viewer(agent_lease, 1_005)? {
        println!("  agent attach -> {cmd:?}");
    }
    for cmd in session.request_control(&agent_id, 1_006)? {
        println!("  agent control -> {cmd:?}");
    }
    send_sample_signals(&mut session, &session_id, &agent_id)?;

    let owner_token = auth.issue(
        ViewerTokenClaims {
            token_id: TokenId::new("tok-owner-01")?,
            vm_id: vm_id.clone(),
            session_id: session_id.clone(),
            viewer_id: ViewerId::new("owner-app")?,
            principal: Principal::Human(owner),
            mode: AccessMode::Interactive,
            issued_at: 1_010,
            expires_at: 1_120,
        },
        &policy,
    )?;
    let owner_lease = registry.redeem(
        &owner_token,
        &ExpectedTokenScope {
            vm_id,
            session_id,
            required_mode: AccessMode::Interactive,
            expected_viewer_id: None,
        },
        auth,
        1_010,
    )?;
    let owner_id = ViewerId::new("owner-app")?;
    for cmd in session.attach_viewer(owner_lease, 1_010)? {
        println!("  owner attach -> {cmd:?}");
    }
    for cmd in session.owner_take_control(&owner_id, 1_011)? {
        println!("  owner preempt -> {cmd:?}");
    }
    for cmd in session.release_control_back(&owner_id, 1_020)? {
        println!("  owner release back -> {cmd:?}");
    }

    println!("\n=== 4. Teardown & Idle-Display Sleep Handoff ===");
    for cmd in session.detach_viewer(&owner_id, 1_025)? {
        println!("  owner detach -> {cmd:?}");
    }
    for cmd in session.detach_viewer(&agent_id, 1_030)? {
        println!("  agent detach -> {cmd:?}");
        if matches!(cmd, ScreenCommand::ReportActiveViewers(0)) {
            println!("  -> idle countdown started (sleep display at t=1150, +120s)");
        }
    }
    println!("Final sidecar state: {:?}", session.sidecar_state());
    Ok(())
}

fn send_sample_signals(
    session: &mut ScreenSessionMachine,
    session_id: &SessionId,
    agent_id: &ViewerId,
) -> WalkResult<()> {
    let offer = SignalEnvelope {
        session_id: session_id.clone(),
        viewer_id: agent_id.clone(),
        seq: 1,
        sent_at: 1_007,
        message: SignalMessage::Offer(SdpPayload {
            sdp: "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\n".to_owned(),
        }),
    };
    offer.validate_sequence(None, None)?;
    session.record_signal(agent_id, &offer.message, 1_007)?;
    session.record_signal(
        agent_id,
        &SignalMessage::IceCandidate(IceCandidatePayload {
            candidate: "candidate:1 1 UDP 2122252543 127.0.0.1 5000 typ host".to_owned(),
            sdp_mid: Some("0".to_owned()),
            sdp_mline_index: Some(0),
        }),
        1_007,
    )?;
    session.record_signal(
        agent_id,
        &SignalMessage::ViewportResize(ViewportResizePayload {
            width: 1440,
            height: 900,
            scale_factor_pct: 100,
        }),
        1_008,
    )?;
    session.record_signal(
        agent_id,
        &SignalMessage::QualityProfile(QualityProfilePayload::balanced()),
        1_008,
    )?;
    session.record_signal(
        agent_id,
        &SignalMessage::Heartbeat(HeartbeatPayload {
            client_ts: 1_009,
            rtt_ms: Some(24),
        }),
        1_009,
    )?;
    println!("Validated offer, ICE, resize, quality profile, and heartbeat signals");
    Ok(())
}
