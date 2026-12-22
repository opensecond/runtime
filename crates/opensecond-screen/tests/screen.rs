//! Scenario-based integration tests for `opensecond-screen`.

use opensecond_screen::{
    AccessMode, ControlNoticeKind, ControlRevokeReason, DisplayEndpointConfig, EndpointError,
    ExpectedTokenScope, HeartbeatPayload, HmacSha256Auth, HumanId, IceCandidatePayload,
    KeyRingVerifier, Principal, QualityProfilePayload, ScreenCommand, ScreenSessionConfig,
    ScreenSessionMachine, SdpPayload, SessionError, SessionId, SidecarAuthMode, SidecarBind,
    SidecarState, SignalEnvelope, SignalError, SignalMessage, SigningKey, TokenError, TokenId,
    TokenPolicy, TokenRegistry, VideoCodec, ViewerId, ViewerLease, ViewerTokenClaims,
    ViewportResizePayload, VmId, reject_static_basic_auth,
};

struct TestFixture {
    vm_id: VmId,
    session_id: SessionId,
    owner: HumanId,
    auth: HmacSha256Auth,
    policy: TokenPolicy,
    registry: TokenRegistry,
}

impl TestFixture {
    #[expect(clippy::unwrap_used, reason = "test fixture setup")]
    fn new(seed: u8, vm: &str, sess: &str, owner: &str) -> Self {
        let policy = TokenPolicy::default();
        let key = SigningKey::new([seed; 32]).unwrap();
        Self {
            vm_id: VmId::new(vm).unwrap(),
            session_id: SessionId::new(sess).unwrap(),
            owner: HumanId::new(owner).unwrap(),
            auth: HmacSha256Auth::new(key),
            policy,
            registry: TokenRegistry::new(policy).unwrap(),
        }
    }

    #[expect(clippy::unwrap_used, reason = "test fixture helper")]
    fn mint_and_redeem(
        &mut self,
        token_id: &str,
        viewer_id: &str,
        principal: Principal,
        mode: AccessMode,
        window: (u64, u64),
        redeem_at: u64,
    ) -> ViewerLease {
        let tok = self
            .auth
            .issue(
                ViewerTokenClaims {
                    token_id: TokenId::new(token_id).unwrap(),
                    vm_id: self.vm_id.clone(),
                    session_id: self.session_id.clone(),
                    viewer_id: ViewerId::new(viewer_id).unwrap(),
                    principal,
                    mode,
                    issued_at: window.0,
                    expires_at: window.1,
                },
                &self.policy,
            )
            .unwrap();
        self.registry
            .redeem(
                &tok,
                &ExpectedTokenScope {
                    vm_id: self.vm_id.clone(),
                    session_id: self.session_id.clone(),
                    required_mode: mode,
                    expected_viewer_id: Some(ViewerId::new(viewer_id).unwrap()),
                },
                &self.auth,
                redeem_at,
            )
            .unwrap()
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single readable end-to-end scenario trace"
)]
fn end_to_end_live_screen_owner_preemption_and_release_back() {
    let endpoint = DisplayEndpointConfig::unix_socket("/run/opensecond/cloud-vm-01.sock")
        .with_dimensions(1920, 1080)
        .with_max_fps(30);
    endpoint.validate().unwrap();

    let mut fx = TestFixture::new(0x11, "vm-cloud-01", "sess-live-01", "alice");
    let agent = Principal::agent("runner-bot").unwrap();
    let observer = Principal::human("bob").unwrap();

    let mut session = ScreenSessionMachine::new(
        ScreenSessionConfig::new(
            fx.vm_id.clone(),
            fx.session_id.clone(),
            fx.owner.clone(),
            endpoint.clone(),
        )
        .with_max_concurrent_viewers(3),
    )
    .unwrap();
    assert_eq!(session.sidecar_state(), SidecarState::Stopped);
    assert!(session.is_display_idle());

    // 1. Agent attaches (Interactive) -> sidecar starts, count = 1.
    let agent_lease = fx.mint_and_redeem(
        "tok-agent",
        "agent-view",
        agent.clone(),
        AccessMode::Interactive,
        (1_000, 1_180),
        1_001,
    );
    let cmds = session.attach_viewer(agent_lease, 1_001).unwrap();
    assert_eq!(
        cmds,
        vec![
            ScreenCommand::StartSidecar { endpoint },
            ScreenCommand::ReportActiveViewers(1),
        ]
    );
    assert_eq!(
        cmds[0].to_control_notice().unwrap().kind,
        ControlNoticeKind::SidecarStarting
    );

    // 2. Observer attaches (ViewOnly) -> count = 2.
    let obs_lease = fx.mint_and_redeem(
        "tok-obs",
        "obs-view",
        observer,
        AccessMode::ViewOnly,
        (1_002, 1_180),
        1_002,
    );
    assert_eq!(
        session.attach_viewer(obs_lease, 1_002).unwrap(),
        vec![ScreenCommand::ReportActiveViewers(2)]
    );

    // 3. Agent takes control and negotiates WebRTC + viewport resize.
    let agent_id = ViewerId::new("agent-view").unwrap();
    let obs_id = ViewerId::new("obs-view").unwrap();
    let grant_cmds = session.request_control(&agent_id, 1_003).unwrap();
    assert_eq!(
        grant_cmds[0].to_control_notice().unwrap().kind,
        ControlNoticeKind::ControlGranted
    );
    assert_signaling_and_mode_enforcement(&mut session, &agent_id, &obs_id);

    // 4. Owner attaches, immediately preempts, then releases control back.
    let owner_id = ViewerId::new("owner-mobile").unwrap();
    let owner_lease = fx.mint_and_redeem(
        "tok-owner",
        "owner-mobile",
        Principal::Human(fx.owner.clone()),
        AccessMode::Interactive,
        (1_010, 1_180),
        1_010,
    );
    assert_eq!(
        session.attach_viewer(owner_lease, 1_010).unwrap(),
        vec![ScreenCommand::ReportActiveViewers(3)]
    );
    let preempt_cmds = session.owner_take_control(&owner_id, 1_011).unwrap();
    assert_eq!(
        preempt_cmds[0].to_control_notice().unwrap().kind,
        ControlNoticeKind::OwnerPreempted
    );
    assert_eq!(session.active_controller(), Some(&owner_id));

    let release_cmds = session.release_control_back(&owner_id, 1_020).unwrap();
    assert_eq!(
        release_cmds,
        vec![
            ScreenCommand::RevokeInputControl {
                viewer_id: owner_id.clone(),
                principal: Principal::Human(fx.owner),
                reason: ControlRevokeReason::Released,
            },
            ScreenCommand::GrantInputControl {
                viewer_id: agent_id.clone(),
                principal: agent,
            },
        ]
    );
    assert_eq!(session.active_controller(), Some(&agent_id));

    // 5. All viewers detach -> ReportActiveViewers(0) + StopSidecar.
    assert_eq!(
        session.detach_viewer(&owner_id, 1_030).unwrap(),
        vec![ScreenCommand::ReportActiveViewers(2)]
    );
    assert_eq!(
        session.detach_viewer(&obs_id, 1_031).unwrap(),
        vec![ScreenCommand::ReportActiveViewers(1)]
    );
    let final_cmds = session.detach_viewer(&agent_id, 1_032).unwrap();
    assert_eq!(
        final_cmds[0].to_control_notice().unwrap().kind,
        ControlNoticeKind::ControlRevoked
    );
    assert_eq!(final_cmds[1], ScreenCommand::ReportActiveViewers(0));
    assert_eq!(final_cmds[2], ScreenCommand::StopSidecar);
    assert_eq!(session.sidecar_state(), SidecarState::Stopped);
}

#[expect(clippy::unwrap_used, reason = "test assertion helper")]
fn assert_signaling_and_mode_enforcement(
    session: &mut ScreenSessionMachine,
    agent_id: &ViewerId,
    obs_id: &ViewerId,
) {
    let offer = SignalMessage::Offer(SdpPayload {
        sdp: "v=0\r\no=- 100 1 IN IP4 127.0.0.1\r\n".to_owned(),
    });
    let ice = SignalMessage::IceCandidate(IceCandidatePayload {
        candidate: "candidate:1 1 UDP 2122252543 127.0.0.1 40000 typ host".to_owned(),
        sdp_mid: Some("0".to_owned()),
        sdp_mline_index: Some(0),
    });
    let resize = SignalMessage::ViewportResize(ViewportResizePayload {
        width: 1600,
        height: 900,
        scale_factor_pct: 100,
    });
    session.record_signal(agent_id, &offer, 1_004).unwrap();
    session.record_signal(agent_id, &ice, 1_004).unwrap();
    session.record_signal(agent_id, &resize, 1_005).unwrap();
    assert!(matches!(
        session.record_signal(obs_id, &resize, 1_005),
        Err(SessionError::Signal(SignalError::ModeForbidden { .. }))
    ));
}

#[test]
fn security_rejection_matrix() {
    assert!(SidecarBind::parse_bind_string("0.0.0.0:8080").is_err());
    assert!(SidecarBind::parse_bind_string("[::]:8080").is_err());
    assert!(SidecarBind::parse_bind_string("10.0.0.5:8080").is_err());
    assert!(matches!(
        SidecarBind::loopback_ipv4(443),
        Err(EndpointError::PrivilegedPort { .. })
    ));
    assert!(SidecarBind::unix_socket("/run/opensecond/../secret.sock").is_err());
    assert_eq!(
        DisplayEndpointConfig::loopback_tcp(8080)
            .with_auth_mode(SidecarAuthMode::StaticBasicAuth)
            .validate(),
        Err(EndpointError::StaticBasicAuthForbidden)
    );
    assert_eq!(
        reject_static_basic_auth("Basic dXNlcjpwYXNz"),
        Err(EndpointError::StaticBasicAuthForbidden)
    );

    let mut fx = TestFixture::new(0x22, "vm-1", "sess-1", "owner");
    let tok = fx
        .auth
        .issue(
            ViewerTokenClaims {
                token_id: TokenId::new("tok-sec").unwrap(),
                vm_id: fx.vm_id.clone(),
                session_id: fx.session_id.clone(),
                viewer_id: ViewerId::new("v1").unwrap(),
                principal: Principal::agent("bot").unwrap(),
                mode: AccessMode::ViewOnly,
                issued_at: 500,
                expires_at: 560,
            },
            &fx.policy,
        )
        .unwrap();

    assert!(matches!(
        fx.registry.redeem(
            &tok,
            &ExpectedTokenScope {
                vm_id: VmId::new("vm-2").unwrap(),
                session_id: fx.session_id.clone(),
                required_mode: AccessMode::ViewOnly,
                expected_viewer_id: None,
            },
            &fx.auth,
            510,
        ),
        Err(TokenError::ScopeMismatch { field: "vm_id", .. })
    ));
    assert!(matches!(
        fx.registry.redeem(
            &tok,
            &ExpectedTokenScope {
                vm_id: fx.vm_id.clone(),
                session_id: fx.session_id.clone(),
                required_mode: AccessMode::Interactive,
                expected_viewer_id: None,
            },
            &fx.auth,
            510,
        ),
        Err(TokenError::ScopeMismatch { field: "mode", .. })
    ));
    let scope = ExpectedTokenScope {
        vm_id: fx.vm_id.clone(),
        session_id: fx.session_id.clone(),
        required_mode: AccessMode::ViewOnly,
        expected_viewer_id: None,
    };
    fx.registry.redeem(&tok, &scope, &fx.auth, 510).unwrap();
    assert!(matches!(
        fx.registry.redeem(&tok, &scope, &fx.auth, 511),
        Err(TokenError::Replayed { .. })
    ));

    let oversized_sdp = SdpPayload {
        sdp: format!("v=0\r\n{}", "a".repeat(70_000)),
    };
    assert!(matches!(
        oversized_sdp.validate(),
        Err(SignalError::PayloadTooLarge { kind: "sdp", .. })
    ));
    let crlf_ice = IceCandidatePayload {
        candidate: "candidate:1 1 UDP 1 127.0.0.1 9 typ host\r\na=evil".to_owned(),
        sdp_mid: None,
        sdp_mline_index: None,
    };
    assert!(matches!(
        crlf_ice.validate(),
        Err(SignalError::ControlCharacterForbidden { field: "candidate" })
    ));
    assert!(SignalEnvelope::validate_encoded_size(80_000).is_err());
}

/// Minimal stand-in mirroring `VmSleepMachine`'s 2-minute display-sleep countdown.
struct IdleDisplayTracker {
    idle_since: Option<u64>,
    display_asleep: bool,
}

impl IdleDisplayTracker {
    fn on_command(&mut self, cmd: &ScreenCommand, now: u64) {
        if let ScreenCommand::ReportActiveViewers(count) = cmd {
            if *count == 0 {
                self.idle_since = Some(now);
            } else {
                self.idle_since = None;
                self.display_asleep = false;
            }
        }
    }

    fn tick(&mut self, now: u64) {
        if let Some(since) = self.idle_since
            && now.saturating_sub(since) >= 120
        {
            self.display_asleep = true;
        }
    }
}

#[test]
fn keyring_rotation_and_two_minute_display_sleep_bridge() {
    let k_old = HmacSha256Auth::new(SigningKey::new([0x31u8; 32]).unwrap());
    let k_new = HmacSha256Auth::new(SigningKey::new([0x32u8; 32]).unwrap());
    let verifier = KeyRingVerifier::new(vec![k_old.clone(), k_new]).unwrap();
    let policy = TokenPolicy::default();
    let mut reg = TokenRegistry::new(policy).unwrap();

    let vm = VmId::new("vm-sleep").unwrap();
    let sess = SessionId::new("sess-sleep").unwrap();
    let owner = HumanId::new("owner").unwrap();
    let tok = k_old
        .issue(
            ViewerTokenClaims {
                token_id: TokenId::new("tok-old").unwrap(),
                vm_id: vm.clone(),
                session_id: sess.clone(),
                viewer_id: ViewerId::new("owner-tab").unwrap(),
                principal: Principal::Human(owner.clone()),
                mode: AccessMode::Interactive,
                issued_at: 2_000,
                expires_at: 2_120,
            },
            &policy,
        )
        .unwrap();
    let lease = reg
        .redeem(
            &tok,
            &ExpectedTokenScope {
                vm_id: vm.clone(),
                session_id: sess.clone(),
                required_mode: AccessMode::ViewOnly,
                expected_viewer_id: None,
            },
            &verifier,
            2_001,
        )
        .unwrap();

    let mut session = ScreenSessionMachine::new(ScreenSessionConfig::new(
        vm,
        sess,
        owner,
        DisplayEndpointConfig::loopback_tcp(8090),
    ))
    .unwrap();
    let mut tracker = IdleDisplayTracker {
        idle_since: Some(2_000),
        display_asleep: false,
    };

    for cmd in session.attach_viewer(lease, 2_001).unwrap() {
        tracker.on_command(&cmd, 2_001);
    }
    let owner_tab = ViewerId::new("owner-tab").unwrap();
    session
        .record_signal(
            &owner_tab,
            &SignalMessage::QualityProfile(QualityProfilePayload {
                codec: VideoCodec::H264,
                max_fps: 30,
                min_bitrate_kbps: 500,
                max_bitrate_kbps: 4_000,
                keyframe_interval_secs: 2,
            }),
            2_002,
        )
        .unwrap();
    session
        .record_signal(
            &owner_tab,
            &SignalMessage::Heartbeat(HeartbeatPayload {
                client_ts: 2_003,
                rtt_ms: Some(18),
            }),
            2_003,
        )
        .unwrap();

    for cmd in session.detach_viewer(&owner_tab, 2_010).unwrap() {
        tracker.on_command(&cmd, 2_010);
    }
    tracker.tick(2_129);
    assert!(!tracker.display_asleep);
    tracker.tick(2_130);
    assert!(tracker.display_asleep);
}
