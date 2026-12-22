//! Property-based invariants for `opensecond-screen`.

use opensecond_screen::{
    AccessMode, DisplayEndpointConfig, ExpectedTokenScope, HmacSha256Auth, HumanId,
    MAX_BITRATE_KBPS, MAX_DISPLAY_FPS, MAX_DISPLAY_HEIGHT, MAX_DISPLAY_WIDTH, MIN_BITRATE_KBPS,
    MIN_DISPLAY_FPS, MIN_DISPLAY_HEIGHT, MIN_DISPLAY_WIDTH, MIN_KEYFRAME_INTERVAL_SECS,
    MIN_SCALE_FACTOR_PCT, MIN_UNPRIVILEGED_PORT, Principal, QualityProfilePayload, ScreenCommand,
    ScreenSessionConfig, ScreenSessionMachine, SessionError, SessionId, SidecarBind, SidecarState,
    SignalMessage, SigningKey, TOKEN_MAC_LEN, TokenError, TokenId, TokenMac, TokenPolicy,
    TokenRegistry, VideoCodec, ViewerId, ViewerLease, ViewerTokenClaims, ViewportResizePayload,
    VmId,
};
use proptest::prelude::*;

fn arb_slug() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9_-]{0,12}"
}

#[derive(Debug, Clone, Copy)]
enum Action {
    Attach {
        slot: usize,
        is_owner: bool,
        interactive: bool,
        ttl: u64,
    },
    Detach {
        slot: usize,
    },
    RequestControl {
        slot: usize,
    },
    OwnerTakeControl {
        slot: usize,
    },
    ReleaseControl {
        slot: usize,
    },
    ReleaseControlBack {
        slot: usize,
    },
    ExpireLeases,
}

fn arb_action() -> impl Strategy<Value = Action> {
    prop_oneof![
        (0usize..5, any::<bool>(), any::<bool>(), 5u64..40).prop_map(
            |(slot, is_owner, interactive, ttl)| Action::Attach {
                slot,
                is_owner,
                interactive,
                ttl,
            }
        ),
        (0usize..5).prop_map(|slot| Action::Detach { slot }),
        (0usize..5).prop_map(|slot| Action::RequestControl { slot }),
        (0usize..5).prop_map(|slot| Action::OwnerTakeControl { slot }),
        (0usize..5).prop_map(|slot| Action::ReleaseControl { slot }),
        (0usize..5).prop_map(|slot| Action::ReleaseControlBack { slot }),
        Just(Action::ExpireLeases),
    ]
}

#[expect(clippy::expect_used, reason = "test invariant assertion helper")]
fn assert_session_invariants(session: &ScreenSessionMachine, max_viewers: usize) {
    let count = session.active_viewer_count();
    assert!(count <= max_viewers);
    match session.sidecar_state() {
        SidecarState::Running => assert!(count > 0),
        SidecarState::Stopped | SidecarState::Closed => assert_eq!(count, 0),
    }
    if let Some(ctrl_id) = session.active_controller() {
        let viewer = session
            .viewer(ctrl_id)
            .expect("controller must be attached");
        assert!(viewer.mode.allows_input());
    }
}

fn check_unsafe_endpoints(priv_port: u16, octet: u8, sock_name: &str) -> bool {
    let wild_v4 = SidecarBind::LoopbackTcp {
        host: "0.0.0.0".to_owned(),
        port: 8080,
    };
    let wild_v6 = SidecarBind::LoopbackTcp {
        host: "::".to_owned(),
        port: 8080,
    };
    let lan_ip = SidecarBind::LoopbackTcp {
        host: format!("192.168.1.{octet}"),
        port: 8080,
    };
    let traversal = format!("/run/opensecond/../{sock_name}.sock");
    let wrong_dir = format!("/tmp/{sock_name}.sock");

    SidecarBind::loopback_ipv4(priv_port).is_err()
        && wild_v4.validate().is_err()
        && wild_v6.validate().is_err()
        && lan_ip.validate().is_err()
        && SidecarBind::unix_socket(traversal).is_err()
        && SidecarBind::unix_socket(wrong_dir).is_err()
}

#[expect(clippy::unwrap_used, reason = "property test action driver")]
fn run_action(
    session: &mut ScreenSessionMachine,
    vm_id: &VmId,
    session_id: &SessionId,
    owner: &HumanId,
    action: Action,
    now: u64,
    next_tok: &mut u64,
) -> Result<Vec<ScreenCommand>, SessionError> {
    match action {
        Action::Attach {
            slot,
            is_owner,
            interactive,
            ttl,
        } => {
            *next_tok += 1;
            let viewer_id = ViewerId::new(format!("v{slot}")).unwrap();
            let principal = if is_owner {
                Principal::Human(owner.clone())
            } else {
                Principal::agent(format!("a{slot}")).unwrap()
            };
            let mode = if interactive {
                AccessMode::Interactive
            } else {
                AccessMode::ViewOnly
            };
            let lease = ViewerLease {
                token_id: TokenId::new(format!("t{next_tok}")).unwrap(),
                vm_id: vm_id.clone(),
                session_id: session_id.clone(),
                viewer_id,
                principal,
                mode,
                issued_at: now,
                redeemed_at: now,
                expires_at: now + ttl,
            };
            session.attach_viewer(lease, now)
        }
        Action::Detach { slot } => {
            let vid = ViewerId::new(format!("v{slot}")).unwrap();
            session.detach_viewer(&vid, now)
        }
        Action::RequestControl { slot } => {
            let vid = ViewerId::new(format!("v{slot}")).unwrap();
            let holder_is_owner = session
                .active_controller()
                .and_then(|id| session.viewer(id))
                .is_some_and(|v| v.is_owner(owner));
            let req_eligible_non_owner = session.viewer(&vid).is_some_and(|v| {
                !v.is_owner(owner) && v.mode.allows_input() && !v.is_lease_expired(now)
            });
            let res = session.request_control(&vid, now);
            if holder_is_owner && req_eligible_non_owner {
                assert!(matches!(res, Err(SessionError::ControlHeldByOwner { .. })));
            }
            res
        }
        Action::OwnerTakeControl { slot } => {
            let vid = ViewerId::new(format!("v{slot}")).unwrap();
            let eligible_owner = session.viewer(&vid).is_some_and(|v| {
                v.is_owner(owner) && v.mode.allows_input() && !v.is_lease_expired(now)
            });
            let res = session.owner_take_control(&vid, now);
            if eligible_owner {
                assert!(res.is_ok());
                assert_eq!(session.active_controller(), Some(&vid));
            }
            res
        }
        Action::ReleaseControl { slot } => {
            let vid = ViewerId::new(format!("v{slot}")).unwrap();
            session.release_control(&vid, now)
        }
        Action::ReleaseControlBack { slot } => {
            let vid = ViewerId::new(format!("v{slot}")).unwrap();
            session.release_control_back(&vid, now)
        }
        Action::ExpireLeases => session.expire_leases(now),
    }
}

proptest! {
    #[test]
    fn valid_endpoints_always_validate_and_round_trip(
        host_idx in 0usize..3,
        port in MIN_UNPRIVILEGED_PORT..=u16::MAX,
        sock_name in arb_slug(),
    ) {
        let host = ["127.0.0.1", "::1", "localhost"][host_idx];
        let bind = SidecarBind::LoopbackTcp { host: host.to_owned(), port };
        prop_assert!(bind.validate().is_ok());
        let formatted = bind.as_bind_string();
        prop_assert_eq!(SidecarBind::parse_bind_string(&formatted).unwrap(), bind);

        let unix = SidecarBind::unix_socket(format!("/run/opensecond/{sock_name}.sock")).unwrap();
        let ufmt = unix.as_bind_string();
        prop_assert_eq!(SidecarBind::parse_bind_string(&ufmt).unwrap(), unix);
    }

    #[test]
    fn unsafe_endpoints_always_fail(
        priv_port in 0u16..MIN_UNPRIVILEGED_PORT,
        octet in 1u8..254,
        sock_name in arb_slug(),
    ) {
        prop_assert!(check_unsafe_endpoints(priv_port, octet, &sock_name));
    }

    #[test]
    fn token_expiry_replay_and_single_bit_tamper_rejected(
        issued_at in 1_000u64..100_000,
        ttl in 1u64..300,
        bit_pos in 0usize..(TOKEN_MAC_LEN * 8),
        skew in 0u64..300,
    ) {
        let policy = TokenPolicy::default();
        let auth = HmacSha256Auth::new(SigningKey::new([0x5au8; 32]).unwrap());
        let vm_id = VmId::new("vm-prop").unwrap();
        let session_id = SessionId::new("sess-prop").unwrap();
        let claims = ViewerTokenClaims {
            token_id: TokenId::new("tok-prop").unwrap(),
            vm_id: vm_id.clone(),
            session_id: session_id.clone(),
            viewer_id: ViewerId::new("viewer-prop").unwrap(),
            principal: Principal::agent("agent-prop").unwrap(),
            mode: AccessMode::Interactive,
            issued_at,
            expires_at: issued_at + ttl,
        };
        let scope = ExpectedTokenScope {
            vm_id,
            session_id,
            required_mode: AccessMode::ViewOnly,
            expected_viewer_id: None,
        };
        let tok = auth.issue(claims, &policy).unwrap();

        let mut flipped = *tok.mac.as_bytes();
        flipped[bit_pos / 8] ^= 1u8 << (bit_pos % 8);
        let mut tampered = tok.clone();
        tampered.mac = TokenMac::from_bytes(flipped);
        let mut reg_tamper = TokenRegistry::new(policy).unwrap();
        let tamper_err = reg_tamper.redeem(&tampered, &scope, &auth, issued_at);
        prop_assert_eq!(tamper_err, Err(TokenError::InvalidSignature));

        let mut reg_early = TokenRegistry::new(policy).unwrap();
        let early_ok = matches!(
            reg_early.redeem(&tok, &scope, &auth, issued_at - 1),
            Err(TokenError::NotYetValid { .. })
        );
        prop_assert!(early_ok);

        let mut reg_late = TokenRegistry::new(policy).unwrap();
        let late_ok = matches!(
            reg_late.redeem(&tok, &scope, &auth, issued_at + ttl + skew),
            Err(TokenError::Expired { .. })
        );
        prop_assert!(late_ok);

        let mut reg = TokenRegistry::new(policy).unwrap();
        prop_assert!(reg.redeem(&tok, &scope, &auth, issued_at).is_ok());
        let replay_ok = matches!(
            reg.redeem(&tok, &scope, &auth, issued_at),
            Err(TokenError::Replayed { .. })
        );
        prop_assert!(replay_ok);
    }

    #[test]
    fn canonical_bytes_are_injective_for_distinct_ids(
        a in arb_slug(),
        b in arb_slug(),
        mode_a in any::<bool>(),
        mode_b in any::<bool>(),
    ) {
        prop_assume!(a != b || mode_a != mode_b);
        let c1 = ViewerTokenClaims {
            token_id: TokenId::new(&a).unwrap(),
            vm_id: VmId::new("vm-1").unwrap(),
            session_id: SessionId::new("sess-1").unwrap(),
            viewer_id: ViewerId::new("v-1").unwrap(),
            principal: Principal::agent("agent-1").unwrap(),
            mode: if mode_a { AccessMode::Interactive } else { AccessMode::ViewOnly },
            issued_at: 100,
            expires_at: 200,
        };
        let c2 = ViewerTokenClaims {
            token_id: TokenId::new(&b).unwrap(),
            vm_id: VmId::new("vm-1").unwrap(),
            session_id: SessionId::new("sess-1").unwrap(),
            viewer_id: ViewerId::new("v-1").unwrap(),
            principal: Principal::agent("agent-1").unwrap(),
            mode: if mode_b { AccessMode::Interactive } else { AccessMode::ViewOnly },
            issued_at: 100,
            expires_at: 200,
        };
        prop_assert_ne!(c1.canonical_bytes(), c2.canonical_bytes());
    }

    #[test]
    fn session_viewer_counts_sidecar_and_owner_preemption_hold(
        actions in prop::collection::vec(arb_action(), 1..40),
        max_viewers in 1usize..5,
    ) {
        let vm_id = VmId::new("vm-fsm").unwrap();
        let session_id = SessionId::new("sess-fsm").unwrap();
        let owner = HumanId::new("owner").unwrap();
        let mut session = ScreenSessionMachine::new(
            ScreenSessionConfig::new(
                vm_id.clone(),
                session_id.clone(),
                owner.clone(),
                DisplayEndpointConfig::loopback_tcp(8080),
            )
            .with_max_concurrent_viewers(max_viewers),
        )
        .unwrap();

        let mut now = 1_000u64;
        let mut next_tok = 0u64;
        for action in actions {
            now += 1;
            let prev_count = session.active_viewer_count();
            let cmds_res = run_action(&mut session, &vm_id, &session_id, &owner, action, now, &mut next_tok);
            let new_count = session.active_viewer_count();
            assert_session_invariants(&session, max_viewers);
            if let Ok(cmds) = cmds_res {
                let starts = cmds.iter().filter(|c| matches!(c, ScreenCommand::StartSidecar { .. })).count();
                let stops = cmds.iter().filter(|c| matches!(c, ScreenCommand::StopSidecar)).count();
                prop_assert_eq!(starts, usize::from(prev_count == 0 && new_count > 0));
                prop_assert_eq!(stops, usize::from(prev_count > 0 && new_count == 0));
                for cmd in cmds {
                    if let ScreenCommand::ReportActiveViewers(reported) = cmd {
                        prop_assert_eq!(reported, new_count);
                    }
                }
            }
        }
    }

    #[test]
    fn signaling_bounds_and_round_trip(
        width in MIN_DISPLAY_WIDTH..=MAX_DISPLAY_WIDTH,
        height in MIN_DISPLAY_HEIGHT..=MAX_DISPLAY_HEIGHT,
        scale in MIN_SCALE_FACTOR_PCT..=400u16,
        fps in MIN_DISPLAY_FPS..=MAX_DISPLAY_FPS,
        min_kbps in MIN_BITRATE_KBPS..=MAX_BITRATE_KBPS,
        extra_kbps in 0u32..=10_000,
    ) {
        let max_kbps = min_kbps.saturating_add(extra_kbps).min(MAX_BITRATE_KBPS);
        let resize = SignalMessage::ViewportResize(ViewportResizePayload {
            width,
            height,
            scale_factor_pct: scale,
        });
        prop_assert!(resize.validate().is_ok());
        let json = serde_json::to_string(&resize).unwrap();
        prop_assert_eq!(serde_json::from_str::<SignalMessage>(&json).unwrap(), resize);

        let profile = SignalMessage::QualityProfile(QualityProfilePayload {
            codec: VideoCodec::H264,
            max_fps: fps,
            min_bitrate_kbps: min_kbps,
            max_bitrate_kbps: max_kbps,
            keyframe_interval_secs: MIN_KEYFRAME_INTERVAL_SECS,
        });
        prop_assert!(profile.validate().is_ok());
        let pjson = serde_json::to_string(&profile).unwrap();
        prop_assert_eq!(serde_json::from_str::<SignalMessage>(&pjson).unwrap(), profile);

        let bad_resize = SignalMessage::ViewportResize(ViewportResizePayload {
            width: MIN_DISPLAY_WIDTH - 1,
            height,
            scale_factor_pct: scale,
        });
        prop_assert!(bad_resize.validate().is_err());
    }
}
