//! Scenario and boundary tests for `opensecond-supervise`.

use std::collections::{BTreeMap, BTreeSet};

use opensecond_supervise::{
    AgentId, AgentNode, BrakeDecision, BrakeThresholds, BudgetDimension, BudgetError, BudgetLimits,
    BudgetUsage, ContractError, DEFAULT_MAX_DEPTH, EscalationTrigger, FenceToken, HumanId, IdError,
    Principal, RoleTier, SuperviseError, SupervisionTree, Surface, TreeError, VisibilityOverride,
    VisibilityReason, WatchdogConfig, WatchdogFinding, WorkBudget, WorkContract, WorkId, WorkState,
    agent_surface, can_transition, check_transition, contract_surface, route_escalation,
    scan_subtrees,
};

#[expect(
    clippy::unwrap_used,
    reason = "integration test fixture helper only runs under cargo test"
)]
fn build_org() -> (
    Principal,
    AgentId,
    AgentId,
    AgentId,
    AgentId,
    SupervisionTree,
) {
    let human = Principal::human("owner").unwrap();
    let chief = AgentId::new("chief-ops").unwrap();
    let lead = AgentId::new("eng-lead").unwrap();
    let qa = AgentId::new("qa-bot").unwrap();
    let deep = AgentId::new("fixture-bot").unwrap();

    let mut tree = SupervisionTree::new();
    tree.add_agent(AgentNode::new(
        chief.clone(),
        human.clone(),
        RoleTier::Chief,
    ))
    .unwrap();
    tree.add_agent(AgentNode::new(
        lead.clone(),
        Principal::Agent(chief.clone()),
        RoleTier::Lead,
    ))
    .unwrap();
    tree.add_agent(AgentNode::new(
        qa.clone(),
        Principal::Agent(lead.clone()),
        RoleTier::Specialist,
    ))
    .unwrap();
    tree.add_agent(AgentNode::new(
        deep.clone(),
        Principal::Agent(qa.clone()),
        RoleTier::Specialist,
    ))
    .unwrap();
    (human, chief, lead, qa, deep, tree)
}

#[test]
fn ids_validate_alphabet_length_and_traversal() {
    assert_eq!(WorkId::new("").unwrap_err(), IdError::Empty);
    assert!(matches!(
        WorkId::new("-bad").unwrap_err(),
        IdError::LeadingCharacter { ch: '-' }
    ));
    assert_eq!(
        WorkId::new("work/../escape").unwrap_err(),
        IdError::TraversalForbidden
    );
    assert!(matches!(
        AgentId::new("bad space").unwrap_err(),
        IdError::InvalidCharacter { ch: ' ', .. }
    ));
    assert!(matches!(
        HumanId::new("a\nb").unwrap_err(),
        IdError::ControlCharacter { .. }
    ));
    assert!(matches!(
        WorkId::new("a".repeat(129)).unwrap_err(),
        IdError::TooLong {
            max: 128,
            found: 129
        }
    ));
    assert_eq!(
        WorkId::new("work:auth-fix/v1_2.3").unwrap().as_str(),
        "work:auth-fix/v1_2.3"
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "sequential lifecycle test walks every contract edge in order"
)]
fn contract_happy_path_and_fencing_checks() {
    let human = Principal::human("owner").unwrap();
    let lead = AgentId::new("eng-lead").unwrap();
    let other = AgentId::new("other-bot").unwrap();
    let child_id = WorkId::new("work:sub-1").unwrap();

    let mut c = WorkContract::new(
        WorkId::new("work:auth-fix").unwrap(),
        Principal::Agent(lead.clone()),
        human.clone(),
        1_000,
    );
    assert_eq!(c.current_fence, FenceToken::ZERO);
    assert!(!c.is_terminal());

    // Zero fence and illegal jumps from Pending.
    assert!(matches!(
        c.start_work(&lead, FenceToken::ZERO, 1_000),
        Err(ContractError::ZeroFence)
    ));
    assert!(matches!(
        c.acquire_lease(lead.clone(), 0, 1_000),
        Err(ContractError::InvalidLeaseTtl { ttl_secs: 0 })
    ));
    assert!(matches!(
        c.complete(&lead, FenceToken::ZERO, true, 1_000),
        Err(ContractError::ZeroFence)
    ));

    // Pending -> Leased (fence 1).
    let l1 = c.acquire_lease(lead.clone(), 30, 1_000).unwrap();
    assert_eq!(l1.fence, FenceToken::FIRST);
    assert_eq!(l1.expires_at, 1_030);

    // Concurrent acquire, wrong holder, clock regression, boundary expiry.
    assert!(matches!(
        c.acquire_lease(other.clone(), 30, 1_005),
        Err(ContractError::LeaseStillActive { .. })
    ));
    assert!(matches!(
        c.start_work(&other, l1.fence, 1_005),
        Err(ContractError::HolderMismatch { .. })
    ));
    assert!(matches!(
        c.start_work(&lead, l1.fence, 999),
        Err(ContractError::ClockRegression { .. })
    ));
    assert!(matches!(
        c.start_work(&lead, l1.fence, 1_030),
        Err(ContractError::LeaseExpired { .. })
    ));
    assert!(matches!(
        c.complete(&lead, l1.fence, true, 1_005),
        Err(ContractError::InvalidTransition {
            from: "leased",
            to: "done",
            ..
        })
    ));
    assert!(matches!(
        c.wait_for_children(&lead, l1.fence, BTreeSet::from([child_id.clone()]), 1_005),
        Err(ContractError::InvalidTransition {
            from: "leased",
            to: "waiting_child",
            ..
        })
    ));

    // Renew preserves fence, extends expires_at.
    let renewed = c.renew_lease(&lead, l1.fence, 40, 1_010).unwrap();
    assert_eq!(renewed.fence, l1.fence);
    assert_eq!(renewed.expires_at, 1_050);

    // Leased -> Working -> WaitingChild (rejects empty set).
    c.start_work(&lead, l1.fence, 1_012).unwrap();
    assert!(matches!(
        c.wait_for_children(&lead, l1.fence, BTreeSet::new(), 1_015),
        Err(ContractError::EmptyChildren)
    ));
    c.wait_for_children(&lead, l1.fence, BTreeSet::from([child_id]), 1_015)
        .unwrap();
    assert!(matches!(
        c.complete(&lead, l1.fence, true, 1_020),
        Err(ContractError::InvalidTransition {
            from: "waiting_child",
            to: "done",
            ..
        })
    ));
    assert!(matches!(
        c.resolve_escalation(1_021),
        Err(ContractError::InvalidTransition {
            from: "waiting_child",
            to: "pending",
            ..
        })
    ));

    // Resume -> Escalated -> Pending -> Leased (fence 2) -> Working -> Done.
    c.resume_from_children(1_025).unwrap();
    c.escalate_unleased(human.clone(), "needs decision", 1_026)
        .unwrap();
    assert!(matches!(
        c.resume_from_children(1_027),
        Err(ContractError::InvalidTransition {
            from: "escalated",
            to: "pending",
            ..
        })
    ));
    assert!(matches!(
        c.escalate_unleased(human, "duplicate", 1_027),
        Err(ContractError::InvalidTransition {
            from: "escalated",
            to: "escalated",
            ..
        })
    ));
    c.resolve_escalation(1_030).unwrap();
    let l2 = c.acquire_lease(lead.clone(), 60, 1_035).unwrap();
    assert_eq!(l2.fence, FenceToken::new(2));

    // Displaced fence 1 sees StaleFence.
    assert!(matches!(
        c.start_work(&lead, l1.fence, 1_036),
        Err(ContractError::StaleFence {
            presented,
            current,
            ..
        }) if presented == l1.fence && current == l2.fence
    ));

    c.start_work(&lead, l2.fence, 1_036).unwrap();
    c.complete(&lead, l2.fence, true, 1_050).unwrap();
    assert!(c.is_terminal());

    // Zombie fence 1 still sees StaleFence even after terminal completion.
    assert!(matches!(
        c.fail(&lead, l1.fence, "zombie", 1_051),
        Err(ContractError::StaleFence { .. })
    ));
    assert!(matches!(
        c.acquire_lease(lead, 30, 1_060),
        Err(ContractError::TerminalState { state: "done", .. })
    ));
}

#[test]
fn contract_illegal_transitions_reclaim_and_terminal_irreversibility() {
    let human = Principal::human("owner").unwrap();
    let worker = AgentId::new("worker-a").unwrap();
    let id = WorkId::new("work:reclaim").unwrap();

    let mut c = WorkContract::new(id.clone(), Principal::Agent(worker.clone()), human, 100);
    let l1 = c.acquire_lease(worker.clone(), 20, 100).unwrap();
    assert!(matches!(
        c.reclaim_expired(119),
        Err(ContractError::LeaseStillActive { .. })
    ));
    let expired_holder = c.reclaim_expired(120).unwrap();
    assert_eq!(expired_holder, worker);
    assert_eq!(c.state, WorkState::Pending);
    assert_eq!(c.current_fence, l1.fence);

    // Re-acquiring bumps fence to 2.
    let l2 = c.acquire_lease(worker.clone(), 20, 125).unwrap();
    assert_eq!(l2.fence, FenceToken::new(2));
    c.release_lease(&worker, l2.fence, 130).unwrap();
    c.cancel_unleased("aborted", 135).unwrap();

    let done = WorkState::Done {
        completed_at: 1,
        verified: true,
    };
    let failed = WorkState::Failed {
        failed_at: 1,
        reason: "err".to_owned(),
    };
    let canceled = WorkState::Canceled {
        canceled_at: 1,
        reason: "stop".to_owned(),
    };
    for terminal in [&done, &failed, &canceled] {
        assert!(!can_transition(terminal, &WorkState::Pending));
        assert!(matches!(
            check_transition(&id, terminal, &WorkState::Pending),
            Err(ContractError::TerminalState { .. })
        ));
    }

    // Serde roundtrip.
    let json = serde_json::to_string(&c).unwrap();
    let decoded: WorkContract = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, c);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises depth, cycle, reparent, remove, and serde checks together"
)]
fn supervision_tree_enforces_human_root_cycles_and_depth_limit() {
    assert_eq!(DEFAULT_MAX_DEPTH, 4);
    assert_eq!(
        SupervisionTree::with_max_depth(0).unwrap_err(),
        TreeError::InvalidMaxDepth
    );

    let (human, chief, lead, qa, deep, mut tree) = build_org();
    assert_eq!(tree.depth_of(&chief), Some(1));
    assert_eq!(tree.depth_of(&lead), Some(2));
    assert_eq!(tree.depth_of(&qa), Some(3));
    assert_eq!(tree.depth_of(&deep), Some(4));
    assert_eq!(
        tree.human_root(&deep).unwrap(),
        HumanId::new("owner").unwrap()
    );
    assert_eq!(tree.top_lead_for(&deep).unwrap(), chief);
    assert_eq!(tree.top_lead_for(&chief).unwrap(), chief);
    assert_eq!(
        tree.ancestors(&deep).unwrap(),
        vec![
            Principal::Agent(qa.clone()),
            Principal::Agent(lead.clone()),
            Principal::Agent(chief.clone()),
            human.clone(),
        ]
    );
    assert_eq!(tree.direct_reports_of(&human), vec![&chief]);
    assert_eq!(
        tree.subtree_agents(&lead).unwrap(),
        vec![deep.clone(), qa.clone()]
    );

    // Depth 5 rejected on add_agent.
    let fifth = AgentId::new("too-deep").unwrap();
    assert!(matches!(
        tree.add_agent(AgentNode::new(
            fifth,
            Principal::Agent(deep.clone()),
            RoleTier::Specialist
        )),
        Err(TreeError::MaxDepthExceeded {
            depth: 5,
            max_depth: 4,
            ..
        })
    ));

    // Self-report rejected.
    assert!(matches!(
        tree.reparent(&lead, Principal::Agent(lead.clone())),
        Err(TreeError::SelfReport { .. })
    ));

    // Cycle rejected on reparent (chief -> qa creates chief -> qa -> lead -> chief).
    assert!(matches!(
        tree.reparent(&chief, Principal::Agent(qa.clone())),
        Err(TreeError::CycleDetected { .. })
    ));

    // Reparenting a subtree that pushes a leaf past max_depth is rejected.
    let side = AgentId::new("side-lead").unwrap();
    let side_child = AgentId::new("side-bot").unwrap();
    tree.add_agent(AgentNode::new(side.clone(), human.clone(), RoleTier::Lead))
        .unwrap();
    tree.add_agent(AgentNode::new(
        side_child,
        Principal::Agent(side.clone()),
        RoleTier::Specialist,
    ))
    .unwrap();
    assert!(matches!(
        tree.reparent(&side, Principal::Agent(deep.clone())),
        Err(TreeError::MaxDepthExceeded {
            depth: 6,
            max_depth: 4,
            ..
        })
    ));

    // Removing agent with direct reports is rejected.
    assert!(matches!(
        tree.remove_agent(&lead),
        Err(TreeError::HasDirectReports { count: 1, .. })
    ));

    // 2-node and 3-node cycles rejected by from_nodes.
    let a = AgentId::new("a").unwrap();
    let b = AgentId::new("b").unwrap();
    let c = AgentId::new("c").unwrap();
    assert!(matches!(
        SupervisionTree::from_nodes(
            4,
            [
                AgentNode::new(a.clone(), Principal::Agent(b.clone()), RoleTier::Lead),
                AgentNode::new(b.clone(), Principal::Agent(a.clone()), RoleTier::Lead),
            ]
        ),
        Err(TreeError::CycleDetected { .. })
    ));
    assert!(matches!(
        SupervisionTree::from_nodes(
            4,
            [
                AgentNode::new(a.clone(), Principal::Agent(b.clone()), RoleTier::Lead),
                AgentNode::new(b, Principal::Agent(c.clone()), RoleTier::Lead),
                AgentNode::new(c, Principal::Agent(a), RoleTier::Lead),
            ]
        ),
        Err(TreeError::CycleDetected { .. })
    ));

    // Serde roundtrip preserves validity.
    let json = serde_json::to_string(&tree).unwrap();
    let decoded: SupervisionTree = serde_json::from_str(&json).unwrap();
    assert!(decoded.validate().is_ok());
    assert_eq!(decoded, tree);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "walks thresholds, slicing, settlement, and zero-limit edge cases in sequence"
)]
fn budget_slicing_settlement_and_exact_brakes() {
    assert!(matches!(
        BrakeThresholds::new(0, 100),
        Err(BudgetError::InvalidThresholds { .. })
    ));
    assert!(matches!(
        BrakeThresholds::new(90, 80),
        Err(BudgetError::InvalidThresholds { .. })
    ));
    assert!(matches!(
        BrakeThresholds::new(80, 101),
        Err(BudgetError::InvalidThresholds { .. })
    ));

    let limits = BudgetLimits {
        max_tokens: 1_000,
        max_cost_cents: 500,
        max_turns: 10,
        max_duration_secs: 100,
    };
    let thresholds = BrakeThresholds::default();
    let mut parent = WorkBudget::new(limits);

    // 79% stays Ok.
    let d79 = parent
        .record_usage(
            BudgetUsage {
                tokens: 790,
                cost_cents: 395,
                turns: 7,
                duration_secs: 79,
            },
            &thresholds,
        )
        .unwrap();
    assert!(d79.is_ok());

    // Exact 80% triggers SoftWarn.
    let d80 = parent
        .record_usage(
            BudgetUsage {
                tokens: 10,
                cost_cents: 0,
                turns: 0,
                duration_secs: 0,
            },
            &thresholds,
        )
        .unwrap();
    assert!(matches!(
        d80,
        BrakeDecision::SoftWarn {
            threshold_pct: 80,
            ..
        }
    ));

    // Child slice exceeding remaining fails atomically.
    let rem_before = parent.remaining();
    assert!(matches!(
        parent.slice_for_child(BudgetLimits {
            max_tokens: 201,
            max_cost_cents: 10,
            max_turns: 1,
            max_duration_secs: 10,
        }),
        Err(BudgetError::ExceedsParentRemaining {
            dimension: BudgetDimension::Tokens,
            requested: 201,
            remaining: 200,
        })
    ));
    assert_eq!(parent.remaining(), rem_before);

    // Valid slice reserves from remaining, and settling returns unused allowance.
    let mut child = parent
        .slice_for_child(BudgetLimits {
            max_tokens: 150,
            max_cost_cents: 50,
            max_turns: 2,
            max_duration_secs: 10,
        })
        .unwrap();
    assert_eq!(parent.remaining().max_tokens, 50);

    let child_brake = child
        .record_usage(
            BudgetUsage {
                tokens: 150,
                cost_cents: 20,
                turns: 2,
                duration_secs: 5,
            },
            &thresholds,
        )
        .unwrap();
    assert!(child_brake.is_hard_brake());

    parent.settle_child(&child).unwrap();
    assert_eq!(parent.remaining().max_tokens, 50);
    assert_eq!(parent.remaining().max_cost_cents, 85);
    assert_eq!(parent.remaining().max_turns, 1);

    // Zero limit allows zero usage and hard-brakes non-zero usage.
    let mut zero = WorkBudget::new(BudgetLimits::ZERO);
    assert!(zero.evaluate(&thresholds).unwrap().is_ok());
    assert!(
        zero.record_usage(
            BudgetUsage {
                tokens: 1,
                ..BudgetUsage::ZERO
            },
            &thresholds
        )
        .unwrap()
        .is_hard_brake()
    );
}

#[test]
fn escalation_router_wakes_direct_supervisor_first_and_human_on_safety_floor() {
    let (human, chief, lead, qa, deep, tree) = build_org();
    let mut child = WorkContract::new_child(
        WorkId::new("work:deep-qa").unwrap(),
        WorkId::new("work:release").unwrap(),
        Principal::Agent(deep.clone()),
        Principal::Agent(qa.clone()),
        100,
    );

    // Routine blockers and budget breaches wake direct supervisor (qa), never human.
    for trigger in [
        EscalationTrigger::Blocked {
            summary: "flaky test".to_owned(),
        },
        EscalationTrigger::BudgetSoftWarn {
            dimension: BudgetDimension::Tokens,
            used: 800,
            limit: 1_000,
        },
        EscalationTrigger::BudgetHardBrake {
            dimension: BudgetDimension::CostCents,
            used: 100,
            limit: 100,
        },
        EscalationTrigger::WatchdogStall {
            summary: "stalled 6m".to_owned(),
        },
    ] {
        let route = route_escalation(&tree, &child, trigger).unwrap();
        assert_eq!(route.hops, 1);
        assert!(!route.wakes_human);
        assert_eq!(route.target, Principal::Agent(qa.clone()));
        assert!(
            route.bypassed_leads.is_empty(),
            "unexpected bypassed leads: {:?}",
            route.bypassed_leads
        );
    }

    // Lead escalation moves 1 hop upward from qa -> lead.
    let l1 = child.acquire_lease(deep.clone(), 30, 100).unwrap();
    child
        .escalate(&deep, l1.fence, Principal::Agent(qa.clone()), "stuck", 105)
        .unwrap();
    let up = route_escalation(
        &tree,
        &child,
        EscalationTrigger::LeadEscalated {
            summary: "needs lead call".to_owned(),
        },
    )
    .unwrap();
    assert_eq!(up.hops, 1);
    assert!(!up.wakes_human);
    assert_eq!(up.target, Principal::Agent(lead.clone()));

    // Safety floor bypasses all intermediate leads straight to human root.
    let sf = route_escalation(
        &tree,
        &child,
        EscalationTrigger::SafetyFloor {
            policy_rule: "external_send".to_owned(),
        },
    )
    .unwrap();
    assert!(sf.wakes_human);
    assert_eq!(sf.target, human);
    assert_eq!(sf.hops, 4);
    assert_eq!(sf.bypassed_leads, vec![qa, lead, chief]);
    assert_eq!(sf.lineage.first(), Some(&Principal::Agent(deep)));
    assert_eq!(sf.lineage.last(), Some(&human));

    // Unknown supervisor returns TreeError::AgentNotFound.
    let missing_sup = WorkContract::new(
        WorkId::new("work:bad-sup").unwrap(),
        Principal::Agent(AgentId::new("ghost").unwrap()),
        Principal::Agent(AgentId::new("missing").unwrap()),
        100,
    );
    assert!(matches!(
        route_escalation(
            &tree,
            &missing_sup,
            EscalationTrigger::Blocked {
                summary: "x".to_owned()
            }
        ),
        Err(SuperviseError::Tree(TreeError::AgentNotFound { .. }))
    ));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "traces a subtree through healthy, expired, stalled, at-rest, and orphaned states"
)]
fn watchdog_detects_expired_leases_subtree_at_rest_stalls_and_orphans() {
    let (human, chief, lead, qa, _, mut tree) = build_org();
    let cfg = WatchdogConfig {
        waiting_child_grace_secs: 60,
        pending_stall_secs: 300,
    };

    let parent_id = WorkId::new("work:parent").unwrap();
    let c1_id = WorkId::new("work:child-1").unwrap();
    let c2_id = WorkId::new("work:child-2").unwrap();
    let orphan_id = WorkId::new("work:orphan").unwrap();
    let missing_child_id = WorkId::new("work:missing-child").unwrap();

    let mut parent = WorkContract::new(
        parent_id.clone(),
        Principal::Agent(lead.clone()),
        Principal::Agent(chief.clone()),
        100,
    );
    let lp = parent.acquire_lease(lead.clone(), 60, 100).unwrap();
    parent.start_work(&lead, lp.fence, 101).unwrap();
    parent
        .wait_for_children(
            &lead,
            lp.fence,
            BTreeSet::from([c1_id.clone(), c2_id.clone()]),
            102,
        )
        .unwrap();

    let mut c1 = WorkContract::new_child(
        c1_id.clone(),
        parent_id.clone(),
        Principal::Agent(qa.clone()),
        Principal::Agent(lead.clone()),
        102,
    );
    let lc1 = c1.acquire_lease(qa.clone(), 30, 102).unwrap();
    c1.start_work(&qa, lc1.fence, 105).unwrap();

    let c2 = WorkContract::new_child(
        c2_id.clone(),
        parent_id.clone(),
        Principal::Agent(qa.clone()),
        Principal::Agent(lead.clone()),
        102,
    );

    let mut contracts = BTreeMap::from([
        (parent_id.clone(), parent.clone()),
        (c1_id.clone(), c1.clone()),
        (c2_id.clone(), c2.clone()),
    ]);

    // Healthy at t=110.
    assert!(scan_subtrees(&tree, &contracts, &cfg, 110).is_healthy());

    // At t=150, c1's lease expired (expires_at=132 -> overdue=18) -> ExpiredLease + StalledSubtree.
    let rep_exp = scan_subtrees(&tree, &contracts, &cfg, 150);
    assert!(rep_exp.findings.iter().any(|f| matches!(
        f,
        WatchdogFinding::ExpiredLease { work_id, overdue_secs: 18, .. } if work_id == &c1_id
    )));
    assert!(rep_exp.findings.iter().any(|f| matches!(
        f,
        WatchdogFinding::StalledSubtree { parent_id: p, stalled_children, .. }
            if p == &parent_id && stalled_children == &vec![c1_id.clone()]
    )));

    // At t=410, pending c2 also stalls.
    let rep_pend = scan_subtrees(&tree, &contracts, &cfg, 410);
    assert!(rep_pend.findings.iter().any(|f| matches!(
        f,
        WatchdogFinding::StalledSubtree { stalled_children, .. }
            if stalled_children.contains(&c2_id)
    )));

    // Finish both children; before grace window nothing fires, after grace window SubtreeAtRest fires.
    let mut c1_done = c1.clone();
    c1_done.reclaim_expired(140).unwrap();
    let l1b = c1_done.acquire_lease(qa.clone(), 60, 140).unwrap();
    c1_done.start_work(&qa, l1b.fence, 141).unwrap();
    c1_done.complete(&qa, l1b.fence, true, 150).unwrap();

    let mut c2_done = c2;
    let l2 = c2_done.acquire_lease(qa.clone(), 60, 140).unwrap();
    c2_done.start_work(&qa, l2.fence, 141).unwrap();
    c2_done.complete(&qa, l2.fence, true, 160).unwrap();

    contracts.insert(c1_id.clone(), c1_done);
    contracts.insert(c2_id.clone(), c2_done);
    assert!(scan_subtrees(&tree, &contracts, &cfg, 219).is_healthy());
    let rep_rest = scan_subtrees(&tree, &contracts, &cfg, 220);
    assert!(rep_rest.findings.iter().any(|f| matches!(
        f,
        WatchdogFinding::SubtreeAtRest { parent_id: p, all_succeeded: true, .. } if p == &parent_id
    )));

    // Missing child reference + orphaned child + orphaned owner.
    let mut parent_missing = WorkContract::new(
        WorkId::new("work:parent-missing").unwrap(),
        Principal::Agent(lead.clone()),
        human.clone(),
        100,
    );
    let lpm = parent_missing.acquire_lease(lead.clone(), 30, 100).unwrap();
    parent_missing.start_work(&lead, lpm.fence, 101).unwrap();
    parent_missing
        .wait_for_children(
            &lead,
            lpm.fence,
            BTreeSet::from([missing_child_id.clone()]),
            102,
        )
        .unwrap();
    let orphan = WorkContract::new_child(
        orphan_id.clone(),
        WorkId::new("work:gone").unwrap(),
        Principal::Agent(AgentId::new("deleted-agent").unwrap()),
        human,
        100,
    );
    contracts.insert(parent_missing.id.clone(), parent_missing);
    contracts.insert(orphan_id.clone(), orphan);
    let _ = tree.remove_agent(&AgentId::new("fixture-bot").unwrap());

    let rep_anom = scan_subtrees(&tree, &contracts, &cfg, 220);
    assert!(rep_anom.findings.iter().any(|f| matches!(
        f,
        WatchdogFinding::MissingChildReference { missing_child, .. } if missing_child == &missing_child_id
    )));
    assert!(rep_anom.findings.iter().any(|f| matches!(
        f,
        WatchdogFinding::OrphanedChild { work_id, .. } if work_id == &orphan_id
    )));
    assert!(rep_anom.findings.iter().any(|f| matches!(
        f,
        WatchdogFinding::OrphanedOwner { work_id, .. } if work_id == &orphan_id
    )));
}

#[test]
fn visibility_policy_keeps_home_calm_and_bubbles_human_escalations() {
    let (human, chief, lead, qa, deep, mut tree) = build_org();
    assert_eq!(
        agent_surface(&tree, &chief, false).unwrap().surface,
        Surface::HomeDirect
    );
    assert_eq!(
        agent_surface(&tree, &lead, false).unwrap().surface,
        Surface::TeamDrawer
    );
    assert_eq!(
        agent_surface(&tree, &qa, false).unwrap().drawer_lead,
        Some(chief.clone())
    );

    // Pinned specialist rises to HomeDirect; Hidden direct report tucks into TeamDrawer.
    let pinned = AgentId::new("pinned-bot").unwrap();
    let hidden = AgentId::new("hidden-lead").unwrap();
    tree.add_agent(
        AgentNode::new(
            pinned.clone(),
            Principal::Agent(lead.clone()),
            RoleTier::Specialist,
        )
        .with_visibility(VisibilityOverride::Pinned),
    )
    .unwrap();
    tree.add_agent(
        AgentNode::new(hidden.clone(), human.clone(), RoleTier::Lead)
            .with_visibility(VisibilityOverride::Hidden),
    )
    .unwrap();
    assert_eq!(
        agent_surface(&tree, &pinned, false).unwrap().reason,
        VisibilityReason::PinnedOverride
    );
    assert_eq!(
        agent_surface(&tree, &hidden, false).unwrap().surface,
        Surface::TeamDrawer
    );

    // Human escalation ALWAYS surfaces in NeedsYou even for Hidden or depth-4 agents.
    let deep_esc = agent_surface(&tree, &deep, true).unwrap();
    assert_eq!(deep_esc.surface, Surface::NeedsYou);
    assert_eq!(deep_esc.reason, VisibilityReason::HumanEscalation);
    assert_eq!(deep_esc.drawer_lead, Some(chief.clone()));
    assert_eq!(
        agent_surface(&tree, &hidden, true).unwrap().surface,
        Surface::NeedsYou
    );

    // Delegated child escalated to Lead stays in TeamDrawer; escalated to Human rises to NeedsYou.
    let mut child = WorkContract::new_child(
        WorkId::new("work:child-vis").unwrap(),
        WorkId::new("work:parent-vis").unwrap(),
        Principal::Agent(qa.clone()),
        Principal::Agent(lead.clone()),
        10,
    );
    let l1 = child.acquire_lease(qa.clone(), 30, 10).unwrap();
    child
        .escalate(&qa, l1.fence, Principal::Agent(lead), "lead review", 12)
        .unwrap();
    assert_eq!(
        contract_surface(&tree, &child).unwrap().surface,
        Surface::TeamDrawer
    );

    child.resolve_escalation(15).unwrap();
    let l2 = child.acquire_lease(qa.clone(), 30, 15).unwrap();
    child
        .escalate(&qa, l2.fence, human.clone(), "safety floor", 18)
        .unwrap();
    let human_vis = contract_surface(&tree, &child).unwrap();
    assert_eq!(human_vis.surface, Surface::NeedsYou);
    assert_eq!(human_vis.drawer_lead, Some(chief));

    // Top-level contract involving human sits on HomeDirect.
    let direct = WorkContract::new(
        WorkId::new("work:top").unwrap(),
        Principal::Agent(qa),
        human,
        10,
    );
    assert_eq!(
        contract_surface(&tree, &direct).unwrap().surface,
        Surface::HomeDirect
    );
}
