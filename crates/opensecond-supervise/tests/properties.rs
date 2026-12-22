//! Property-based invariant checks for `opensecond-supervise`.

use std::collections::BTreeSet;

use opensecond_supervise::{
    AgentId, AgentNode, BrakeDecision, BrakeThresholds, BudgetLimits, BudgetUsage, ContractError,
    EscalationTrigger, FenceToken, Principal, RoleTier, SupervisionTree, Surface, WorkBudget,
    WorkContract, WorkId, contract_surface, route_escalation,
};
use proptest::prelude::*;

#[derive(Clone, Debug)]
enum Op {
    Acquire(u64),
    Renew(u64),
    Start,
    Release,
    Reclaim,
    Fail,
    Complete,
    Cancel,
}

fn arb_op() -> impl Strategy<Value = Op> {
    prop_oneof![
        (1_u64..120).prop_map(Op::Acquire),
        (1_u64..120).prop_map(Op::Renew),
        Just(Op::Start),
        Just(Op::Release),
        Just(Op::Reclaim),
        Just(Op::Fail),
        Just(Op::Complete),
        Just(Op::Cancel),
    ]
}

fn severity(decision: &BrakeDecision) -> u8 {
    match decision {
        BrakeDecision::Ok => 0,
        BrakeDecision::SoftWarn { .. } => 1,
        BrakeDecision::HardBrake { .. } => 2,
    }
}

proptest! {
    #[test]
    fn fsm_irreversibility_and_fence_monotonicity(ops in prop::collection::vec(arb_op(), 1..60)) {
        let agent = AgentId::new("worker").unwrap();
        let mut c = WorkContract::new(
            WorkId::new("work:prop").unwrap(),
            Principal::Agent(agent.clone()),
            Principal::human("owner").unwrap(),
            100,
        );
        let mut now = 100_u64;
        let mut max_fence = FenceToken::ZERO;
        let mut was_terminal = false;

        for op in ops {
            now = now.saturating_add(15);
            let prev_fence = c.current_fence;
            let current_fence = c.current_fence;

            match op {
                Op::Acquire(ttl) => { let _ = c.acquire_lease(agent.clone(), ttl, now); }
                Op::Renew(ttl) => { let _ = c.renew_lease(&agent, current_fence, ttl, now); }
                Op::Start => { let _ = c.start_work(&agent, current_fence, now); }
                Op::Release => { let _ = c.release_lease(&agent, current_fence, now); }
                Op::Reclaim => { let _ = c.reclaim_expired(now); }
                Op::Fail => { let _ = c.fail(&agent, current_fence, "err", now); }
                Op::Complete => { let _ = c.complete(&agent, current_fence, true, now); }
                Op::Cancel => { let _ = c.cancel(&agent, current_fence, "stop", now); }
            }

            prop_assert!(c.current_fence >= prev_fence);
            if c.current_fence > max_fence {
                max_fence = c.current_fence;
            }
            if was_terminal {
                prop_assert!(c.is_terminal());
            }
            if c.is_terminal() {
                was_terminal = true;
            }
            if !max_fence.is_zero() {
                let stale = FenceToken::new(max_fence.get() - 1);
                let is_stale = matches!(
                    c.start_work(&agent, stale, now),
                    Err(ContractError::StaleFence { .. })
                );
                prop_assert!(is_stale);
            }
        }
    }

    #[test]
    fn tree_stays_acyclic_bounded_and_human_rooted(
        steps in prop::collection::vec((0_usize..10, 0_usize..10), 1..40),
        max_depth in 1_usize..=6,
    ) {
        let human = Principal::human("owner").unwrap();
        let mut tree = SupervisionTree::with_max_depth(max_depth).unwrap();
        let ids: Vec<AgentId> = (0..10)
            .map(|i| AgentId::new(format!("agent-{i}")).unwrap())
            .collect();

        for (child_idx, parent_idx) in steps {
            let child = ids[child_idx].clone();
            let supervisor = if parent_idx == 0 {
                human.clone()
            } else {
                Principal::Agent(ids[parent_idx - 1].clone())
            };
            if tree.get(&child).is_none() {
                let _ = tree.add_agent(AgentNode::new(child, supervisor, RoleTier::Specialist));
            } else {
                let _ = tree.reparent(&child, supervisor);
            }
            prop_assert!(tree.validate().is_ok());
        }

        for id in &ids {
            if tree.get(id).is_some() {
                let chain = tree.ancestors(id).unwrap();
                prop_assert!(chain.len() <= max_depth);
                prop_assert!(chain.last().is_some_and(Principal::is_human));
                let uniq: BTreeSet<_> = chain.iter().collect();
                prop_assert_eq!(uniq.len(), chain.len());
            }
        }
    }

    #[test]
    fn budget_conservation_holds_across_slices_and_settlements(
        max_tokens in 100_u64..10_000,
        requests in prop::collection::vec((0_u64..4_000, 0_u64..4_000), 1..20),
    ) {
        let mut parent = WorkBudget::new(BudgetLimits {
            max_tokens,
            max_cost_cents: max_tokens,
            max_turns: max_tokens,
            max_duration_secs: max_tokens,
        });
        let thresholds = BrakeThresholds::default();

        for (slice_tokens, spent_raw) in requests {
            let pre_rem = parent.remaining().max_tokens;
            let req = BudgetLimits {
                max_tokens: slice_tokens,
                max_cost_cents: 0,
                max_turns: 0,
                max_duration_secs: 0,
            };
            if let Ok(mut child) = parent.slice_for_child(req) {
                prop_assert!(slice_tokens <= pre_rem);
                let used = spent_raw.min(slice_tokens);
                let _ = child.record_usage(
                    BudgetUsage { tokens: used, ..BudgetUsage::ZERO },
                    &thresholds,
                );
                parent.settle_child(&child).unwrap();
                let committed = parent
                    .total_spent()
                    .tokens
                    .saturating_add(parent.reserved_for_children.max_tokens);
                prop_assert!(committed <= max_tokens);
            } else {
                prop_assert!(slice_tokens > pre_rem);
                prop_assert_eq!(parent.remaining().max_tokens, pre_rem);
            }
        }
    }

    #[test]
    fn brake_severity_is_monotonic_in_usage(
        limit in 1_u64..50_000,
        u1 in 0_u64..60_000,
        delta in 0_u64..60_000,
        soft in 1_u8..=100,
        hard_extra in 0_u8..=100,
    ) {
        let hard = soft.saturating_add(hard_extra).min(100);
        let thresholds = BrakeThresholds::new(soft, hard).unwrap();
        let u2 = u1.saturating_add(delta);

        let mut b1 = WorkBudget::new(BudgetLimits {
            max_tokens: limit,
            ..BudgetLimits::ZERO
        });
        let mut b2 = WorkBudget::new(BudgetLimits {
            max_tokens: limit,
            ..BudgetLimits::ZERO
        });
        let d1 = b1
            .record_usage(BudgetUsage { tokens: u1, ..BudgetUsage::ZERO }, &thresholds)
            .unwrap();
        let d2 = b2
            .record_usage(BudgetUsage { tokens: u2, ..BudgetUsage::ZERO }, &thresholds)
            .unwrap();
        prop_assert!(severity(&d1) <= severity(&d2));
    }

    #[test]
    fn escalation_and_visibility_keep_specialists_calm(summary in "[a-z][a-z ]{0,29}") {
        let human = Principal::human("owner").unwrap();
        let lead = AgentId::new("lead").unwrap();
        let spec = AgentId::new("spec").unwrap();
        let mut tree = SupervisionTree::new();
        tree.add_agent(AgentNode::new(lead.clone(), human.clone(), RoleTier::Lead))
            .unwrap();
        tree.add_agent(AgentNode::new(
            spec.clone(),
            Principal::Agent(lead.clone()),
            RoleTier::Specialist,
        ))
        .unwrap();

        let mut child = WorkContract::new_child(
            WorkId::new("work:child").unwrap(),
            WorkId::new("work:parent").unwrap(),
            Principal::Agent(spec.clone()),
            Principal::Agent(lead.clone()),
            10,
        );

        let blocked = route_escalation(&tree, &child, EscalationTrigger::Blocked { summary: summary.clone() }).unwrap();
        prop_assert!(!blocked.wakes_human);
        prop_assert_eq!(blocked.target, Principal::Agent(lead.clone()));

        let sf = route_escalation(&tree, &child, EscalationTrigger::SafetyFloor { policy_rule: summary.clone() }).unwrap();
        prop_assert!(sf.wakes_human);
        prop_assert_eq!(sf.target, human.clone());

        prop_assert_eq!(contract_surface(&tree, &child).unwrap().surface, Surface::TeamDrawer);
        let l1 = child.acquire_lease(spec.clone(), 30, 10).unwrap();
        child.escalate(&spec, l1.fence, Principal::Agent(lead), summary.clone(), 12).unwrap();
        prop_assert_eq!(contract_surface(&tree, &child).unwrap().surface, Surface::TeamDrawer);

        child.resolve_escalation(14).unwrap();
        let l2 = child.acquire_lease(spec.clone(), 30, 14).unwrap();
        child.escalate(&spec, l2.fence, human, summary, 16).unwrap();
        prop_assert_eq!(contract_surface(&tree, &child).unwrap().surface, Surface::NeedsYou);
    }
}
