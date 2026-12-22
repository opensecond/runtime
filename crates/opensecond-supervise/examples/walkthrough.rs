//! End-to-end walkthrough of `opensecond-supervise`.
//!
//! Run with `cargo run -p opensecond-supervise --example walkthrough`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use opensecond_supervise::{
    AgentId, AgentNode, BrakeDecision, BrakeThresholds, BudgetDimension, BudgetLimits, BudgetUsage,
    EscalationTrigger, Principal, RoleTier, SupervisionTree, WatchdogConfig, WorkBudget,
    WorkContract, WorkId, agent_surface, contract_surface, route_escalation, scan_subtrees,
};

#[expect(
    clippy::too_many_lines,
    reason = "linear walkthrough keeps each printed step easy to read sequentially"
)]
fn main() -> Result<(), Box<dyn Error>> {
    println!("=== opensecond-supervise walkthrough ===");

    let human = Principal::human("owner")?;
    let lead = AgentId::new("eng-lead")?;
    let ci_fixer = AgentId::new("ci-fixer")?;
    let qa_bot = AgentId::new("qa-bot")?;

    let mut tree = SupervisionTree::new();
    tree.add_agent(AgentNode::new(lead.clone(), human.clone(), RoleTier::Lead))?;
    tree.add_agent(AgentNode::new(
        ci_fixer.clone(),
        Principal::Agent(lead.clone()),
        RoleTier::Specialist,
    ))?;
    tree.add_agent(AgentNode::new(
        qa_bot.clone(),
        Principal::Agent(lead.clone()),
        RoleTier::Specialist,
    ))?;

    println!("\n1. Calm-by-default visibility:");
    for agent in [&lead, &ci_fixer, &qa_bot] {
        let vis = agent_surface(&tree, agent, false)?;
        println!(
            "   {agent} -> surface={:?}, reason={:?}, drawer_lead={:?}",
            vis.surface, vis.reason, vis.drawer_lead
        );
    }

    let parent_id = WorkId::new("work:release")?;
    let child_ci_id = WorkId::new("work:ci-fix")?;
    let child_qa_id = WorkId::new("work:qa-check")?;

    let mut parent = WorkContract::new(
        parent_id.clone(),
        Principal::Agent(lead.clone()),
        human.clone(),
        1_000,
    );
    let p_lease = parent.acquire_lease(lead.clone(), 120, 1_000)?;
    parent.start_work(&lead, p_lease.fence, 1_002)?;
    parent.wait_for_children(
        &lead,
        p_lease.fence,
        BTreeSet::from([child_ci_id.clone(), child_qa_id.clone()]),
        1_005,
    )?;

    let mut parent_budget = WorkBudget::new(BudgetLimits {
        max_tokens: 10_000,
        max_cost_cents: 500,
        max_turns: 40,
        max_duration_secs: 1_200,
    });
    let mut ci_budget = parent_budget.slice_for_child(BudgetLimits {
        max_tokens: 4_000,
        max_cost_cents: 200,
        max_turns: 15,
        max_duration_secs: 600,
    })?;
    let mut qa_budget = parent_budget.slice_for_child(BudgetLimits {
        max_tokens: 4_000,
        max_cost_cents: 200,
        max_turns: 15,
        max_duration_secs: 600,
    })?;

    println!("\n2. Budget slicing & soft/hard brakes:");
    let thresholds = BrakeThresholds::default();
    let soft = ci_budget.record_usage(
        BudgetUsage {
            tokens: 3_200,
            cost_cents: 120,
            turns: 6,
            duration_secs: 120,
        },
        &thresholds,
    )?;
    println!("   ci-fix at 80% tokens -> {soft:?}");

    let hard = ci_budget.record_usage(
        BudgetUsage {
            tokens: 800,
            cost_cents: 40,
            turns: 2,
            duration_secs: 40,
        },
        &thresholds,
    )?;
    println!("   ci-fix at 100% tokens -> {hard:?}");
    assert!(matches!(soft, BrakeDecision::SoftWarn { .. }));
    assert!(matches!(hard, BrakeDecision::HardBrake { .. }));

    let mut ci = WorkContract::new_child(
        child_ci_id.clone(),
        parent_id.clone(),
        Principal::Agent(ci_fixer.clone()),
        Principal::Agent(lead.clone()),
        1_005,
    );
    let mut qa = WorkContract::new_child(
        child_qa_id.clone(),
        parent_id.clone(),
        Principal::Agent(qa_bot.clone()),
        Principal::Agent(lead.clone()),
        1_005,
    );

    let ci_l1 = ci.acquire_lease(ci_fixer.clone(), 60, 1_005)?;
    ci.start_work(&ci_fixer, ci_l1.fence, 1_006)?;

    println!("\n3. 1-hop escalation keeps human calm until safety floor:");
    let lead_route = route_escalation(
        &tree,
        &ci,
        EscalationTrigger::BudgetHardBrake {
            dimension: BudgetDimension::Tokens,
            used: 4_000,
            limit: 4_000,
        },
    )?;
    println!(
        "   budget brake -> target={}, wakes_human={}, hops={}",
        lead_route.target, lead_route.wakes_human, lead_route.hops
    );
    ci.escalate(
        &ci_fixer,
        ci_l1.fence,
        lead_route.target.clone(),
        "token slice exhausted",
        1_020,
    )?;
    println!(
        "   ci contract surface while escalated to lead -> {:?}",
        contract_surface(&tree, &ci)?.surface
    );

    let safety_route = route_escalation(
        &tree,
        &qa,
        EscalationTrigger::SafetyFloor {
            policy_rule: "external_comment".to_owned(),
        },
    )?;
    println!(
        "   safety floor -> target={}, wakes_human={}, bypassed_leads={:?}, lineage={:?}",
        safety_route.target,
        safety_route.wakes_human,
        safety_route.bypassed_leads,
        safety_route.lineage
    );

    println!("\n4. Expired lease watchdog, zombie fence rejection & subtree settlement:");
    let qa_l1 = qa.acquire_lease(qa_bot.clone(), 30, 1_010)?;
    qa.start_work(&qa_bot, qa_l1.fence, 1_012)?;
    ci.resolve_escalation(1_030)?;
    let ci_l2 = ci.acquire_lease(ci_fixer.clone(), 60, 1_030)?;
    ci.start_work(&ci_fixer, ci_l2.fence, 1_031)?;
    ci.complete(&ci_fixer, ci_l2.fence, true, 1_035)?;
    parent_budget.settle_child(&ci_budget)?;

    let mut contracts = BTreeMap::from([
        (parent_id.clone(), parent.clone()),
        (child_ci_id, ci),
        (child_qa_id.clone(), qa.clone()),
    ]);
    let cfg = WatchdogConfig::default();
    let report = scan_subtrees(&tree, &contracts, &cfg, 1_050);
    println!("   watchdog findings at t=1050: {:?}", report.findings);

    qa.reclaim_expired(1_050)?;
    let qa_l2 = qa.acquire_lease(qa_bot.clone(), 60, 1_050)?;
    let zombie = qa.complete(&qa_bot, qa_l1.fence, true, 1_051);
    println!("   zombie fence 1 rejected -> {zombie:?}");
    qa.start_work(&qa_bot, qa_l2.fence, 1_052)?;
    qa_budget.record_usage(
        BudgetUsage {
            tokens: 1_200,
            cost_cents: 60,
            turns: 4,
            duration_secs: 45,
        },
        &thresholds,
    )?;
    qa.complete(&qa_bot, qa_l2.fence, true, 1_060)?;
    parent_budget.settle_child(&qa_budget)?;
    contracts.insert(child_qa_id, qa);

    let rest = scan_subtrees(&tree, &contracts, &cfg, 1_125);
    println!("   watchdog subtree-at-rest at t=1125: {:?}", rest.findings);

    parent.resume_from_children(1_125)?;
    let p_l2 = parent.acquire_lease(lead.clone(), 60, 1_125)?;
    parent.start_work(&lead, p_l2.fence, 1_126)?;
    parent.complete(&lead, p_l2.fence, true, 1_130)?;
    println!(
        "   parent finished: state={}, remaining_tokens={}",
        parent.state.name(),
        parent_budget.remaining().max_tokens
    );

    println!("\nWalkthrough passed.");
    Ok(())
}
