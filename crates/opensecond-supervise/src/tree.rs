//! Cycle-free, depth-bounded `reports_to` supervision tree rooted at human principals.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::TreeError;
use crate::types::{AgentId, HumanId, Principal, RoleTier, VisibilityOverride};

/// Default maximum agent depth beneath a human root (`human = 0`, direct report = `1`).
pub const DEFAULT_MAX_DEPTH: usize = 4;

/// A single agent entry in a [`SupervisionTree`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentNode {
    /// Unique identifier for this agent.
    pub id: AgentId,
    /// Direct supervisor (human root or another registered agent).
    pub reports_to: Principal,
    /// Organizational tier.
    pub role_tier: RoleTier,
    /// Optional visibility override for calm-by-default UI placement.
    pub visibility_override: VisibilityOverride,
}

impl AgentNode {
    /// Constructs a new [`AgentNode`] with [`VisibilityOverride::Auto`].
    pub const fn new(id: AgentId, reports_to: Principal, role_tier: RoleTier) -> Self {
        Self {
            id,
            reports_to,
            role_tier,
            visibility_override: VisibilityOverride::Auto,
        }
    }

    /// Sets an explicit [`VisibilityOverride`] on this node.
    #[must_use]
    pub const fn with_visibility(mut self, visibility_override: VisibilityOverride) -> Self {
        self.visibility_override = visibility_override;
        self
    }
}

/// Cycle-free, bounded-depth supervision hierarchy where every branch terminates at a human root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupervisionTree {
    max_depth: usize,
    nodes: BTreeMap<AgentId, AgentNode>,
}

impl Default for SupervisionTree {
    fn default() -> Self {
        Self::new()
    }
}

impl SupervisionTree {
    /// Creates an empty tree using [`DEFAULT_MAX_DEPTH`].
    pub const fn new() -> Self {
        Self {
            max_depth: DEFAULT_MAX_DEPTH,
            nodes: BTreeMap::new(),
        }
    }

    /// Creates an empty tree with an explicit `max_depth >= 1`.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError::InvalidMaxDepth`] if `max_depth == 0`.
    pub const fn with_max_depth(max_depth: usize) -> Result<Self, TreeError> {
        if max_depth == 0 {
            return Err(TreeError::InvalidMaxDepth);
        }
        Ok(Self {
            max_depth,
            nodes: BTreeMap::new(),
        })
    }

    /// Builds and validates a tree from an arbitrary iterator of [`AgentNode`]s.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError`] on invalid `max_depth`, duplicate agents, self-reports, unknown
    /// supervisors, cycles, or depth overflow.
    pub fn from_nodes(
        max_depth: usize,
        nodes: impl IntoIterator<Item = AgentNode>,
    ) -> Result<Self, TreeError> {
        let mut tree = Self::with_max_depth(max_depth)?;
        for node in nodes {
            if tree.nodes.contains_key(&node.id) {
                return Err(TreeError::DuplicateAgent { agent: node.id });
            }
            tree.nodes.insert(node.id.clone(), node);
        }
        tree.validate()?;
        Ok(tree)
    }

    /// Returns the configured maximum agent depth.
    pub const fn max_depth(&self) -> usize {
        self.max_depth
    }

    /// Returns the number of registered agents.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` when no agents are registered.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Looks up a registered [`AgentNode`].
    pub fn get(&self, agent: &AgentId) -> Option<&AgentNode> {
        self.nodes.get(agent)
    }

    /// Returns the direct supervisor of `agent`, if registered.
    pub fn supervisor_of(&self, agent: &AgentId) -> Option<&Principal> {
        self.nodes.get(agent).map(|node| &node.reports_to)
    }

    /// Adds a new agent whose supervisor is either a human or an already-registered agent.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError`] on duplicate ID, self-report, unknown supervisor, or depth overflow.
    pub fn add_agent(&mut self, node: AgentNode) -> Result<(), TreeError> {
        if self.nodes.contains_key(&node.id) {
            return Err(TreeError::DuplicateAgent { agent: node.id });
        }
        let depth = self.validate_parent_edge(&node.id, &node.reports_to)?;
        if depth > self.max_depth {
            return Err(TreeError::MaxDepthExceeded {
                agent: node.id,
                depth,
                max_depth: self.max_depth,
            });
        }
        self.nodes.insert(node.id.clone(), node);
        Ok(())
    }

    /// Moves `agent` under `new_supervisor`, rejecting cycles and subtree depth overflow.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError`] if `agent` is missing, `new_supervisor` is invalid or unknown, a
    /// cycle would be introduced, or any descendant of `agent` would exceed `max_depth`.
    pub fn reparent(
        &mut self,
        agent: &AgentId,
        new_supervisor: Principal,
    ) -> Result<(), TreeError> {
        if !self.nodes.contains_key(agent) {
            return Err(TreeError::AgentNotFound {
                agent: agent.clone(),
            });
        }
        let new_depth = self.validate_parent_edge(agent, &new_supervisor)?;
        if let Principal::Agent(sup) = &new_supervisor {
            self.check_reparent_cycle(agent, sup)?;
        }
        let max_offset = self.max_descendant_offset(agent);
        let deepest = new_depth.saturating_add(max_offset);
        if deepest > self.max_depth {
            return Err(TreeError::MaxDepthExceeded {
                agent: agent.clone(),
                depth: deepest,
                max_depth: self.max_depth,
            });
        }
        if let Some(node) = self.nodes.get_mut(agent) {
            node.reports_to = new_supervisor;
        }
        Ok(())
    }

    /// Removes a leaf agent with no direct reports.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError::AgentNotFound`] if missing, or [`TreeError::HasDirectReports`] if
    /// another agent still reports to it.
    pub fn remove_agent(&mut self, agent: &AgentId) -> Result<AgentNode, TreeError> {
        if !self.nodes.contains_key(agent) {
            return Err(TreeError::AgentNotFound {
                agent: agent.clone(),
            });
        }
        let report_count = self
            .direct_reports_of(&Principal::Agent(agent.clone()))
            .len();
        if report_count > 0 {
            return Err(TreeError::HasDirectReports {
                agent: agent.clone(),
                count: report_count,
            });
        }
        self.nodes
            .remove(agent)
            .ok_or_else(|| TreeError::AgentNotFound {
                agent: agent.clone(),
            })
    }

    /// Returns the agent's depth (`1` for a direct report to a human root).
    pub fn depth_of(&self, agent: &AgentId) -> Option<usize> {
        self.ancestors(agent).ok().map(|chain| chain.len())
    }

    /// Resolves the ordered ancestor chain from `agent`'s direct supervisor to its human root.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError`] if `agent` is missing, an ancestor is missing, or a cycle exists.
    pub fn ancestors(&self, agent: &AgentId) -> Result<Vec<Principal>, TreeError> {
        let mut current = self
            .nodes
            .get(agent)
            .ok_or_else(|| TreeError::AgentNotFound {
                agent: agent.clone(),
            })?;
        let mut visited = BTreeSet::new();
        visited.insert(current.id.clone());
        let mut order = vec![current.id.clone()];
        let mut chain = Vec::new();
        loop {
            chain.push(current.reports_to.clone());
            match &current.reports_to {
                Principal::Human(_) => return Ok(chain),
                Principal::Agent(sup_id) => {
                    if !visited.insert(sup_id.clone()) {
                        order.push(sup_id.clone());
                        return Err(TreeError::CycleDetected {
                            agent: agent.clone(),
                            chain: order,
                        });
                    }
                    order.push(sup_id.clone());
                    current =
                        self.nodes
                            .get(sup_id)
                            .ok_or_else(|| TreeError::UnknownSupervisor {
                                agent: current.id.clone(),
                                supervisor: sup_id.clone(),
                            })?;
                }
            }
        }
    }

    /// Returns the human root governing `agent`'s branch.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError`] if ancestor resolution fails.
    pub fn human_root(&self, agent: &AgentId) -> Result<HumanId, TreeError> {
        let chain = self.ancestors(agent)?;
        if let Some(Principal::Human(human)) = chain.last() {
            return Ok(human.clone());
        }
        Err(TreeError::AgentNotFound {
            agent: agent.clone(),
        })
    }

    /// Returns the depth-1 lead agent directly under the human root for `agent`'s branch.
    ///
    /// For a direct report (`depth == 1`), returns `agent` itself.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError`] if ancestor resolution fails.
    pub fn top_lead_for(&self, agent: &AgentId) -> Result<AgentId, TreeError> {
        let chain = self.ancestors(agent)?;
        if chain.len() == 1 {
            return Ok(agent.clone());
        }
        let idx = chain.len().saturating_sub(2);
        match chain.get(idx) {
            Some(Principal::Agent(lead)) => Ok(lead.clone()),
            _ => Ok(agent.clone()),
        }
    }

    /// Returns all agents reporting directly to `supervisor`, in deterministic sorted order.
    pub fn direct_reports_of(&self, supervisor: &Principal) -> Vec<&AgentId> {
        self.nodes
            .values()
            .filter(|node| &node.reports_to == supervisor)
            .map(|node| &node.id)
            .collect()
    }

    /// Returns all descendant agents beneath `root` in breadth-first deterministic order.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError::AgentNotFound`] if `root` is not in the tree.
    pub fn subtree_agents(&self, root: &AgentId) -> Result<Vec<AgentId>, TreeError> {
        if !self.nodes.contains_key(root) {
            return Err(TreeError::AgentNotFound {
                agent: root.clone(),
            });
        }
        let mut out = Vec::new();
        let mut frontier = vec![root.clone()];
        let mut seen = BTreeSet::new();
        seen.insert(root.clone());
        while let Some(current) = frontier.pop() {
            let parent = Principal::Agent(current);
            for child in self.direct_reports_of(&parent) {
                if seen.insert(child.clone()) {
                    out.push(child.clone());
                    frontier.push(child.clone());
                }
            }
        }
        out.sort();
        Ok(out)
    }

    /// Validates that the entire tree is acyclic, every supervisor exists, and every depth is
    /// within `1..=max_depth` ending at a human root.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError`] on the first invariant violation found.
    pub fn validate(&self) -> Result<(), TreeError> {
        if self.max_depth == 0 {
            return Err(TreeError::InvalidMaxDepth);
        }
        for (id, node) in &self.nodes {
            if id != &node.id {
                return Err(TreeError::DuplicateAgent { agent: id.clone() });
            }
            if node.reports_to.as_agent() == Some(id) {
                return Err(TreeError::SelfReport { agent: id.clone() });
            }
            let chain = self.ancestors(id)?;
            if chain.len() > self.max_depth {
                return Err(TreeError::MaxDepthExceeded {
                    agent: id.clone(),
                    depth: chain.len(),
                    max_depth: self.max_depth,
                });
            }
        }
        Ok(())
    }

    fn validate_parent_edge(
        &self,
        agent: &AgentId,
        supervisor: &Principal,
    ) -> Result<usize, TreeError> {
        match supervisor {
            Principal::Human(_) => Ok(1),
            Principal::Agent(sup_id) => {
                if sup_id == agent {
                    return Err(TreeError::SelfReport {
                        agent: agent.clone(),
                    });
                }
                if !self.nodes.contains_key(sup_id) {
                    return Err(TreeError::UnknownSupervisor {
                        agent: agent.clone(),
                        supervisor: sup_id.clone(),
                    });
                }
                let sup_depth = self.ancestors(sup_id)?.len();
                Ok(sup_depth.saturating_add(1))
            }
        }
    }

    fn check_reparent_cycle(&self, agent: &AgentId, new_sup: &AgentId) -> Result<(), TreeError> {
        let mut cursor = new_sup.clone();
        let mut chain = vec![agent.clone()];
        loop {
            chain.push(cursor.clone());
            if &cursor == agent {
                return Err(TreeError::CycleDetected {
                    agent: agent.clone(),
                    chain,
                });
            }
            match self.nodes.get(&cursor).map(|node| &node.reports_to) {
                Some(Principal::Agent(next)) => cursor = next.clone(),
                _ => return Ok(()),
            }
        }
    }

    fn max_descendant_offset(&self, root: &AgentId) -> usize {
        let mut max_offset = 0;
        let mut stack = vec![(root.clone(), 0_usize)];
        let mut seen = BTreeSet::new();
        seen.insert(root.clone());
        while let Some((current, offset)) = stack.pop() {
            if offset > max_offset {
                max_offset = offset;
            }
            let parent = Principal::Agent(current);
            for child in self.direct_reports_of(&parent) {
                if seen.insert(child.clone()) {
                    stack.push((child.clone(), offset.saturating_add(1)));
                }
            }
        }
        max_offset
    }
}
