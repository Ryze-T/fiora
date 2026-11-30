//! Chain persistence (DESIGN.md §5) — chains are first-class ledger entities.
//!
//! A chain is only ever written by `fiora compose`: the composition session
//! proposes "A + B compose into impact", the verification session traces the
//! real code, and only a surviving composition becomes a `Chain` whose steps
//! reference the observations it was built from. There is no category-pairing
//! heuristic any more — two findings sharing a category group are not a chain
//! until something has actually traced the flow between them.

use fiora_core::{Chain, ChainPattern, ChainStep, Finding};

/// Composition patterns (kept as the ledger vocabulary; `compose` picks one
/// per confirmed composition).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositionKind {
    /// A's output feeds B's input.
    Dataflow,
    /// Low privilege -> high privilege.
    Privilege,
    /// Multiple small holes stack into a big capability.
    Stacking,
}

impl CompositionKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            CompositionKind::Dataflow => "dataflow",
            CompositionKind::Privilege => "privilege",
            CompositionKind::Stacking => "stacking",
        }
    }
}

/// Build the chain for one confirmed composition.
///
/// `steps` are the observation ids the composition was built from (in order),
/// `title`/`impact`/`severity` come from the verified finding. Steps whose
/// observation is not in the ledger are dropped: a chain must only reference
/// findings a reader can open.
pub fn chain_from_composition(
    finding: &Finding,
    pattern: CompositionKind,
    step_ids: &[String],
    known_ids: &std::collections::HashSet<String>,
) -> Option<Chain> {
    let steps: Vec<ChainStep> = step_ids
        .iter()
        .filter(|id| known_ids.contains(id.as_str()))
        .map(|id| ChainStep {
            finding_id: id.clone(),
            note: String::new(),
        })
        .collect();
    if steps.len() < 2 {
        return None;
    }
    let title = finding.title.clone();
    Some(Chain {
        id: fiora_core::id::chain_id(&format!(
            "{}|{}",
            title,
            steps
                .iter()
                .map(|s| s.finding_id.as_str())
                .collect::<Vec<_>>()
                .join(">")
        )),
        title,
        pattern: match pattern {
            CompositionKind::Dataflow => ChainPattern::Dataflow,
            CompositionKind::Privilege => ChainPattern::Privilege,
            CompositionKind::Stacking => ChainPattern::Stacking,
        },
        steps,
        impact: finding
            .impact
            .clone()
            .unwrap_or_else(|| finding.description.clone()),
        severity: finding.severity,
        broken_by: None,
    })
}

/// Persist chains and link findings (additive union).
pub fn persist_chains(ledger: &fiora_core::Ledger, chains: &[Chain]) -> std::io::Result<usize> {
    let mut n = 0;
    for chain in chains {
        ledger.upsert_chain(chain.clone())?;
        for step in &chain.steps {
            ledger.link_chain(&step.finding_id, &chain.id)?;
        }
        n += 1;
    }
    Ok(n)
}
