//! Shared result types for the four layer packers.

use serde::{Deserialize, Serialize};

/// How much of a layer's candidate set made it into the bundle.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerCoverage {
    /// Token budget this layer was allowed (own share plus any carried-over spare).
    pub budget: usize,
    /// Tokens actually emitted for this layer, including its truncation marker.
    pub used: usize,
    /// Units (files, crates, commits, trace steps) included.
    pub included: usize,
    /// Units that were candidates.
    pub total: usize,
    /// What a unit is: "files", "crates", "commits" or "steps".
    pub unit: String,
    /// True when candidates were left out for lack of budget.
    pub truncated: bool,
}

/// One packed layer: the XML, its token count and what it covers.
#[derive(Debug, Clone, Default)]
pub struct LayerOutput {
    pub xml: String,
    pub tokens: usize,
    pub coverage: LayerCoverage,
    pub warnings: Vec<String>,
}

impl LayerOutput {
    /// A layer that carries only an explanatory comment.
    pub fn note(tag: &str, unit: &str, budget: usize, comment: &str) -> Self {
        let xml = format!(
            "<{tag}>\n<!-- {} -->\n</{tag}>\n",
            comment.replace("--", "- -")
        );
        let tokens = crate::tokens::count_tokens(&xml);
        Self {
            xml,
            tokens,
            coverage: LayerCoverage {
                budget,
                used: tokens,
                included: 0,
                total: 0,
                unit: unit.to_string(),
                truncated: false,
            },
            warnings: Vec::new(),
        }
    }
}
