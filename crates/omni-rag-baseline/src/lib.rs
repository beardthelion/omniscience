//! Offline retrieval baseline and needle suite for the Omniscience benchmark.

pub mod anchors;
pub mod index;
pub mod suite;

pub use anchors::{Anchor, count_found_in_answer, found_in_answer, found_in_chunks};
pub use index::{Chunk, ChunkContext, ChunkedRagIndex, RetrievalResult};
pub use suite::{
    MAX_K, NeedleScenario, RetrievalEval, Suite, SuiteScale, evaluate_retrieval, synthetic_suite,
    synthetic_suite_with,
};

use serde::{Deserialize, Serialize};

/// One scenario's result in the benchmark table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NeedleBenchmarkRow {
    pub id: String,
    pub title: String,
    pub layers_required: String,
    pub rag_anchors_found: usize,
    pub rag_anchors_total: usize,
    pub rag_passed: bool,
    /// Smallest top-k at which BM25 retrieval covers every anchor, if it ever does within MAX_K.
    pub rag_k_needed: Option<usize>,
    pub rag_missing: Vec<String>,
    /// Filled only by `--live`.
    pub savant_anchors_found: usize,
    pub savant_anchors_total: usize,
    pub savant_passed: bool,
    pub savant_summary: String,
}
