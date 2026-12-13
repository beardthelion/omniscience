//! Token counting.
//!
//! Budgets are enforced with the o200k_base BPE vocabulary. SubQ has not published its
//! tokenizer, so the count is a proxy; `effective_ceiling` keeps a margin below the
//! requested limit to absorb the difference.

use std::sync::OnceLock;
use tiktoken_rs::CoreBPE;

pub const TOKENIZER_NAME: &str = "o200k_base";

/// Bundles are packed to this percentage of the requested token limit.
pub const SAFETY_MARGIN_PERCENT: usize = 95;

/// Smallest limit the packer accepts. Below this the wrapper tags alone do not fit.
pub const MIN_MAX_TOKENS: usize = 1_000;

fn bpe() -> &'static CoreBPE {
    static BPE: OnceLock<CoreBPE> = OnceLock::new();
    BPE.get_or_init(|| {
        tiktoken_rs::o200k_base().expect("o200k_base vocabulary is embedded in tiktoken-rs")
    })
}

/// Exact o200k_base token count of `text`.
pub fn count_tokens(text: &str) -> usize {
    bpe().encode_ordinary(text).len()
}

/// Cheap upper bound on the bytes one token can cover, used to reject candidates that cannot
/// fit before paying to tokenize them.
pub const MAX_BYTES_PER_TOKEN: usize = 12;

/// The ceiling bundles are packed to for a requested limit.
pub fn effective_ceiling(max_tokens: usize) -> usize {
    max_tokens / 100 * SAFETY_MARGIN_PERCENT + max_tokens % 100 * SAFETY_MARGIN_PERCENT / 100
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_with_a_real_bpe_not_a_byte_heuristic() {
        assert_eq!(count_tokens(""), 0);
        assert_eq!(count_tokens("hello world"), 2);
        // 40 spaces is one token in o200k, where a bytes/4 heuristic would say 10.
        assert!(count_tokens(&" ".repeat(40)) < 5);
        assert!(count_tokens("fn main() { let x = 1; }") > 5);
    }

    #[test]
    fn ceiling_leaves_a_margin() {
        assert_eq!(effective_ceiling(3_600_000), 3_420_000);
        assert_eq!(effective_ceiling(1_000), 950);
        assert!(effective_ceiling(MIN_MAX_TOKENS) < MIN_MAX_TOKENS);
    }
}
