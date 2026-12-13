//! The needle benchmark: BM25 retrieval over the synthetic suite, optionally against SubQ.

use anyhow::Result;
use omni_packer::count_tokens;
use omni_rag_baseline::{
    ChunkedRagIndex, NeedleBenchmarkRow, Suite, SuiteScale, count_found_in_answer,
    evaluate_retrieval, synthetic_suite, synthetic_suite_with,
};
use omni_subq::{SubqConfig, stream_forensic_query};

pub const TOP_K: usize = 5;
pub const CHUNK_CHARS: usize = 2048;

pub struct BenchMeta {
    pub payload_bytes: usize,
    pub payload_tokens: usize,
    pub chunks: usize,
}

pub struct BenchReport {
    pub meta: BenchMeta,
    pub rows: Vec<NeedleBenchmarkRow>,
}

fn run_rag(suite: &Suite) -> (ChunkedRagIndex, Vec<NeedleBenchmarkRow>) {
    let index = ChunkedRagIndex::build(&suite.payload, CHUNK_CHARS);
    let rows = suite
        .scenarios
        .iter()
        .map(|s| {
            let eval = evaluate_retrieval(&index, s, TOP_K);
            NeedleBenchmarkRow {
                id: s.id.to_string(),
                title: s.title.to_string(),
                layers_required: s.layers_required.to_string(),
                rag_anchors_found: eval.found_count(),
                rag_anchors_total: s.anchors.len(),
                rag_passed: eval.passed(),
                rag_k_needed: eval.k_needed,
                rag_missing: eval.missing(),
                savant_anchors_found: 0,
                savant_anchors_total: s.anchors.len(),
                savant_passed: false,
                savant_summary: String::new(),
            }
        })
        .collect();
    (index, rows)
}

fn meta(suite: &Suite, index: &ChunkedRagIndex) -> BenchMeta {
    BenchMeta {
        payload_bytes: suite.payload.len(),
        payload_tokens: count_tokens(&suite.payload),
        chunks: index.chunks.len(),
    }
}

/// The retrieval half of the benchmark. Needs no network and no key.
pub fn run_offline(scale: SuiteScale) -> BenchReport {
    let suite = synthetic_suite_with(scale);
    let (index, rows) = run_rag(&suite);
    BenchReport {
        meta: meta(&suite, &index),
        rows,
    }
}

pub async fn run_benchmark(live: bool) -> Result<BenchReport> {
    if !live {
        return Ok(run_offline(SuiteScale::default()));
    }
    let cfg = SubqConfig::from_env()?;
    let suite = synthetic_suite();
    let (index, mut rows) = run_rag(&suite);
    for (row, s) in rows.iter_mut().zip(&suite.scenarios) {
        let (answer, _) = stream_forensic_query(&cfg, &suite.payload, s.query, false).await?;
        row.savant_anchors_found = count_found_in_answer(&s.anchors, &answer);
        row.savant_passed = row.savant_anchors_found == s.anchors.len();
        row.savant_summary = answer;
    }
    Ok(BenchReport {
        meta: meta(&suite, &index),
        rows,
    })
}

pub fn render_report(report: &BenchReport, live: bool) -> String {
    let mut out = String::new();
    out.push_str(
        "==================== OMNISCIENCE NEEDLE BENCHMARK (synthetic) ====================\n",
    );
    out.push_str(&format!(
        "Bundle: {:.1} MB, {} tokens (o200k), {} chunks. Baseline: BM25, top-{TOP_K} chunks of ~{CHUNK_CHARS} chars.\n\n",
        report.meta.payload_bytes as f64 / 1_048_576.0,
        report.meta.payload_tokens,
        report.meta.chunks
    ));
    out.push_str(&format!(
        "{:<30} | {:<16} | {:<11} | {:<18}\n",
        "Scenario",
        format!("BM25 top-{TOP_K}"),
        "k for all",
        "Savant 1.4"
    ));
    out.push_str(&format!("{}\n", "-".repeat(84)));
    for r in &report.rows {
        let rag = format!(
            "{}/{} {}",
            r.rag_anchors_found,
            r.rag_anchors_total,
            if r.rag_passed { "PASS" } else { "FAIL" }
        );
        let k = r
            .rag_k_needed
            .map(|k| k.to_string())
            .unwrap_or_else(|| format!(">{}", omni_rag_baseline::MAX_K));
        let sav = if live {
            format!(
                "{}/{} {}",
                r.savant_anchors_found,
                r.savant_anchors_total,
                if r.savant_passed { "PASS" } else { "FAIL" }
            )
        } else {
            "not run".to_string()
        };
        out.push_str(&format!(
            "{:<30} | {:<16} | {:<11} | {:<18}\n",
            r.title, rag, k, sav
        ));
    }
    let failing: Vec<&NeedleBenchmarkRow> = report.rows.iter().filter(|r| !r.rag_passed).collect();
    if !failing.is_empty() {
        out.push_str(&format!("\nMissing from BM25 top-{TOP_K}:\n"));
        for r in failing {
            out.push_str(&format!("  {}: {}\n", r.title, r.rag_missing.join(", ")));
        }
    }
    let passed = report.rows.iter().filter(|r| r.rag_passed).count();
    out.push_str(&format!(
        "\nBM25 top-{TOP_K} covered every anchor in {passed} of {} scenarios.\n",
        report.rows.len()
    ));
    out.push_str("\nNotes:\n");
    out.push_str("  - Synthetic: five planted facts in generated filler with look-alike distractors. The queries and the\n    planted text share an author, which favours lexical retrieval.\n");
    out.push_str("  - The baseline is lexical only: no embeddings, no reranker, no query rewriting. A dense or hybrid\n    retriever would likely score higher, so this is not a ceiling for RAG.\n");
    if live {
        out.push_str("  - The Savant column is scored on whether the answer cites each anchor, against the whole bundle.\n");
    } else {
        out.push_str("  - The Savant column is empty offline (--live needs SUBQ_API_KEY), so this table makes no claim about it.\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_report_scores_retrieval_honestly_and_claims_nothing_about_savant() {
        let report = run_offline(SuiteScale::small());
        assert_eq!(report.rows.len(), 5);
        for r in &report.rows {
            assert_eq!(r.rag_anchors_total, 3);
            assert_eq!(r.rag_anchors_found + r.rag_missing.len(), 3, "{}", r.title);
            assert_eq!(r.rag_passed, r.rag_missing.is_empty());
            assert!(!r.savant_passed && r.savant_anchors_found == 0);
        }
        let text = render_report(&report, false);
        assert!(
            text.contains("not run") && text.contains("BM25 top-5") && text.contains("k for all")
        );
        assert!(text.contains("makes no claim about it") && text.contains("lexical only"));
        assert!(!text.contains("DRY-RUN"));
        assert!(text.contains(&format!(
            "in {} of 5 scenarios",
            report.rows.iter().filter(|r| r.rag_passed).count()
        )));
    }

    #[test]
    fn failing_rows_list_what_was_missed() {
        let mut report = run_offline(SuiteScale::small());
        report.rows[0].rag_passed = false;
        report.rows[0].rag_missing = vec!["src/x.rs:1".into()];
        assert!(render_report(&report, false).contains("src/x.rs:1"));
    }
}
