//! Layer 4: agent traces.
//!
//! Each NDJSON trace becomes one `<trace_log>` whose lines are `[step_N] raw line`, where N is
//! the line number in the source file. Sources are named by file name only, so no local
//! directory layout leaks into the bundle. Missing files and unexpanded globs are errors.

use crate::layer::{LayerCoverage, LayerOutput};
use crate::redact::redact_secrets;
use crate::tokens::count_tokens;
use crate::xml::{escape_attr, trace_block};
use anyhow::{Result, bail};
use serde::de::IgnoredAny;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

/// A single trace line is cut to this many bytes.
pub const MAX_LINE_BYTES: usize = 20_000;

const MARKER_RESERVE_TOKENS: usize = 100;

/// Fails loudly on a trace path that does not name a readable file.
pub fn validate_trace_paths(paths: &[PathBuf]) -> Result<()> {
    for p in paths {
        if !p.exists() {
            let shown = p.display();
            if p.to_string_lossy().contains(['*', '?', '[']) {
                bail!(
                    "trace path '{shown}' looks like an unexpanded glob and no file has that name; check that the pattern matched something"
                );
            }
            bail!("trace file '{shown}' does not exist");
        }
        if !p.is_file() {
            bail!("trace path '{}' is not a file", p.display());
        }
    }
    Ok(())
}

/// File names for the `source` attribute; repeated names get a `#2`, `#3` suffix.
pub fn source_names(paths: &[PathBuf]) -> Vec<String> {
    let mut seen: HashMap<String, usize> = HashMap::new();
    paths
        .iter()
        .map(|p| {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "trace".into());
            let n = seen
                .entry(name.clone())
                .and_modify(|c| *c += 1)
                .or_insert(1);
            if *n == 1 { name } else { format!("{name}#{n}") }
        })
        .collect()
}

fn cap_line(line: &str) -> String {
    if line.len() <= MAX_LINE_BYTES {
        return line.to_string();
    }
    let mut cut = MAX_LINE_BYTES;
    while !line.is_char_boundary(cut) {
        cut -= 1;
    }
    format!(
        "{}...[line truncated: {} bytes omitted]",
        &line[..cut],
        line.len() - cut
    )
}

pub fn pack_agent_traces(paths: &[PathBuf], budget: usize) -> Result<LayerOutput> {
    validate_trace_paths(paths)?;
    if paths.is_empty() {
        return Ok(LayerOutput::note(
            "layer_agent_traces",
            "steps",
            budget,
            "no agent traces supplied (pass --traces)",
        ));
    }
    let open = "<layer_agent_traces>\n";
    let close = "</layer_agent_traces>\n";
    let mut used = count_tokens(open) + count_tokens(close);
    let mut xml = String::from(open);
    let mut warnings = Vec::new();
    let (mut included_total, mut steps_total) = (0, 0);
    let names = source_names(paths);

    for (i, (path, name)) in paths.iter().zip(&names).enumerate() {
        let raw = fs::read(path)?;
        let text = String::from_utf8_lossy(&raw);
        let share = budget.saturating_sub(used) / (paths.len() - i);
        let step_budget = share.saturating_sub(MARKER_RESERVE_TOKENS);

        let mut steps: Vec<(usize, String)> = Vec::new();
        let (mut lines, mut invalid, mut spent, mut full) = (0, 0, 0, false);
        for (idx, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            lines += 1;
            if serde_json::from_str::<IgnoredAny>(line).is_err() {
                invalid += 1;
            }
            if full {
                continue;
            }
            let step = cap_line(&redact_secrets(line));
            let cost = count_tokens(&format!("[step_{}] {step}\n", idx + 1));
            if spent + cost > step_budget {
                // Stop at the first step that does not fit so the kept steps stay contiguous.
                full = true;
                continue;
            }
            spent += cost;
            steps.push((idx + 1, step));
        }
        if invalid > 0 {
            warnings.push(format!(
                "trace {name}: {invalid} of {lines} lines are not valid JSON"
            ));
        }

        let mut block = trace_block(name, &steps);
        while count_tokens(&block) > step_budget && !steps.is_empty() {
            steps.truncate(steps.len() - steps.len().div_ceil(50));
            block = trace_block(name, &steps);
        }
        used += count_tokens(&block);
        xml.push_str(&block);
        if steps.len() < lines {
            let marker = format!(
                "<truncation trace=\"{}\" included_steps=\"{}\" total_steps=\"{lines}\" last_included_step=\"{}\"/>\n",
                escape_attr(name),
                steps.len(),
                steps.last().map(|s| s.0).unwrap_or(0)
            );
            used += count_tokens(&marker);
            xml.push_str(&marker);
        }
        included_total += steps.len();
        steps_total += lines;
    }
    xml.push_str(close);
    let tokens = count_tokens(&xml);
    Ok(LayerOutput {
        coverage: LayerCoverage {
            budget,
            used: tokens,
            included: included_total,
            total: steps_total,
            unit: "steps".into(),
            truncated: included_total < steps_total,
        },
        xml,
        tokens,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn trace(dir: &Path, rel: &str, lines: &[String]) -> PathBuf {
        let p = dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, lines.join("\n")).unwrap();
        p
    }

    fn ev(i: usize) -> String {
        format!("{{\"tool\":\"exec\",\"cmd\":\"cargo test case_{i}\",\"exit\":0}}")
    }

    #[test]
    fn missing_files_globs_and_directories_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope.ndjson");
        assert!(
            validate_trace_paths(&[missing])
                .unwrap_err()
                .to_string()
                .contains("does not exist")
        );
        let glob = dir.path().join("logs/*.ndjson");
        assert!(
            validate_trace_paths(&[glob])
                .unwrap_err()
                .to_string()
                .contains("unexpanded glob")
        );
        assert!(
            validate_trace_paths(&[dir.path().to_path_buf()])
                .unwrap_err()
                .to_string()
                .contains("not a file")
        );
        let ok = trace(dir.path(), "a.ndjson", &[ev(1)]);
        assert!(validate_trace_paths(&[ok]).is_ok());
        assert!(pack_agent_traces(&[dir.path().join("x/*.log")], 1_000).is_err());
    }

    #[test]
    fn sources_are_file_names_never_local_paths() {
        let dir = tempfile::tempdir().unwrap();
        let a = trace(dir.path(), "home/user/run.ndjson", &[ev(1)]);
        let b = trace(dir.path(), "other/run.ndjson", &[ev(2)]);
        let out = pack_agent_traces(&[a, b], 10_000).unwrap();
        assert!(
            out.xml.contains("source=\"run.ndjson\"")
                && out.xml.contains("source=\"run.ndjson#2\"")
        );
        assert!(!out.xml.contains(dir.path().to_str().unwrap()) && !out.xml.contains("home/user"));
    }

    #[test]
    fn step_numbers_follow_source_line_numbers() {
        let dir = tempfile::tempdir().unwrap();
        let p = trace(dir.path(), "t.ndjson", &[ev(1), String::new(), ev(3)]);
        let out = pack_agent_traces(&[p], 10_000).unwrap();
        assert!(
            out.xml.contains("[step_1] {")
                && out.xml.contains("[step_3] {")
                && !out.xml.contains("[step_2]")
        );
        assert_eq!((out.coverage.included, out.coverage.total), (2, 2));
        assert!(!out.coverage.truncated && !out.xml.contains("<truncation"));
    }

    #[test]
    fn overflow_is_cut_within_budget_with_a_marker() {
        let dir = tempfile::tempdir().unwrap();
        let lines: Vec<String> = (1..=500).map(ev).collect();
        let p = trace(dir.path(), "big.ndjson", &lines);
        let out = pack_agent_traces(&[p], 2_000).unwrap();
        assert!(out.tokens <= 2_000, "{}", out.tokens);
        assert!(
            out.coverage.truncated && out.coverage.included < 500 && out.coverage.included > 10
        );
        assert!(out.xml.contains("total_steps=\"500\""));
        roxmltree::Document::parse(&out.xml).expect("well-formed");
    }

    #[test]
    fn lines_are_redacted_capped_and_validated() {
        let dir = tempfile::tempdir().unwrap();
        let long = format!("{{\"blob\":\"{}\"}}", "x".repeat(MAX_LINE_BYTES * 2));
        let lines = vec![
            "{\"env\":\"AWS_KEY=AKIAABCDEFGHIJKLMNOP\",\"s\":\"</trace_log>\"}".to_string(),
            "not json at all".to_string(),
            long,
        ];
        let p = trace(dir.path(), "t.ndjson", &lines);
        let out = pack_agent_traces(&[p], 50_000).unwrap();
        assert!(
            !out.xml.contains("AKIAABCDEFGHIJKLMNOP") && out.xml.contains("[REDACTED AWS KEY ID]")
        );
        assert!(out.xml.contains("[line truncated:"));
        assert_eq!(
            out.warnings,
            vec!["trace t.ndjson: 1 of 3 lines are not valid JSON".to_string()]
        );
        roxmltree::Document::parse(&out.xml).expect("well-formed");
    }

    #[test]
    fn no_traces_is_an_explained_empty_layer() {
        let out = pack_agent_traces(&[], 1_000).unwrap();
        assert!(out.xml.contains("no agent traces supplied") && out.coverage.total == 0);
    }
}
