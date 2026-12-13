pub mod deps;
pub mod git;
pub mod layer;
pub mod redact;
pub mod tokens;
pub mod traces;
pub mod workspace;
pub mod xml;

use anyhow::{Context, Result};
use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerBudgets {
    pub workspace: usize,
    pub dependencies: usize,
    pub git_history: usize,
    pub agent_traces: usize,
}

impl LayerBudgets {
    /// Distributes a total token ceiling (e.g. 3,600,000) across the four forensic layers.
    pub fn from_total(total_tokens: usize) -> Self {
        Self {
            workspace: (total_tokens as f64 * 0.12) as usize,
            dependencies: (total_tokens as f64 * 0.34) as usize,
            git_history: (total_tokens as f64 * 0.29) as usize,
            agent_traces: (total_tokens as f64 * 0.25) as usize,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerStats {
    pub workspace_tokens: usize,
    pub dependency_tokens: usize,
    pub git_history_tokens: usize,
    pub agent_trace_tokens: usize,
    pub total_tokens: usize,
    pub prefix_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextBundle {
    pub stats: LayerStats,
    pub payload: String,
}

/// Fast, deterministic token estimator (~4 chars/token for code + diffs).
pub fn estimate_tokens(text: &str) -> usize {
    text.len().div_ceil(4)
}

pub fn build_bundle(
    repo_root: &Path,
    trace_paths: &[PathBuf],
    max_tokens: usize,
) -> Result<ContextBundle> {
    let budgets = LayerBudgets::from_total(max_tokens);

    let (ws_xml, ws_tok) = pack_workspace(repo_root, budgets.workspace)?;
    let (dep_xml, dep_tok) = pack_dependencies(repo_root, budgets.dependencies)?;
    let (git_xml, git_tok) = pack_git_history(repo_root, budgets.git_history)?;
    let (trc_xml, trc_tok) = pack_agent_traces(trace_paths, budgets.agent_traces)?;

    let mut payload = String::with_capacity((ws_tok + dep_tok + git_tok + trc_tok) * 4 + 1024);
    payload.push_str("<omniscience_context_bundle version=\"1.0\">\n");
    payload.push_str(&ws_xml);
    payload.push_str(&dep_xml);
    payload.push_str(&git_xml);
    payload.push_str(&trc_xml);
    payload.push_str("</omniscience_context_bundle>\n");

    let mut hasher = Sha256::new();
    hasher.update(payload.as_bytes());
    let prefix_sha256 = format!("{:x}", hasher.finalize());

    Ok(ContextBundle {
        stats: LayerStats {
            workspace_tokens: ws_tok,
            dependency_tokens: dep_tok,
            git_history_tokens: git_tok,
            agent_trace_tokens: trc_tok,
            total_tokens: ws_tok + dep_tok + git_tok + trc_tok,
            prefix_sha256,
        },
        payload,
    })
}

fn pack_workspace(root: &Path, budget: usize) -> Result<(String, usize)> {
    let mut out = String::from("<layer_workspace>\n");
    let mut used = estimate_tokens(&out);

    let mut files: Vec<PathBuf> = WalkBuilder::new(root)
        .hidden(false)
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !matches!(name.as_ref(), ".git" | "target" | "node_modules" | ".omni")
        })
        .build()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|ft| ft.is_file()).unwrap_or(false))
        .map(|e| e.into_path())
        .collect();

    files.sort();

    for path in files {
        if is_noise_file(&path) {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let rel = path.strip_prefix(root).unwrap_or(&path).display();
        let numbered = format_with_line_numbers(&content);
        let block = format!("<file path=\"{rel}\">\n{numbered}\n</file>\n");
        let block_tok = estimate_tokens(&block);

        if used + block_tok > budget {
            break;
        }
        out.push_str(&block);
        used += block_tok;
    }

    out.push_str("</layer_workspace>\n");
    Ok((out, used))
}

#[derive(Deserialize)]
struct CargoMetadata {
    packages: Vec<CargoPackage>,
}

#[derive(Deserialize)]
struct CargoPackage {
    name: String,
    version: String,
    manifest_path: PathBuf,
    source: Option<String>,
}

fn pack_dependencies(root: &Path, budget: usize) -> Result<(String, usize)> {
    let mut out = String::from("<layer_dependencies>\n");
    let mut used = estimate_tokens(&out);

    if !root.join("Cargo.toml").exists() {
        out.push_str("<!-- No Cargo.toml detected -->\n</layer_dependencies>\n");
        return Ok((out, used));
    }

    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1"])
        .current_dir(root)
        .output()
        .context("Failed to execute cargo metadata")?;

    if !output.status.success() {
        out.push_str("<!-- cargo metadata skipped -->\n</layer_dependencies>\n");
        return Ok((out, used));
    }

    let meta: CargoMetadata = serde_json::from_slice(&output.stdout)?;
    let mut seen = HashSet::new();

    for pkg in meta.packages {
        if pkg.source.is_none() || !seen.insert(format!("{}@{}", pkg.name, pkg.version)) {
            continue;
        }
        let Some(crate_dir) = pkg.manifest_path.parent() else {
            continue;
        };
        let src_dir = crate_dir.join("src");
        if !src_dir.exists() {
            continue;
        }

        let header = format!(
            "<crate name=\"{}\" version=\"{}\">\n",
            pkg.name, pkg.version
        );
        let header_tok = estimate_tokens(&header);
        if used + header_tok > budget {
            break;
        }
        out.push_str(&header);
        used += header_tok;

        let mut rs_files: Vec<PathBuf> = WalkDir::new(&src_dir)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("rs"))
            .map(|e| e.into_path())
            .collect();
        rs_files.sort();

        for file in rs_files {
            let Ok(content) = fs::read_to_string(&file) else {
                continue;
            };
            let rel = file.strip_prefix(crate_dir).unwrap_or(&file).display();
            let block = format!("<dep_file path=\"{rel}\">\n{content}\n</dep_file>\n");
            let tok = estimate_tokens(&block);
            if used + tok > budget {
                break;
            }
            out.push_str(&block);
            used += tok;
        }

        out.push_str("</crate>\n");
    }

    out.push_str("</layer_dependencies>\n");
    Ok((out, used))
}

fn pack_git_history(root: &Path, budget: usize) -> Result<(String, usize)> {
    let mut out = String::from("<layer_git_history>\n");
    let mut used = estimate_tokens(&out);

    let output = Command::new("git")
        .args([
            "log",
            "--reverse",
            "-p",
            "-U3",
            "--no-color",
            "--pretty=format:===COMMIT %H | %ad | %an | %s===",
            "--date=iso-strict",
            "--",
            ".",
            ":!Cargo.lock",
            ":!package-lock.json",
        ])
        .current_dir(root)
        .output();

    if let Ok(out_cmd) = output
        && out_cmd.status.success()
    {
        let log_text = String::from_utf8_lossy(&out_cmd.stdout);
        for chunk in log_text.split("===COMMIT ") {
            if chunk.trim().is_empty() {
                continue;
            }
            let entry = format!("===COMMIT {chunk}");
            let tok = estimate_tokens(&entry);
            if used + tok > budget {
                break;
            }
            out.push_str(&entry);
            used += tok;
        }
    }

    out.push_str("\n</layer_git_history>\n");
    Ok((out, used))
}

fn pack_agent_traces(trace_paths: &[PathBuf], budget: usize) -> Result<(String, usize)> {
    let mut out = String::from("<layer_agent_traces>\n");
    let mut used = estimate_tokens(&out);

    for path in trace_paths {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        let header = format!("<trace_log source=\"{}\">\n", path.display());
        out.push_str(&header);
        used += estimate_tokens(&header);

        for (idx, line) in content.lines().enumerate() {
            let step = format!("[step_{}] {line}\n", idx + 1);
            let tok = estimate_tokens(&step);
            if used + tok > budget {
                break;
            }
            out.push_str(&step);
            used += tok;
        }
        out.push_str("</trace_log>\n");
    }

    out.push_str("</layer_agent_traces>\n");
    Ok((out, used))
}

fn format_with_line_numbers(content: &str) -> String {
    content
        .lines()
        .enumerate()
        .map(|(i, line)| format!("{:>4} | {line}", i + 1))
        .collect::<Vec<_>>()
        .join("\n")
}

fn is_noise_file(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|s| s.to_str()),
        Some("Cargo.lock" | "package-lock.json" | "yarn.lock" | "pnpm-lock.yaml" | "bundle.omni")
    ) || matches!(
        path.extension().and_then(|s| s.to_str()),
        Some("png" | "jpg" | "jpeg" | "gif" | "wasm" | "exe" | "bin" | "omni" | "pdf")
    )
}
