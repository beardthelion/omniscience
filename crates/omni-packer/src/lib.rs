//! Packs a repository into one XML context bundle with four layers: workspace source,
//! host-linked dependency source, git history and agent traces.
//!
//! Every layer is built against a token budget counted with a real BPE. Layers that do not
//! fill their budget hand the remainder to the layers packed after them, and a layer that
//! overflows says what it left out. Packing only reads the target repo.

pub mod deps;
pub mod git;
pub mod layer;
pub mod redact;
pub mod tokens;
pub mod traces;
pub mod workspace;
pub mod xml;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub use layer::{LayerCoverage, LayerOutput};
pub use tokens::{MIN_MAX_TOKENS, TOKENIZER_NAME, count_tokens, effective_ceiling};

/// Each layer's share of the packable tokens. Layers are packed in the order traces,
/// workspace, git history, dependencies; unused budget flows to the next layer in that order.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerBudgets {
    pub workspace: usize,
    pub dependencies: usize,
    pub git_history: usize,
    pub agent_traces: usize,
}

impl LayerBudgets {
    /// Distributes a total token ceiling across the four layers (12 / 34 / 29 / 25 percent).
    pub fn from_total(total_tokens: usize) -> Self {
        Self {
            workspace: (total_tokens as f64 * 0.12) as usize,
            dependencies: (total_tokens as f64 * 0.34) as usize,
            git_history: (total_tokens as f64 * 0.29) as usize,
            agent_traces: (total_tokens as f64 * 0.25) as usize,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Coverage {
    pub workspace: LayerCoverage,
    pub dependencies: LayerCoverage,
    pub git_history: LayerCoverage,
    pub agent_traces: LayerCoverage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerStats {
    pub workspace_tokens: usize,
    pub dependency_tokens: usize,
    pub git_history_tokens: usize,
    pub agent_trace_tokens: usize,
    pub total_tokens: usize,
    /// SHA-256 of the whole payload. The payload is deterministic for a given repo state.
    pub prefix_sha256: String,
    #[serde(default)]
    pub tokenizer: String,
    /// The limit that was requested.
    #[serde(default)]
    pub max_tokens: usize,
    /// The limit the packer actually packed to (requested limit less the safety margin).
    #[serde(default)]
    pub ceiling_tokens: usize,
    #[serde(default)]
    pub coverage: Coverage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextBundle {
    pub stats: LayerStats,
    pub payload: String,
    /// Things a user should know about this pack (skipped layers, invalid trace lines).
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Returns the text of `<tag>...</tag>` inside a bundle payload, tags included.
pub fn layer_slice<'a>(payload: &'a str, tag: &str) -> Option<&'a str> {
    let start = payload.find(&format!("<{tag}>"))?;
    let close = format!("</{tag}>");
    let end = payload[start..].find(&close)? + start + close.len();
    Some(&payload[start..end])
}

impl ContextBundle {
    /// Wraps an already-built payload, deriving the stats by counting each layer.
    pub fn from_payload(payload: String) -> Self {
        let count = |tag: &str| layer_slice(&payload, tag).map(count_tokens).unwrap_or(0);
        let (ws, dep, git, trc) = (
            count("layer_workspace"),
            count("layer_dependencies"),
            count("layer_git_history"),
            count("layer_agent_traces"),
        );
        let total = count_tokens(&payload);
        Self {
            stats: LayerStats {
                workspace_tokens: ws,
                dependency_tokens: dep,
                git_history_tokens: git,
                agent_trace_tokens: trc,
                total_tokens: total,
                prefix_sha256: sha256_hex(&payload),
                tokenizer: TOKENIZER_NAME.to_string(),
                max_tokens: 0,
                ceiling_tokens: 0,
                coverage: Coverage::default(),
            },
            payload,
            warnings: Vec::new(),
        }
    }
}

/// Knobs for [`build_bundle_with`].
#[derive(Debug, Clone)]
pub struct PackOptions {
    pub max_tokens: usize,
    pub include_git_history: bool,
    pub include_dependencies: bool,
}

impl PackOptions {
    pub fn new(max_tokens: usize) -> Self {
        Self {
            max_tokens,
            include_git_history: true,
            include_dependencies: true,
        }
    }
}

fn sha256_hex(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

pub fn build_bundle(
    repo_root: &Path,
    trace_paths: &[PathBuf],
    max_tokens: usize,
) -> Result<ContextBundle> {
    build_bundle_with(repo_root, trace_paths, &PackOptions::new(max_tokens))
}

pub fn build_bundle_with(
    repo_root: &Path,
    trace_paths: &[PathBuf],
    opts: &PackOptions,
) -> Result<ContextBundle> {
    if !repo_root.is_dir() {
        bail!(
            "repo path '{}' does not exist or is not a directory",
            repo_root.display()
        );
    }
    if opts.max_tokens < MIN_MAX_TOKENS {
        bail!(
            "--max-tokens {} is too small: the minimum is {MIN_MAX_TOKENS}",
            opts.max_tokens
        );
    }
    traces::validate_trace_paths(trace_paths)?;

    let ceiling = effective_ceiling(opts.max_tokens);
    let open = format!(
        "<omniscience_context_bundle version=\"1.0\" tokenizer=\"{TOKENIZER_NAME}\" ceiling_tokens=\"{ceiling}\">\n"
    );
    let close = "</omniscience_context_bundle>\n";
    let wrapper_tokens = count_tokens(&open) + count_tokens(close);
    let budgets = LayerBudgets::from_total(ceiling.saturating_sub(wrapper_tokens));

    let spare = |budget: usize, out: &LayerOutput| budget.saturating_sub(out.tokens);

    let trc = traces::pack_agent_traces(trace_paths, budgets.agent_traces)?;
    let ws_budget = budgets.workspace + spare(budgets.agent_traces, &trc);
    let ws = workspace::pack_workspace(repo_root, ws_budget, opts.include_git_history)?;
    let git_budget = budgets.git_history + spare(ws_budget, &ws);
    let git = git::pack_git_history(repo_root, git_budget, opts.include_git_history)?;
    let dep_budget = budgets.dependencies + spare(git_budget, &git);
    let dep = if opts.include_dependencies {
        let usage: HashMap<String, usize> = if repo_root.join("Cargo.toml").exists() {
            workspace::crate_usage_counts(repo_root)?
        } else {
            HashMap::new()
        };
        deps::pack_dependencies(repo_root, dep_budget, &usage)
    } else {
        LayerOutput::note(
            "layer_dependencies",
            "crates",
            dep_budget,
            "dependency source excluded by the no-dependencies option",
        )
    };

    let mut payload =
        String::with_capacity(ws.xml.len() + dep.xml.len() + git.xml.len() + trc.xml.len() + 256);
    payload.push_str(&open);
    for layer in [&ws, &dep, &git, &trc] {
        payload.push_str(&layer.xml);
    }
    payload.push_str(close);

    let warnings: Vec<String> = [&ws, &dep, &git, &trc]
        .iter()
        .flat_map(|l| l.warnings.clone())
        .collect();
    Ok(ContextBundle {
        stats: LayerStats {
            workspace_tokens: ws.tokens,
            dependency_tokens: dep.tokens,
            git_history_tokens: git.tokens,
            agent_trace_tokens: trc.tokens,
            total_tokens: ws.tokens + dep.tokens + git.tokens + trc.tokens + wrapper_tokens,
            prefix_sha256: sha256_hex(&payload),
            tokenizer: TOKENIZER_NAME.to_string(),
            max_tokens: opts.max_tokens,
            ceiling_tokens: ceiling,
            coverage: Coverage {
                workspace: ws.coverage,
                dependencies: dep.coverage,
                git_history: git.coverage,
                agent_traces: trc.coverage,
            },
        },
        payload,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::{Command, Stdio};

    fn git(dir: &Path, args: &[&str]) {
        let ok = Command::new("git")
            .args([
                "-c",
                "user.name=Test Author",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(dir)
            .stdout(Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok, "git {args:?}");
    }

    /// A small Rust repo with a lock file, three commits and a deleted secret.
    fn fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        git(p, &["init", "-q", "-b", "main"]);
        fs::create_dir_all(p.join("src")).unwrap();
        fs::write(
            p.join("Cargo.toml"),
            "[package]\nname = \"fx\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(p.join("src/lib.rs"), "pub fn a() -> u8 { 1 }\n").unwrap();
        assert!(
            Command::new("cargo")
                .args(["generate-lockfile", "--offline"])
                .current_dir(p)
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        );
        fs::write(p.join(".env"), "PASSWORD=Sup3rSecretValue99\n").unwrap();
        git(p, &["add", "-A", "-f"]);
        git(p, &["commit", "-q", "-m", "first"]);
        git(p, &["rm", "-q", ".env"]);
        fs::write(
            p.join("src/lib.rs"),
            "pub fn a() -> u8 { 1 }\npub fn b() -> u8 { 2 }\n",
        )
        .unwrap();
        git(p, &["add", "-A"]);
        git(p, &["commit", "-q", "-m", "second ===COMMIT inline"]);
        dir
    }

    fn snapshot(dir: &Path) -> Vec<(String, Vec<u8>)> {
        let mut out: Vec<(String, Vec<u8>)> = walkdir::WalkDir::new(dir)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_type().is_file() && !e.path().components().any(|c| c.as_os_str() == ".git")
            })
            .map(|e| {
                (
                    e.path().to_string_lossy().into_owned(),
                    fs::read(e.path()).unwrap(),
                )
            })
            .collect();
        out.sort();
        out
    }

    #[test]
    fn bad_inputs_fail_loudly() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("no-such-repo");
        let err = build_bundle(&missing, &[], 100_000)
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not exist"), "{err}");
        let err = build_bundle(dir.path(), &[], 0).unwrap_err().to_string();
        assert!(err.contains("too small"), "{err}");
        assert!(build_bundle(dir.path(), &[dir.path().join("missing.ndjson")], 100_000).is_err());
        assert!(
            build_bundle(dir.path(), &[dir.path().join("logs/*.ndjson")], 100_000)
                .unwrap_err()
                .to_string()
                .contains("glob")
        );
    }

    #[test]
    fn packs_a_well_formed_bundle_inside_the_limit_without_writing_to_the_repo() {
        let repo = fixture();
        let trace_dir = tempfile::tempdir().unwrap();
        let trace = trace_dir.path().join("trace-fixture.ndjson");
        fs::write(&trace, "{\"step\":1}\n").unwrap();
        let before = snapshot(repo.path());
        let bundle = build_bundle(repo.path(), std::slice::from_ref(&trace), 50_000).unwrap();
        assert_eq!(
            before,
            snapshot(repo.path()),
            "packing modified the target repo"
        );

        let doc = roxmltree::Document::parse(&bundle.payload).expect("well-formed bundle");
        let layers: Vec<&str> = doc
            .root_element()
            .children()
            .filter(|n| n.is_element())
            .map(|n| n.tag_name().name())
            .collect();
        assert_eq!(
            layers,
            [
                "layer_workspace",
                "layer_dependencies",
                "layer_git_history",
                "layer_agent_traces"
            ]
        );
        let real = count_tokens(&bundle.payload);
        assert!(real <= 50_000, "{real} tokens exceeds the limit");
        assert!(
            real.abs_diff(bundle.stats.total_tokens) * 50 < real,
            "stats {} vs real {real}",
            bundle.stats.total_tokens
        );
        assert_eq!(bundle.stats.max_tokens, 50_000);
        assert_eq!(bundle.stats.ceiling_tokens, 47_500);
        for leaked in [
            "Sup3rSecretValue99",
            "name = \"fx\"\nversion = \"0.1.0\"\n\n[[package]]",
        ] {
            assert!(!bundle.payload.contains(leaked), "{leaked}");
        }
        assert!(bundle.payload.contains("   2 | pub fn b() -> u8 { 2 }"));
        assert_eq!(
            bundle.stats.coverage.git_history.included, 2,
            "inline marker must not split commits"
        );
        assert!(bundle.warnings.is_empty(), "{:?}", bundle.warnings);
    }

    #[test]
    fn unused_trace_budget_flows_to_the_workspace_layer() {
        let repo = fixture();
        let bundle = build_bundle(repo.path(), &[], 100_000).unwrap();
        let base = LayerBudgets::from_total(effective_ceiling(100_000) - 40);
        let cov = &bundle.stats.coverage;
        assert!(
            cov.workspace.budget > base.workspace + base.agent_traces / 2,
            "{} vs {}",
            cov.workspace.budget,
            base.workspace
        );
        assert!(
            cov.dependencies.budget > base.dependencies,
            "spare from earlier layers reaches dependencies"
        );
        assert!(
            cov.workspace.used <= cov.workspace.budget
                && cov.git_history.used <= cov.git_history.budget
        );
    }

    #[test]
    fn options_can_drop_history_and_dependencies() {
        let repo = fixture();
        let opts = PackOptions {
            include_git_history: false,
            include_dependencies: false,
            ..PackOptions::new(50_000)
        };
        let bundle = build_bundle_with(repo.path(), &[], &opts).unwrap();
        assert!(!bundle.payload.contains("<commit ") && bundle.payload.contains("no-git-history"));
        assert!(bundle.payload.contains("no-dependencies"));
        assert_eq!(bundle.stats.coverage.git_history.included, 0);
    }

    #[test]
    fn from_payload_derives_layer_stats_and_old_bundles_still_load() {
        let b = ContextBundle::from_payload(
            "<x>\n<layer_workspace>\nhi there\n</layer_workspace>\n</x>\n".into(),
        );
        assert!(
            b.stats.workspace_tokens > 0
                && b.stats.dependency_tokens == 0
                && b.stats.total_tokens >= b.stats.workspace_tokens
        );
        let old = r#"{"stats":{"workspace_tokens":1,"dependency_tokens":2,"git_history_tokens":3,"agent_trace_tokens":4,"total_tokens":10,"prefix_sha256":"x"},"payload":"p"}"#;
        let loaded: ContextBundle = serde_json::from_str(old).unwrap();
        assert_eq!(loaded.stats.total_tokens, 10);
        assert!(loaded.warnings.is_empty() && loaded.stats.tokenizer.is_empty());
    }
}
