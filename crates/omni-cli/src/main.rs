mod bench;

use anyhow::{Context, Result};
use axum::{
    Json, Router,
    extract::State,
    response::Html,
    routing::{get, post},
};
use clap::{Parser, Subcommand};
use omni_packer::{ContextBundle, LayerCoverage, LayerStats, PackOptions, build_bundle_with};
use omni_rag_baseline::{ChunkedRagIndex, synthetic_suite};
use omni_subq::{SubqConfig, TelemetryReport, stream_forensic_query};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "omni",
    about = "Omniscience: full-context forensic analysis of a repo, its dependencies, git history and agent runs"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Pack workspace, host-linked Cargo dependencies, git history and agent logs into a .omni bundle
    Pack {
        /// Repository to pack. Put it before --traces: everything after --traces is read as a trace file.
        #[arg(default_value = ".")]
        repo: PathBuf,
        /// NDJSON agent trace files; the shell expands globs, e.g. --traces logs/*.ndjson
        #[arg(short, long, num_args = 1..)]
        traces: Vec<PathBuf>,
        /// Requested token limit. The packer fills to 95% of it to absorb tokenizer differences.
        #[arg(short, long, default_value_t = 3_600_000)]
        max_tokens: usize,
        #[arg(short, long, default_value = "bundle.omni")]
        out: PathBuf,
        /// Leave git history out of the bundle (it can contain secrets that were later deleted).
        #[arg(long)]
        no_git_history: bool,
        /// Leave dependency source out of the bundle.
        #[arg(long)]
        no_dependencies: bool,
    },
    /// Query a packed bundle via SubQ Savant 1.4 (needs SUBQ_API_KEY)
    Ask {
        question: String,
        #[arg(short, long, default_value = "bundle.omni")]
        bundle: PathBuf,
    },
    /// Run a 3-pass automated forensic sweep (Taint, Temporal Regressions, Agent Drift)
    Audit {
        #[arg(short, long, default_value = "bundle.omni")]
        bundle: PathBuf,
    },
    /// Run the offline needle benchmark: BM25 retrieval over a synthetic suite (add --live for SubQ)
    Bench {
        /// Also query SubQ Savant 1.4 (requires SUBQ_API_KEY)
        #[arg(long, default_value_t = false)]
        live: bool,
    },
    /// Launch the local web dashboard on 127.0.0.1
    Ui {
        /// Bundle to serve. Without it the synthetic demo bundle is served.
        #[arg(short, long)]
        bundle: Option<PathBuf>,
        #[arg(short, long, default_value_t = 9998)]
        port: u16,
    },
}

fn layer_line(label: &str, tokens: usize, cov: &LayerCoverage) -> String {
    let coverage = if cov.total > 0 {
        let cut = if cov.truncated { "  TRUNCATED" } else { "" };
        format!("  {}/{} {}{cut}", cov.included, cov.total, cov.unit)
    } else {
        String::new()
    };
    format!("  {label}{tokens:>9} / {:<9} tokens{coverage}", cov.budget)
}

/// The human summary printed after pack.
fn pack_summary(b: &ContextBundle, out: &Path) -> String {
    let (s, c) = (&b.stats, &b.stats.coverage);
    let mut lines = vec![
        format!("Bundle saved to {}", out.display()),
        format!(
            "  tokenizer {}, limit {} requested, packed to {}",
            s.tokenizer, s.max_tokens, s.ceiling_tokens
        ),
        layer_line("Layer 1 (Workspace):    ", s.workspace_tokens, &c.workspace),
        layer_line(
            "Layer 2 (Dependencies): ",
            s.dependency_tokens,
            &c.dependencies,
        ),
        layer_line(
            "Layer 3 (Git History):  ",
            s.git_history_tokens,
            &c.git_history,
        ),
        layer_line(
            "Layer 4 (Agent Traces): ",
            s.agent_trace_tokens,
            &c.agent_traces,
        ),
        "  -------------------------------------------".to_string(),
        format!("  Total Packed:             {:>9} tokens", s.total_tokens),
        format!("  Payload SHA-256:          {}", s.prefix_sha256),
    ];
    for w in &b.warnings {
        lines.push(format!("  warning: {w}"));
    }
    lines.join("\n")
}

/// True if the output file would be written inside the repo being packed.
fn out_inside_repo(repo: &Path, out: &Path) -> bool {
    let Ok(repo) = repo.canonicalize() else {
        return false;
    };
    let parent = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    parent.canonicalize().is_ok_and(|p| p.starts_with(repo))
}

fn load_bundle(path: &Path) -> Result<ContextBundle> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("Failed to read bundle at {}", path.display()))?;
    serde_json::from_str(&raw).context("Invalid .omni bundle format")
}

/// Loads the bundle before looking for the API key, so a wrong path is reported as such.
fn prepare_query(bundle: &Path) -> Result<(ContextBundle, SubqConfig)> {
    let loaded = load_bundle(bundle)?;
    Ok((loaded, SubqConfig::from_env()?))
}

/// A bundle path that was given must exist; only the absence of the flag selects the demo.
fn load_ui_bundle(path: Option<&Path>) -> Result<ContextBundle> {
    match path {
        Some(p) => load_bundle(p),
        None => Ok(ContextBundle::from_payload(synthetic_suite().payload)),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Pack {
            repo,
            traces,
            max_tokens,
            out,
            no_git_history,
            no_dependencies,
        } => {
            println!("Packing 4-layer context bundle from {}...", repo.display());
            let opts = PackOptions {
                max_tokens,
                include_git_history: !no_git_history,
                include_dependencies: !no_dependencies,
            };
            let bundle = build_bundle_with(&repo, &traces, &opts)?;
            if out_inside_repo(&repo, &out) {
                eprintln!(
                    "warning: --out {} is inside the repo being packed; keep bundles out of the repo",
                    out.display()
                );
            }
            fs::write(&out, serde_json::to_string(&bundle)?)
                .with_context(|| format!("could not write {}", out.display()))?;
            println!("\n{}", pack_summary(&bundle, &out));
        }

        Commands::Ask { question, bundle } => {
            let (loaded, cfg) = prepare_query(&bundle)?;
            println!(
                "Streaming {} tokens ({}) to {}...\n",
                loaded.stats.total_tokens, loaded.stats.tokenizer, cfg.model
            );
            let (_, telemetry) =
                stream_forensic_query(&cfg, &loaded.payload, &question, true).await?;
            print_telemetry(&telemetry);
        }

        Commands::Audit { bundle } => {
            let (loaded, cfg) = prepare_query(&bundle)?;

            let sweeps = [
                (
                    "1/3 Cross-Boundary Taint & Dependency Audit",
                    "Trace untrusted inputs from workspace entry points into dependency source files in <layer_dependencies>. Identify reachable unsafe blocks, panic paths, or SSRF/network sinks.",
                ),
                (
                    "2/3 Temporal Regression & Reverted-Bug Sweep",
                    "Compare current HEAD in <layer_workspace> and any recent agent diffs against reverted commits or bug-fix hunks in <layer_git_history>. Flag any previously fixed bug or invariant that has been silently re-introduced.",
                ),
                (
                    "3/3 Autonomous Agent Drift & Capability Escalation Audit",
                    "Inspect all tool invocations in <layer_agent_traces>. Identify unauthorized network/filesystem accesses, silent dependency downgrades, or deviations from documented invariants.",
                ),
            ];

            for (title, prompt) in sweeps {
                println!("\n==================== {title} ====================\n");
                let (_, telemetry) =
                    stream_forensic_query(&cfg, &loaded.payload, prompt, true).await?;
                print_telemetry(&telemetry);
            }
        }

        Commands::Bench { live } => {
            let report = bench::run_benchmark(live).await?;
            println!("{}", bench::render_report(&report, live));
        }

        Commands::Ui { bundle, port } => {
            let loaded = load_ui_bundle(bundle.as_deref())?;
            let rag = ChunkedRagIndex::build(&loaded.payload, bench::CHUNK_CHARS);
            let state = Arc::new(AppState {
                bundle: loaded,
                rag,
            });
            let app = Router::new()
                .route("/", get(ui_index))
                .route("/api/stats", get(api_stats))
                .route("/api/compare", post(api_compare))
                .with_state(state);

            let addr = SocketAddr::from(([127, 0, 0, 1], port));
            println!("Omniscience Web Dashboard running at http://{addr}");
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .with_context(|| format!("could not bind {addr}"))?;
            axum::serve(listener, app).await?;
        }
    }

    Ok(())
}

struct AppState {
    bundle: ContextBundle,
    rag: ChunkedRagIndex,
}

#[derive(Deserialize)]
struct CompareRequest {
    question: String,
}

#[derive(Serialize)]
struct CompareResponse {
    rag_top_chunks: Vec<String>,
    savant_answer: String,
    telemetry: TelemetryReport,
}

async fn ui_index() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn api_stats(State(state): State<Arc<AppState>>) -> Json<LayerStats> {
    Json(state.bundle.stats.clone())
}

async fn api_compare(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CompareRequest>,
) -> Json<CompareResponse> {
    let rag_hits: Vec<String> = state
        .rag
        .top_k(&req.question, 4)
        .into_iter()
        .map(|h| {
            format!(
                "[Chunk #{} | {} | score={:.3}]\n{}",
                h.chunk_id, h.layer, h.score, h.text
            )
        })
        .collect();

    let (savant_answer, telemetry) = match SubqConfig::from_env() {
        Ok(cfg) => stream_forensic_query(&cfg, &state.bundle.payload, &req.question, false)
            .await
            .unwrap_or_else(|e| (format!("SubQ API call failed: {e}"), TelemetryReport::default())),
        Err(_) => (
            "SUBQ_API_KEY not set in environment. Set SUBQ_API_KEY to stream live SubQ Savant 1.4 responses.".to_string(),
            TelemetryReport::default(),
        ),
    };

    Json(CompareResponse {
        rag_top_chunks: rag_hits,
        savant_answer,
        telemetry,
    })
}

fn print_telemetry(t: &TelemetryReport) {
    let hit_pct = if t.prompt_tokens > 0 {
        (t.cached_tokens as f64 / t.prompt_tokens as f64) * 100.0
    } else {
        0.0
    };
    println!(
        "\n\x1b[36m[Telemetry] Prompt: {} tok | Cached: {} tok ({:.1}%) | Output: {} tok | TTFT: {:.1}s | Total: {:.1}s | Est. cost at assumed rates: USD {:.4}\x1b[0m",
        t.prompt_tokens,
        t.cached_tokens,
        hit_pct,
        t.completion_tokens,
        t.ttft_ms as f64 / 1000.0,
        t.total_duration_ms as f64 / 1000.0,
        t.estimated_cost_usd
    );
}

const DASHBOARD_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Omniscience: SubQ Savant 1.4 Forensic Console</title>
  <style>
    body { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #0b0f17; color: #e2e8f0; margin: 0; padding: 24px; }
    h1 { color: #38bdf8; margin-bottom: 4px; }
    .sub { color: #94a3b8; margin-bottom: 20px; }
    .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 20px; }
    .card { background: #131a29; border: 1px solid #1e293b; border-radius: 8px; padding: 14px; }
    .num { font-size: 20px; font-weight: bold; color: #22d3ee; }
    .small { color: #94a3b8; font-size: 12px; }
    .row { display: flex; gap: 10px; margin-bottom: 20px; }
    input { flex: 1; background: #131a29; border: 1px solid #334155; color: #f8fafc; padding: 12px; border-radius: 6px; font-family: inherit; }
    button { background: #0284c7; color: white; border: none; padding: 12px 20px; border-radius: 6px; cursor: pointer; font-weight: bold; }
    .split { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
    pre { white-space: pre-wrap; background: #090d14; padding: 12px; border-radius: 6px; border: 1px solid #1e293b; max-height: 460px; overflow-y: auto; font-size: 12px; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; margin-bottom: 8px; }
    .rag { background: #7f1d1d; color: #fecaca; }
    .sav { background: #064e3b; color: #a7f3d0; }
  </style>
</head>
<body>
  <h1>OMNISCIENCE // SubQ Savant 1.4</h1>
  <div class="sub">Full-context forensic queries over workspace, dependencies, git history and agent traces</div>
  <div class="grid" id="stats"></div>
  <div class="row">
    <input id="q" value="Why does queue_dispatcher deadlock under burst load, and which commit or PR reintroduced it?" />
    <button onclick="runCompare()">Run Split-Screen Forensic Query</button>
  </div>
  <div class="split">
    <div class="card">
      <span class="badge rag">BASELINE: BM25 over structure-aware chunks (lexical only)</span>
      <pre id="ragOut">Click "Run Split-Screen Forensic Query" to compare...</pre>
    </div>
    <div class="card">
      <span class="badge sav">OMNISCIENCE: SubQ Savant 1.4 (whole bundle in context)</span>
      <div id="telem" class="sub"></div>
      <pre id="savOut">Ready.</pre>
    </div>
  </div>
  <script>
    function cov(c) {
      if (!c || !c.total) return '';
      return c.included.toLocaleString() + '/' + c.total.toLocaleString() + ' ' + c.unit + (c.truncated ? ' (truncated)' : '');
    }
    function card(label, tok, c) {
      return '<div class="card"><div>' + label + '</div><div class="num">' + tok.toLocaleString() + ' tok</div><div class="small">' + cov(c) + '</div></div>';
    }
    async function loadStats() {
      const s = await (await fetch('/api/stats')).json();
      const c = s.coverage || {};
      document.getElementById('stats').innerHTML =
        card('Layer 1: Workspace', s.workspace_tokens, c.workspace) +
        card('Layer 2: Dependencies', s.dependency_tokens, c.dependencies) +
        card('Layer 3: Git History', s.git_history_tokens, c.git_history) +
        card('Layer 4: Agent Traces', s.agent_trace_tokens, c.agent_traces);
    }
    async function runCompare() {
      document.getElementById('ragOut').textContent = 'Retrieving top-K chunks...';
      document.getElementById('savOut').textContent = 'Streaming from SubQ Savant 1.4...';
      const res = await (await fetch('/api/compare', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ question: document.getElementById('q').value })
      })).json();
      document.getElementById('ragOut').textContent = res.rag_top_chunks.join('\n\n---\n\n') || 'No chunk shares a term with the question.';
      document.getElementById('savOut').textContent = res.savant_answer;
      const t = res.telemetry;
      document.getElementById('telem').textContent = 'Prompt: ' + t.prompt_tokens + ' tok | Cached: ' + t.cached_tokens + ' tok | TTFT: ' + (t.ttft_ms / 1000).toFixed(1) + 's | Est. cost at assumed rates: USD ' + t.estimated_cost_usd.toFixed(4);
    }
    loadStats();
  <\/script>
</body>
</html>
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn traces_accept_a_shell_expanded_list_and_the_new_flags_parse() {
        let cli = Cli::try_parse_from([
            "omni",
            "pack",
            "repo",
            "--traces",
            "a.ndjson",
            "b.ndjson",
            "c.ndjson",
            "--max-tokens",
            "5000",
            "--no-git-history",
            "--no-dependencies",
        ])
        .unwrap();
        let Commands::Pack {
            repo,
            traces,
            max_tokens,
            no_git_history,
            no_dependencies,
            ..
        } = cli.command
        else {
            panic!("pack")
        };
        assert_eq!(
            (repo, traces.len(), max_tokens),
            (PathBuf::from("repo"), 3, 5000)
        );
        assert!(no_git_history && no_dependencies);
        let Commands::Pack {
            no_git_history,
            traces,
            ..
        } = Cli::try_parse_from(["omni", "pack"]).unwrap().command
        else {
            panic!()
        };
        assert!(!no_git_history && traces.is_empty());
    }

    #[test]
    fn a_ui_bundle_path_that_does_not_exist_is_an_error_not_the_demo() {
        let dir = tempfile::tempdir().unwrap();
        let err = load_ui_bundle(Some(&dir.path().join("missing.omni")))
            .unwrap_err()
            .to_string();
        assert!(err.contains("Failed to read bundle"), "{err}");
        let demo = load_ui_bundle(None).unwrap();
        assert!(demo.payload.contains("<layer_workspace>") && demo.stats.total_tokens > 1_000);
    }

    #[test]
    fn ask_and_audit_report_a_missing_bundle_before_a_missing_key() {
        let dir = tempfile::tempdir().unwrap();
        let err = prepare_query(&dir.path().join("nope.omni"))
            .map(|_| ())
            .expect_err("error")
            .to_string();
        assert!(err.contains("Failed to read bundle"), "{err}");
    }

    #[test]
    fn bundles_written_inside_the_repo_are_flagged() {
        let repo = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        assert!(out_inside_repo(
            repo.path(),
            &repo.path().join("bundle.omni")
        ));
        assert!(!out_inside_repo(
            repo.path(),
            &elsewhere.path().join("bundle.omni")
        ));
    }

    #[test]
    fn pack_summary_shows_budget_coverage_truncation_and_warnings() {
        let mut b =
            ContextBundle::from_payload("<layer_workspace>\nx\n</layer_workspace>\n".into());
        b.stats.max_tokens = 1000;
        b.stats.ceiling_tokens = 950;
        b.stats.coverage.workspace = LayerCoverage {
            budget: 400,
            used: 390,
            included: 3,
            total: 9,
            unit: "files".into(),
            truncated: true,
        };
        b.warnings
            .push("trace t.ndjson: 1 of 3 lines are not valid JSON".into());
        let text = pack_summary(&b, Path::new("out.omni"));
        assert!(
            text.contains("/ 400") && text.contains("3/9 files  TRUNCATED"),
            "{text}"
        );
        assert!(
            text.contains("limit 1000 requested, packed to 950")
                && text.contains("warning: trace t.ndjson")
        );
    }
}
