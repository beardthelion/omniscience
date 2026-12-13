use anyhow::{Context, Result};
use axum::{
    Json, Router,
    extract::State,
    response::Html,
    routing::{get, post},
};
use clap::{Parser, Subcommand};
use omni_packer::{ContextBundle, LayerStats, build_bundle, estimate_tokens};
use omni_rag_baseline::{
    ChunkedRagIndex, NeedleBenchmarkRow, evaluate_anchors, synthetic_needle_suite,
};
use omni_subq::{SubqConfig, TelemetryReport, stream_forensic_query};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "omni",
    about = "Omniscience: Zero-RAG 4M-token forensic intelligence via SubQ Savant 1.4"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Pack workspace, transitive Cargo deps, git history, and agent logs into a .omni bundle
    Pack {
        #[arg(default_value = ".")]
        repo: PathBuf,
        #[arg(short, long)]
        traces: Vec<PathBuf>,
        #[arg(short, long, default_value_t = 3_600_000)]
        max_tokens: usize,
        #[arg(short, long, default_value = "bundle.omni")]
        out: PathBuf,
    },
    /// Query the packed 3.5M-token bundle via SubQ Savant 1.4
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
    /// Benchmark Chunked Top-K RAG vs. SubQ Savant 1.4 across 5 planted multi-hop needles
    Bench {
        /// Execute live queries against SubQ Savant 1.4 (requires SUBQ_API_KEY)
        #[arg(long, default_value_t = false)]
        live: bool,
    },
    /// Launch the embedded local web dashboard (http://127.0.0.1:9998)
    Ui {
        #[arg(short, long)]
        bundle: Option<PathBuf>,
        #[arg(short, long, default_value_t = 9998)]
        port: u16,
    },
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
        } => {
            println!("Packing 4-layer context bundle from {}...", repo.display());
            let bundle = build_bundle(&repo, &traces, max_tokens)?;
            let serialized = serde_json::to_string(&bundle)?;
            fs::write(&out, serialized)?;

            println!("\nBundle saved to {}", out.display());
            println!(
                "  Layer 1 (Workspace):    {:>9} tokens",
                bundle.stats.workspace_tokens
            );
            println!(
                "  Layer 2 (Dependencies): {:>9} tokens",
                bundle.stats.dependency_tokens
            );
            println!(
                "  Layer 3 (Git History):  {:>9} tokens",
                bundle.stats.git_history_tokens
            );
            println!(
                "  Layer 4 (Agent Traces): {:>9} tokens",
                bundle.stats.agent_trace_tokens
            );
            println!("  -------------------------------------------");
            println!(
                "  Total Packed:           {:>9} tokens",
                bundle.stats.total_tokens
            );
            println!("  Prefix SHA-256:         {}", bundle.stats.prefix_sha256);
        }

        Commands::Ask { question, bundle } => {
            let cfg = SubqConfig::from_env()?;
            let loaded = load_bundle(&bundle)?;
            println!(
                "Streaming {} estimated tokens to {}...\n",
                loaded.stats.total_tokens, cfg.model
            );
            let (_, telemetry) =
                stream_forensic_query(&cfg, &loaded.payload, &question, true).await?;
            print_telemetry(&telemetry);
        }

        Commands::Audit { bundle } => {
            let cfg = SubqConfig::from_env()?;
            let loaded = load_bundle(&bundle)?;

            let sweeps = [
                (
                    "1/3 Cross-Boundary Taint & Dependency Audit",
                    "Trace untrusted inputs from workspace entry points into transitive dependency source files in <layer_dependencies>. Identify reachable unsafe blocks, panic paths, or SSRF/network sinks.",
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
            let rows = run_benchmark(live).await?;
            println!("\n==================== OMNISCIENCE MULTI-HOP BENCHMARK ====================");
            println!(
                "{:<28} | {:<11} | {:<14} | Layers Bridged",
                "Scenario", "RAG (Top-5)", "Savant 1.4"
            );
            println!("{}", "-".repeat(92));
            for r in rows {
                let rag_col = format!(
                    "{}/{} ({})",
                    r.rag_anchors_found,
                    r.rag_anchors_total,
                    if r.rag_passed { "PASS" } else { "FAIL" }
                );
                let sav_col = if live {
                    format!(
                        "{}/{} ({})",
                        r.savant_anchors_found,
                        r.savant_anchors_total,
                        if r.savant_passed { "PASS" } else { "FAIL" }
                    )
                } else {
                    "DRY-RUN (--live)".to_string()
                };
                println!(
                    "{:<28} | {:<11} | {:<14} | {}",
                    r.title, rag_col, sav_col, r.layers_required
                );
            }
        }

        Commands::Ui { bundle, port } => {
            let loaded = match bundle {
                Some(path) if path.exists() => load_bundle(&path)?,
                _ => {
                    let (payload, _) = synthetic_needle_suite();
                    let tok = estimate_tokens(&payload);
                    ContextBundle {
                        stats: LayerStats {
                            workspace_tokens: tok / 2,
                            dependency_tokens: tok / 6,
                            git_history_tokens: tok / 6,
                            agent_trace_tokens: tok / 6,
                            total_tokens: tok,
                            prefix_sha256: "synthetic-needle-demo-bundle".to_string(),
                        },
                        payload,
                    }
                }
            };

            let state = Arc::new(AppState { bundle: loaded });
            let app = Router::new()
                .route("/", get(ui_index))
                .route("/api/stats", get(api_stats))
                .route("/api/compare", post(api_compare))
                .with_state(state);

            let addr = SocketAddr::from(([127, 0, 0, 1], port));
            println!("Omniscience Web Dashboard running at http://{addr}");
            let listener = tokio::net::TcpListener::bind(addr).await?;
            axum::serve(listener, app).await?;
        }
    }

    Ok(())
}

struct AppState {
    bundle: ContextBundle,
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
    let rag = ChunkedRagIndex::build(&state.bundle.payload, 2048);
    let rag_hits: Vec<String> = rag
        .top_k(&req.question, 4)
        .into_iter()
        .map(|h| {
            format!(
                "[Chunk #{} | {} | score={:.3}]\n{}",
                h.chunk_id, h.layer, h.score, h.snippet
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

async fn run_benchmark(live: bool) -> Result<Vec<NeedleBenchmarkRow>> {
    let (bundle, scenarios) = synthetic_needle_suite();
    let rag = ChunkedRagIndex::build(&bundle, 2048);
    let cfg = if live {
        Some(SubqConfig::from_env()?)
    } else {
        None
    };

    let mut rows = Vec::new();
    for s in scenarios {
        let top_chunks = rag.top_k(s.query, 5);
        let combined_rag = top_chunks
            .iter()
            .map(|c| c.snippet.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let rag_found = evaluate_anchors(&combined_rag, &s.required_evidence_anchors);

        let (savant_found, savant_summary) = if let Some(ref c) = cfg {
            let (ans, _) = stream_forensic_query(c, &bundle, s.query, false).await?;
            let found = evaluate_anchors(&ans, &s.required_evidence_anchors);
            (found, ans)
        } else {
            (0, "Skipped (pass --live with SUBQ_API_KEY)".to_string())
        };

        let total = s.required_evidence_anchors.len();
        rows.push(NeedleBenchmarkRow {
            id: s.id.to_string(),
            title: s.title.to_string(),
            layers_required: s.layers_required.to_string(),
            rag_anchors_found: rag_found,
            rag_anchors_total: total,
            rag_passed: rag_found == total,
            savant_anchors_found: savant_found,
            savant_anchors_total: total,
            savant_passed: savant_found == total,
            savant_summary,
        });
    }
    Ok(rows)
}

fn load_bundle(path: &PathBuf) -> Result<ContextBundle> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("Failed to read bundle at {}", path.display()))?;
    serde_json::from_str(&raw).context("Invalid .omni bundle format")
}

fn print_telemetry(t: &TelemetryReport) {
    let hit_pct = if t.prompt_tokens > 0 {
        (t.cached_tokens as f64 / t.prompt_tokens as f64) * 100.0
    } else {
        0.0
    };
    println!(
        "\n\x1b[36m[Telemetry] Prompt: {} tok | Cached: {} tok ({:.1}%) | Output: {} tok | TTFT: {:.1}s | Total: {:.1}s | Est. Cost: ${:.4}\x1b[0m",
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
  <title>Omniscience — SubQ Savant 1.4 Forensic Console</title>
  <style>
    body { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #0b0f17; color: #e2e8f0; margin: 0; padding: 24px; }
    h1 { color: #38bdf8; margin-bottom: 4px; }
    .sub { color: #94a3b8; margin-bottom: 20px; }
    .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 20px; }
    .card { background: #131a29; border: 1px solid #1e293b; border-radius: 8px; padding: 14px; }
    .num { font-size: 20px; font-weight: bold; color: #22d3ee; }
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
  <div class="sub">Zero-RAG 4M-Token Forensic Intelligence — Workspace + Deps + Git Archeology + Agent Flight Recorder</div>
  <div class="grid" id="stats"></div>
  <div class="row">
    <input id="q" value="Why does queue_dispatcher deadlock under burst load, and which commit or PR reintroduced it?" />
    <button onclick="runCompare()">Run Split-Screen Forensic Query</button>
  </div>
  <div class="split">
    <div class="card">
      <span class="badge rag">BASELINE: 512-Token Chunked Top-K RAG</span>
      <pre id="ragOut">Click "Run Split-Screen Forensic Query" to compare...</pre>
    </div>
    <div class="card">
      <span class="badge sav">OMNISCIENCE: SubQ Savant 1.4 (Full Context + Prefix Cache)</span>
      <div id="telem" class="sub"></div>
      <pre id="savOut">Ready.</pre>
    </div>
  </div>
  <script>
    async function loadStats() {
      const s = await (await fetch('/api/stats')).json();
      document.getElementById('stats').innerHTML = `
        <div class="card"><div>Layer 1: Workspace</div><div class="num">${s.workspace_tokens.toLocaleString()} tok</div></div>
        <div class="card"><div>Layer 2: Transitive Deps</div><div class="num">${s.dependency_tokens.toLocaleString()} tok</div></div>
        <div class="card"><div>Layer 3: Git Archeology</div><div class="num">${s.git_history_tokens.toLocaleString()} tok</div></div>
        <div class="card"><div>Layer 4: Agent Traces</div><div class="num">${s.agent_trace_tokens.toLocaleString()} tok</div></div>
      `;
    }
    async function runCompare() {
      document.getElementById('ragOut').textContent = 'Retrieving top-K chunks...';
      document.getElementById('savOut').textContent = 'Streaming from SubQ Savant 1.4...';
      const res = await (await fetch('/api/compare', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ question: document.getElementById('q').value })
      })).json();
      document.getElementById('ragOut').textContent = res.rag_top_chunks.join('\n\n---\n\n');
      document.getElementById('savOut').textContent = res.savant_answer;
      const t = res.telemetry;
      document.getElementById('telem').textContent =
        `Prompt: ${t.prompt_tokens} tok | Cached: ${t.cached_tokens} tok | TTFT: ${(t.ttft_ms/1000).toFixed(1)}s | Est. Cost: $${t.estimated_cost_usd.toFixed(4)}`;
    }
    loadStats();
  </script>
</body>
</html>
"#;
