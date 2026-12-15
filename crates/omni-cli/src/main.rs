mod bench;
mod source;

use anyhow::{Context, Result};
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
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
use std::sync::{Arc, RwLock};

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
        /// Repository to pack: a path, or a URL to clone first (https://, git@, ssh://, file://).
        /// Put it before --traces: everything after --traces is read as a trace file.
        #[arg(default_value = ".")]
        repo: PathBuf,
        /// Keep the clone at this directory instead of deleting it after the pack.
        #[arg(long, value_name = "DIR")]
        keep_clone: Option<PathBuf>,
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
            keep_clone,
            traces,
            max_tokens,
            out,
            no_git_history,
            no_dependencies,
        } => {
            let requested = repo.display().to_string();
            let resolved = source::resolve(&requested, keep_clone.as_deref())?;
            let repo = resolved.path();
            println!("Packing 4-layer context bundle from {}...", requested);
            let opts = PackOptions {
                max_tokens,
                include_git_history: !no_git_history,
                include_dependencies: !no_dependencies,
            };
            let bundle = build_bundle_with(repo, &traces, &opts)?;
            if out_inside_repo(repo, &out) {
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
                served: RwLock::new(Served {
                    bundle: loaded,
                    rag,
                }),
                bundle_path: bundle,
            });
            let addr = SocketAddr::from(([127, 0, 0, 1], port));
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .with_context(|| format!("could not bind {addr}"))?;
            let addr = listener.local_addr()?;
            println!("Omniscience Web Dashboard running at http://{addr}");
            let app = dashboard(state, addr.port());
            axum::serve(listener, app).await?;
        }
    }

    Ok(())
}

struct Served {
    bundle: ContextBundle,
    rag: ChunkedRagIndex,
}

struct AppState {
    served: RwLock<Served>,
    /// Where the served bundle is written when a UI pack succeeds. None for the demo.
    bundle_path: Option<PathBuf>,
}

#[derive(Deserialize)]
struct CompareRequest {
    question: String,
}

#[derive(Deserialize)]
struct PackRequest {
    url: String,
}

#[derive(Serialize)]
struct PackResponse {
    total_tokens: usize,
    prefix_sha256: String,
}

#[derive(Serialize)]
struct CompareResponse {
    rag_top_chunks: Vec<String>,
    savant_answer: String,
    telemetry: TelemetryReport,
}

fn dashboard(state: Arc<AppState>, port: u16) -> Router {
    Router::new()
        .route("/", get(ui_index))
        .route("/api/stats", get(api_stats))
        .route("/api/pack", post(api_pack))
        .route("/api/compare", post(api_compare))
        .layer(middleware::from_fn_with_state(port, local_only))
        .with_state(state)
}

/// True when a request names this dashboard as its host and, if it says where it came from,
/// comes from the dashboard's own page. /api/pack clones and reads whatever it is given and
/// /api/compare sends the bundle to a paid API, so a web page the user happens to visit must
/// not be able to drive either (DNS rebinding or a cross-site POST).
fn request_is_local(headers: &HeaderMap, port: u16) -> bool {
    let allowed = [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
    ];
    let is_allowed = |v: &str| allowed.iter().any(|h| h.eq_ignore_ascii_case(v));
    let host_ok = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(is_allowed);
    let origin_ok = match headers.get(header::ORIGIN) {
        None => true,
        Some(v) => v
            .to_str()
            .ok()
            .and_then(|o| o.strip_prefix("http://"))
            .is_some_and(is_allowed),
    };
    host_ok && origin_ok
}

async fn local_only(State(port): State<u16>, req: Request, next: Next) -> Response {
    if request_is_local(req.headers(), port) {
        next.run(req).await
    } else {
        (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "forbidden"})),
        )
            .into_response()
    }
}

async fn ui_index() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn api_stats(State(state): State<Arc<AppState>>) -> Json<LayerStats> {
    let stats = state.served.read().unwrap().bundle.stats.clone();
    Json(stats)
}

/// Clone a repository URL, pack it, and serve the result. This is the dashboard's answer to
/// "the CLI is too many steps": one field, one button.
async fn api_pack(
    State(state): State<Arc<AppState>>,
    Json(req): Json<PackRequest>,
) -> Result<Json<PackResponse>, (StatusCode, Json<serde_json::Value>)> {
    let url = req.url.trim().to_string();
    if url.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "a repository path or URL is required"})),
        ));
    }
    if !source::looks_like_url(&url) && !Path::new(&url).exists() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": format!("{url} is neither an existing path nor a repository URL"),
            })),
        ));
    }

    let packed =
        tokio::task::spawn_blocking(move || -> Result<(ContextBundle, ChunkedRagIndex)> {
            let resolved = source::resolve(&url, None)?;
            let opts = PackOptions {
                max_tokens: 3_600_000,
                include_git_history: true,
                include_dependencies: true,
            };
            let bundle = build_bundle_with(resolved.path(), &[], &opts)?;
            let rag = ChunkedRagIndex::build(&bundle.payload, bench::CHUNK_CHARS);
            Ok((bundle, rag))
        })
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": format!("the pack task failed: {e}")})),
            )
        })?
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": format!("{e:#}")})),
            )
        })?;

    let (bundle, rag) = packed;
    if let Some(path) = &state.bundle_path {
        let text = serde_json::to_string(&bundle).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": format!("could not serialize the bundle: {e}")})),
            )
        })?;
        if let Err(e) = fs::write(path, text) {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(
                    serde_json::json!({"error": format!("could not write {}: {e}", path.display())}),
                ),
            ));
        }
    }

    let response = PackResponse {
        total_tokens: bundle.stats.total_tokens,
        prefix_sha256: bundle.stats.prefix_sha256.clone(),
    };
    *state.served.write().unwrap() = Served { bundle, rag };
    Ok(Json(response))
}

async fn api_compare(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CompareRequest>,
) -> Json<CompareResponse> {
    // Read what the answer needs, then drop the lock: it must not be held across the await.
    let (rag_hits, payload) = {
        let served = state.served.read().unwrap();
        let hits: Vec<String> = served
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
        (hits, served.bundle.payload.clone())
    };

    let (savant_answer, telemetry) = match SubqConfig::from_env() {
        Ok(cfg) => stream_forensic_query(&cfg, &payload, &req.question, false)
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

const DASHBOARD_HTML: &str = include_str!("dashboard.html");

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

    fn headers(host: Option<&str>, origin: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(host) = host {
            h.insert(header::HOST, host.parse().unwrap());
        }
        if let Some(origin) = origin {
            h.insert(header::ORIGIN, origin.parse().unwrap());
        }
        h
    }

    #[test]
    fn the_dashboard_answers_only_its_own_host_and_origin() {
        for (host, origin) in [
            ("127.0.0.1:7777", None),
            ("localhost:7777", None),
            ("[::1]:7777", None),
            ("127.0.0.1:7777", Some("http://127.0.0.1:7777")),
            ("localhost:7777", Some("http://localhost:7777")),
        ] {
            assert!(
                request_is_local(&headers(Some(host), origin), 7777),
                "{host} {origin:?}"
            );
        }
        for (host, origin) in [
            (None, None),
            (Some("evil.example:7777"), None),
            (Some("127.0.0.1:8888"), None),
            (Some("127.0.0.1"), None),
            (Some("127.0.0.1:7777"), Some("http://evil.example")),
            (Some("127.0.0.1:7777"), Some("https://127.0.0.1:7777")),
            (Some("127.0.0.1:7777"), Some("null")),
            (
                Some("127.0.0.1:7777"),
                Some("http://127.0.0.1:7777.evil.example"),
            ),
        ] {
            assert!(
                !request_is_local(&headers(host, origin), 7777),
                "{host:?} {origin:?}"
            );
        }
    }

    /// Drives the real router over a socket, so the guard is known to sit in front of the
    /// pack route and not only in a helper.
    #[tokio::test]
    async fn a_rebound_or_cross_site_pack_request_is_refused_before_it_runs() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let state = Arc::new(AppState {
            served: RwLock::new(Served {
                bundle: load_ui_bundle(None).unwrap(),
                rag: ChunkedRagIndex::build("", bench::CHUNK_CHARS),
            }),
            bundle_path: None,
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, dashboard(state, port)).await });

        let status = |host: String, origin: Option<&'static str>| async move {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            let body = r#"{"url":""}"#;
            let origin = origin
                .map(|o| format!("Origin: {o}\r\n"))
                .unwrap_or_default();
            let req = format!(
                "POST /api/pack HTTP/1.1\r\nHost: {host}\r\n{origin}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            out.split_whitespace().nth(1).unwrap().to_string()
        };

        // An empty url reaches the handler and is rejected there with 400; a foreign host
        // or origin never gets that far.
        assert_eq!(status(format!("127.0.0.1:{port}"), None).await, "400");
        assert_eq!(status(format!("evil.example:{port}"), None).await, "403");
        assert_eq!(
            status(format!("127.0.0.1:{port}"), Some("http://evil.example")).await,
            "403"
        );
    }
}
