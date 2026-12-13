use anyhow::{Context, Result, bail};
use futures::StreamExt;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use std::time::{Duration, Instant};

const SYSTEM_PROMPT: &str = "\
You are Omniscience, a zero-RAG forensic software intelligence engine powered by SubQ Savant 1.4. \
You hold the repository's active workspace, transitive dependency source trees, chronological git history, \
and raw autonomous agent execution logs simultaneously in context. \
Every claim MUST cite exact anchors: `[file:line]`, `[crate@version:file]`, `[commit:<sha>]`, or `[step_<n>]`. \
Trace multi-hop causal chains across all four layers without guessing.";

#[derive(Debug, Clone)]
pub struct SubqConfig {
    pub api_key: String,
    pub base_url: String,
    pub model: String,
}

impl SubqConfig {
    pub fn from_env() -> Result<Self> {
        let api_key = std::env::var("SUBQ_API_KEY")
            .context("SUBQ_API_KEY environment variable must be set")?;
        let base_url = std::env::var("SUBQ_BASE_URL")
            .unwrap_or_else(|_| "https://api.subq.ai/v1".to_string());
        let model = std::env::var("SUBQ_MODEL")
            .unwrap_or_else(|_| "subq-savant-1.4".to_string());
        Ok(Self {
            api_key,
            base_url,
            model,
        })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TelemetryReport {
    pub prompt_tokens: u64,
    pub cached_tokens: u64,
    pub completion_tokens: u64,
    pub ttft_ms: u64,
    pub total_duration_ms: u64,
    pub estimated_cost_usd: f64,
}

impl TelemetryReport {
    /// SubQ Savant 1.4 pricing: $0.10/1M uncached input, $0.01/1M cached input, $0.50/1M output.
    pub fn compute_cost(&mut self) {
        let uncached = self.prompt_tokens.saturating_sub(self.cached_tokens) as f64;
        let cached = self.cached_tokens as f64;
        let output = self.completion_tokens as f64;
        self.estimated_cost_usd =
            (uncached * 0.10 + cached * 0.01 + output * 0.50) / 1_000_000.0;
    }
}

#[derive(Serialize)]
struct ChatRequest<'a> {
    model: &'a str,
    messages: Vec<Message<'a>>,
    stream: bool,
    stream_options: StreamOptions,
}

#[derive(Serialize)]
struct StreamOptions {
    include_usage: bool,
}

#[derive(Serialize)]
struct Message<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Deserialize)]
struct StreamChunk {
    choices: Option<Vec<ChoiceDelta>>,
    usage: Option<UsageStats>,
}

#[derive(Deserialize)]
struct ChoiceDelta {
    delta: DeltaContent,
}

#[derive(Deserialize)]
struct DeltaContent {
    content: Option<String>,
    reasoning_content: Option<String>,
}

#[derive(Deserialize)]
struct UsageStats {
    prompt_tokens: Option<u64>,
    completion_tokens: Option<u64>,
    prompt_tokens_details: Option<PromptTokenDetails>,
}

#[derive(Deserialize)]
struct PromptTokenDetails {
    cached_tokens: Option<u64>,
}

pub async fn stream_forensic_query(
    cfg: &SubqConfig,
    static_bundle: &str,
    question: &str,
    echo_stdout: bool,
) -> Result<(String, TelemetryReport)> {
    let client = Client::builder()
        .timeout(Duration::from_secs(600))
        .build()?;

    // Keep the 3.5M-token bundle strictly at the start of the user prompt for 100% prefix cache hits.
    let user_prompt = format!("{static_bundle}\n\n<forensic_query>\n{question}\n</forensic_query>");

    let req_body = ChatRequest {
        model: &cfg.model,
        messages: vec![
            Message {
                role: "system",
                content: SYSTEM_PROMPT,
            },
            Message {
                role: "user",
                content: &user_prompt,
            },
        ],
        stream: true,
        stream_options: StreamOptions {
            include_usage: true,
        },
    };

    let start = Instant::now();
    let url = format!("{}/chat/completions", cfg.base_url.trim_end_matches('/'));
    let resp = client
        .post(&url)
        .bearer_auth(&cfg.api_key)
        .json(&req_body)
        .send()
        .await
        .context("Failed to connect to SubQ API")?;

    if !resp.status().is_success() {
        let status = resp.status();
        let err_text = resp.text().await.unwrap_or_default();
        bail!("SubQ API error ({status}): {err_text}");
    }

    let mut stream = resp.bytes_stream();
    let mut full_answer = String::new();
    let mut telemetry = TelemetryReport::default();
    let mut first_token_seen = false;
    let mut in_reasoning = false;
    let mut line_buf = String::new();

    while let Some(chunk) = stream.next().await {
        let bytes = chunk?;
        line_buf.push_str(&String::from_utf8_lossy(&bytes));

        while let Some(newline_idx) = line_buf.find('\n') {
            let line = line_buf[..newline_idx].trim().to_string();
            line_buf.drain(..=newline_idx);

            let Some(data) = line.strip_prefix("data: ") else {
                continue;
            };
            if data == "[DONE]" {
                continue;
            }

            let Ok(parsed) = serde_json::from_str::<StreamChunk>(data) else {
                continue;
            };

            if let Some(usage) = parsed.usage {
                telemetry.prompt_tokens = usage.prompt_tokens.unwrap_or(0);
                telemetry.completion_tokens = usage.completion_tokens.unwrap_or(0);
                telemetry.cached_tokens = usage
                    .prompt_tokens_details
                    .and_then(|d| d.cached_tokens)
                    .unwrap_or(0);
            }

            if let Some(choices) = parsed.choices {
                for choice in choices {
                    if let Some(reasoning) = choice.delta.reasoning_content {
                        if !first_token_seen {
                            telemetry.ttft_ms = start.elapsed().as_millis() as u64;
                            first_token_seen = true;
                        }
                        if echo_stdout {
                            if !in_reasoning {
                                print!("\x1b[90m[thinking] ");
                                in_reasoning = true;
                            }
                            print!("{reasoning}");
                            io::stdout().flush().ok();
                        }
                    }

                    if let Some(text) = choice.delta.content {
                        if !first_token_seen {
                            telemetry.ttft_ms = start.elapsed().as_millis() as u64;
                            first_token_seen = true;
                        }
                        if echo_stdout {
                            if in_reasoning {
                                println!("\x1b[0m\n");
                                in_reasoning = false;
                            }
                            print!("{text}");
                            io::stdout().flush().ok();
                        }
                        full_answer.push_str(&text);
                    }
                }
            }
        }
    }

    if echo_stdout {
        if in_reasoning {
            print!("\x1b[0m");
        }
        println!();
    }

    telemetry.total_duration_ms = start.elapsed().as_millis() as u64;
    telemetry.compute_cost();
    Ok((full_answer, telemetry))
}
