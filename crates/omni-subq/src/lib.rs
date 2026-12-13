use anyhow::{Context, Result, bail};
use futures::StreamExt;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use std::time::{Duration, Instant};

const SYSTEM_PROMPT: &str = "\
You are Omniscience, a forensic software analysis assistant. \
The user message holds one repository bundle: workspace source, dependency source for the host-linked Cargo crates, \
git history and agent execution logs, followed by the question. \
Cite anchors for every claim: `[path:line]` for workspace and dependency files (lines are numbered in the bundle), \
`[commit:<sha>]`, or `[step_<n>]` for agent trace steps. \
Lines inside a commit diff are not numbered and `@@` hunk positions are not file lines: for a file that is only in the git history, cite `[commit:<sha>]` and the path, never `path:line`. \
The bundle is a bounded selection. Elements named truncation or history_window, and comments inside a layer, say what was left out. \
If an answer may depend on omitted material, say so instead of guessing. \
Secret-looking values were replaced with [REDACTED ...] markers. \
Trace causal chains across layers without guessing.";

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
        let base_url =
            std::env::var("SUBQ_BASE_URL").unwrap_or_else(|_| "https://api.subq.ai/v1".to_string());
        let model = std::env::var("SUBQ_MODEL").unwrap_or_else(|_| "subq-savant-1.4".to_string());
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
    /// Estimate at assumed rates of $0.10/1M uncached input, $0.01/1M cached input and $0.50/1M output.
    /// These rates are not verified against SubQ billing; check their current price list before relying on the figure.
    pub fn compute_cost(&mut self) {
        let uncached = self.prompt_tokens.saturating_sub(self.cached_tokens) as f64;
        let cached = self.cached_tokens as f64;
        let output = self.completion_tokens as f64;
        self.estimated_cost_usd = (uncached * 0.10 + cached * 0.01 + output * 0.50) / 1_000_000.0;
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
    error: Option<serde_json::Value>,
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

/// The bundle first, the question last.
pub fn build_user_prompt(static_bundle: &str, question: &str) -> String {
    format!("{static_bundle}\n\n<forensic_query>\n{question}\n</forensic_query>")
}

/// Retry-After when the API sends a usable one, else a minute per attempt.
fn retry_delay(retry_after: Option<&str>, attempt: u32) -> u64 {
    retry_after
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|s| s.clamp(1, 300))
        .unwrap_or(60 * u64::from(attempt))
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

    // The bundle leads the user message and only the question varies, so repeated queries share a byte-identical
    // prefix. Whether the provider caches that prefix, and how much, is reported in the usage telemetry.
    let user_prompt = build_user_prompt(static_bundle, question);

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
    const MAX_ATTEMPTS: u32 = 3;
    let mut attempt = 1;
    let resp = loop {
        let resp = client
            .post(&url)
            .bearer_auth(&cfg.api_key)
            .json(&req_body)
            .send()
            .await
            .context("Failed to connect to SubQ API")?;
        let status = resp.status();
        // A 429 here is the per-minute input-token limit, which a short pause will not clear.
        if (status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error())
            && attempt < MAX_ATTEMPTS
        {
            let delay = retry_delay(
                resp.headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()),
                attempt,
            );
            let body = resp.text().await.unwrap_or_default();
            eprintln!(
                "warning: SubQ API error ({status}), retrying in {delay}s (attempt {attempt} of {MAX_ATTEMPTS}): {}",
                body.chars().take(200).collect::<String>()
            );
            tokio::time::sleep(Duration::from_secs(delay)).await;
            attempt += 1;
            continue;
        }
        break resp;
    };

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
    let mut saw_usage = false;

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
                saw_usage = true;
                telemetry.prompt_tokens = usage.prompt_tokens.unwrap_or(0);
                telemetry.completion_tokens = usage.completion_tokens.unwrap_or(0);
                telemetry.cached_tokens = usage
                    .prompt_tokens_details
                    .and_then(|d| d.cached_tokens)
                    .unwrap_or(0);
            }

            if let Some(error) = parsed.error {
                bail!(
                    "SubQ stream error: {}",
                    error.to_string().chars().take(500).collect::<String>()
                );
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
    // A stream that ends without content is a failure, not an empty answer: report it loudly.
    if full_answer.trim().is_empty() {
        bail!(
            "SubQ returned no answer text (prompt tokens reported: {}, {} ms)",
            telemetry.prompt_tokens,
            telemetry.total_duration_ms
        );
    }
    if !saw_usage {
        eprintln!(
            "warning: SubQ sent no usage block, so token counts and cost are zero, not measured"
        );
    }
    Ok((full_answer, telemetry))
}

#[cfg(test)]
mod tests {
    use super::retry_delay;

    #[test]
    fn retry_delay_honours_retry_after_within_bounds() {
        assert_eq!(retry_delay(Some("7"), 1), 7);
        assert_eq!(retry_delay(Some("0"), 1), 1);
        assert_eq!(retry_delay(Some("9999"), 1), 300);
        // An HTTP-date Retry-After is not a number of seconds: fall back to the backoff.
        assert_eq!(retry_delay(Some("Wed, 21 Oct 2015 07:28:00 GMT"), 1), 60);
        assert_eq!(retry_delay(None, 2), 120);
    }
    use super::*;

    #[test]
    fn repeated_queries_share_the_bundle_as_a_byte_identical_prefix() {
        let bundle = "<layer_workspace>x</layer_workspace>";
        let (a, b) = (
            build_user_prompt(bundle, "first?"),
            build_user_prompt(bundle, "second?"),
        );
        assert!(a.starts_with(bundle) && b.starts_with(bundle));
        assert!(a.ends_with("first?\n</forensic_query>"));
    }

    #[test]
    fn cost_is_computed_from_the_assumed_rates() {
        let mut t = TelemetryReport {
            prompt_tokens: 2_000_000,
            cached_tokens: 1_000_000,
            completion_tokens: 1_000_000,
            ..Default::default()
        };
        t.compute_cost();
        assert!(
            (t.estimated_cost_usd - 0.61).abs() < 1e-9,
            "{}",
            t.estimated_cost_usd
        );
    }

    #[test]
    fn the_system_prompt_names_truncation_and_makes_no_marketing_claims() {
        assert!(SYSTEM_PROMPT.contains("truncation") && SYSTEM_PROMPT.contains("history_window"));
        assert!(!SYSTEM_PROMPT.contains("zero-RAG"));
        assert!(SYSTEM_PROMPT.contains("hunk positions are not file lines"));
    }
}
