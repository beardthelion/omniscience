//! A lexical retrieval baseline: structure-aware chunks scored with BM25.
//!
//! Chunks never span a file, crate, commit or trace boundary, and each chunk carries the
//! path, crate, commit or trace it came from, which is both indexed and shown to the reader.
//! That is what a competent RAG pipeline does. It is still purely lexical: no embeddings, no
//! reranker, no query rewriting. A dense or hybrid retriever would do better than this, so a
//! win over it is not a win over RAG in general.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

const K1: f64 = 1.2;
const B: f64 = 0.75;

const STOPWORDS: &[&str] = &[
    "the", "and", "why", "does", "did", "which", "any", "can", "under", "was", "for", "from",
    "with", "that", "this", "what", "how", "are", "has", "have", "into", "via", "its", "not",
    "but",
];

/// Where a chunk came from in the bundle.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkContext {
    pub layer: String,
    pub file: Option<String>,
    pub krate: Option<(String, String)>,
    pub commit: Option<String>,
    pub trace: Option<String>,
}

impl ChunkContext {
    /// One-line description prefixed to the chunk when it is indexed and shown.
    pub fn header(&self) -> String {
        let mut parts = vec![self.layer.clone()];
        if let Some((n, v)) = &self.krate {
            parts.push(format!("crate {n}@{v}"));
        }
        if let Some(f) = &self.file {
            parts.push(format!("file {f}"));
        }
        if let Some(c) = &self.commit {
            parts.push(format!("commit {c}"));
        }
        if let Some(t) = &self.trace {
            parts.push(format!("trace {t}"));
        }
        format!("[{}]", parts.join(" | "))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Chunk {
    pub id: usize,
    pub context: ChunkContext,
    pub text: String,
    #[serde(skip)]
    tf: HashMap<String, u32>,
    #[serde(skip)]
    len: usize,
}

impl Chunk {
    /// The chunk as a reader sees it: context header, then text.
    pub fn render(&self) -> String {
        format!("{}\n{}", self.context.header(), self.text)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetrievalResult {
    pub chunk_id: usize,
    pub layer: String,
    pub score: f64,
    /// The full chunk, header included.
    pub text: String,
    /// The first 420 characters, for compact display.
    pub snippet: String,
}

pub struct ChunkedRagIndex {
    pub chunks: Vec<Chunk>,
    idf: HashMap<String, f64>,
    avg_len: f64,
}

/// Lowercased identifier-ish terms; snake_case words are indexed whole and split.
pub fn terms(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.split(|c: char| !c.is_alphanumeric() && c != '_') {
        if raw.len() < 2 {
            continue;
        }
        let lower = raw.to_ascii_lowercase();
        if lower.contains('_') {
            for part in lower
                .split('_')
                .filter(|p| p.len() >= 2 && !STOPWORDS.contains(p))
            {
                out.push(part.to_string());
            }
        }
        if !STOPWORDS.contains(&lower.as_str()) {
            out.push(lower);
        }
    }
    out
}

fn attr(line: &str, name: &str) -> Option<String> {
    let key = format!("{name}=\"");
    let start = line.find(&key)? + key.len();
    let end = line[start..].find('"')? + start;
    Some(
        line[start..end]
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&"),
    )
}

struct Builder {
    chunks: Vec<Chunk>,
    ctx: ChunkContext,
    buf: String,
}

impl Builder {
    fn flush(&mut self) {
        let structural = |l: &str| {
            [
                "<layer_",
                "</layer_",
                "<crate ",
                "</crate>",
                "<omniscience",
                "</omniscience",
            ]
            .iter()
            .any(|p| l.starts_with(p))
        };
        if self
            .buf
            .lines()
            .all(|l| l.trim().is_empty() || structural(l))
        {
            self.buf.clear();
            return;
        }
        let text = std::mem::take(&mut self.buf);
        let mut tf: HashMap<String, u32> = HashMap::new();
        let mut len = 0;
        for t in terms(&self.ctx.header()).into_iter().chain(terms(&text)) {
            *tf.entry(t).or_insert(0) += 1;
            len += 1;
        }
        self.chunks.push(Chunk {
            id: self.chunks.len(),
            context: self.ctx.clone(),
            text,
            tf,
            len,
        });
    }
}

impl ChunkedRagIndex {
    pub fn build(bundle_payload: &str, chunk_chars: usize) -> Self {
        let mut b = Builder {
            chunks: Vec::new(),
            ctx: ChunkContext {
                layer: "unknown".into(),
                ..Default::default()
            },
            buf: String::new(),
        };
        for line in bundle_payload.lines() {
            let opening_layer = line
                .strip_prefix("<layer_")
                .and_then(|r| r.strip_suffix('>'));
            let entering = opening_layer.is_some()
                || line.starts_with("<file path=\"")
                || line.starts_with("<dep_file path=\"")
                || line.starts_with("<crate ")
                || line.starts_with("<commit sha=\"")
                || line.starts_with("<trace_log source=\"");
            if entering {
                b.flush();
            }
            if let Some(name) = opening_layer {
                b.ctx = ChunkContext {
                    layer: format!("layer_{name}"),
                    ..Default::default()
                };
            } else if line.starts_with("<file path=\"") || line.starts_with("<dep_file path=\"") {
                b.ctx.file = attr(line, "path");
            } else if line.starts_with("<crate ") {
                b.ctx.krate = attr(line, "name").zip(attr(line, "version"));
                b.ctx.file = None;
            } else if line.starts_with("<commit sha=\"") {
                b.ctx.commit = attr(line, "sha");
            } else if line.starts_with("<trace_log source=\"") {
                b.ctx.trace = attr(line, "source");
            }
            b.buf.push_str(line);
            b.buf.push('\n');

            let leaving_file = line.ends_with("</file>") || line.ends_with("</dep_file>");
            if leaving_file
                || line.starts_with("</crate>")
                || line.ends_with("</commit>")
                || line.ends_with("</trace_log>")
            {
                b.flush();
                if leaving_file {
                    b.ctx.file = None;
                }
                if line.starts_with("</crate>") {
                    b.ctx.krate = None;
                }
                if line.ends_with("</commit>") {
                    b.ctx.commit = None;
                }
                if line.ends_with("</trace_log>") {
                    b.ctx.trace = None;
                }
            } else if b.buf.len() >= chunk_chars {
                b.flush();
            }
        }
        b.flush();

        let n = b.chunks.len() as f64;
        let mut df: HashMap<&str, usize> = HashMap::new();
        for c in &b.chunks {
            for t in c.tf.keys() {
                *df.entry(t.as_str()).or_insert(0) += 1;
            }
        }
        let idf = df
            .into_iter()
            .map(|(t, d)| {
                (
                    t.to_string(),
                    (1.0 + (n - d as f64 + 0.5) / (d as f64 + 0.5)).ln(),
                )
            })
            .collect();
        let avg_len = if b.chunks.is_empty() {
            1.0
        } else {
            b.chunks.iter().map(|c| c.len as f64).sum::<f64>() / n
        };
        Self {
            chunks: b.chunks,
            idf,
            avg_len,
        }
    }

    fn score(&self, chunk: &Chunk, query_terms: &HashSet<String>) -> f64 {
        let norm = 1.0 - B + B * chunk.len as f64 / self.avg_len;
        query_terms
            .iter()
            .filter_map(|t| {
                let tf = *chunk.tf.get(t)? as f64;
                Some(self.idf.get(t)? * tf * (K1 + 1.0) / (tf + K1 * norm))
            })
            .sum()
    }

    /// The `k` best chunks with a positive score, best first. Chunks that share no term with
    /// the query are never returned, so top-k is not padded with unrelated text.
    pub fn top_chunks(&self, query: &str, k: usize) -> Vec<(&Chunk, f64)> {
        let q: HashSet<String> = terms(query).into_iter().collect();
        let mut scored: Vec<(&Chunk, f64)> = self
            .chunks
            .iter()
            .map(|c| (c, self.score(c, &q)))
            .filter(|(_, s)| *s > 0.0)
            .collect();
        scored.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.0.id.cmp(&b.0.id))
        });
        scored.truncate(k);
        scored
    }

    pub fn top_k(&self, query: &str, k: usize) -> Vec<RetrievalResult> {
        self.top_chunks(query, k)
            .into_iter()
            .map(|(c, score)| {
                let text = c.render();
                RetrievalResult {
                    chunk_id: c.id,
                    layer: c.context.layer.clone(),
                    score,
                    snippet: text.chars().take(420).collect(),
                    text,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use omni_packer::xml::{commit_block, crate_open, dep_file_block, file_block, trace_block};

    fn payload() -> String {
        let mut p = String::from("<omniscience_context_bundle>\n<layer_workspace>\n");
        p.push_str(&file_block(
            "src/a.rs",
            "fn alpha() {}\nfn beta_gamma() {}\n",
        ));
        p.push_str(&file_block("src/b.rs", "fn unrelated() {}\n"));
        p.push_str("</layer_workspace>\n<layer_dependencies>\n");
        p.push_str(&crate_open("fastbuf", "0.3.1", 1, 3, 0));
        p.push_str(&dep_file_block(
            "src/lib.rs",
            "unsafe fn copy_raw_unchecked() {}\n",
        ));
        p.push_str("</crate>\n</layer_dependencies>\n<layer_git_history>\n");
        p.push_str(&commit_block(
            &"a".repeat(40),
            &format!("===COMMIT {} | d | a | lock fix===\ndiff", "a".repeat(40)),
        ));
        p.push_str("</layer_git_history>\n<layer_agent_traces>\n");
        p.push_str(&trace_block(
            "run.ndjson",
            &[(1, "{\"a\":1}".into()), (2, "{\"b\":2}".into())],
        ));
        p.push_str("</layer_agent_traces>\n</omniscience_context_bundle>\n");
        p
    }

    #[test]
    fn chunks_follow_bundle_structure_and_keep_their_origin() {
        let idx = ChunkedRagIndex::build(&payload(), 2048);
        let find = |f: &dyn Fn(&ChunkContext) -> bool| {
            idx.chunks.iter().find(|c| f(&c.context)).expect("chunk")
        };
        assert_eq!(
            find(&|c| c.file.as_deref() == Some("src/b.rs"))
                .context
                .layer,
            "layer_workspace"
        );
        let dep = find(&|c| c.krate.is_some());
        assert_eq!(dep.context.krate, Some(("fastbuf".into(), "0.3.1".into())));
        assert_eq!(dep.context.file.as_deref(), Some("src/lib.rs"));
        assert!(find(&|c| c.commit.is_some()).context.commit.as_deref() == Some(&"a".repeat(40)));
        assert_eq!(
            find(&|c| c.trace.is_some()).context.trace.as_deref(),
            Some("run.ndjson")
        );
        assert!(idx.chunks.iter().all(|c| !(c.context.file.is_some()
            && c.text.contains("<file path=\"src/b.rs\"")
            && c.context.file.as_deref() != Some("src/b.rs"))));
    }

    #[test]
    fn long_files_are_split_but_stay_attributed() {
        let body: String = (0..400).map(|i| format!("let v{i} = {i};\n")).collect();
        let idx = ChunkedRagIndex::build(&file_block("src/long.rs", &body), 1000);
        assert!(idx.chunks.len() > 3);
        assert!(
            idx.chunks
                .iter()
                .all(|c| c.context.file.as_deref() == Some("src/long.rs"))
        );
        assert!(idx.chunks.iter().all(|c| c.text.len() < 1000 + 80));
    }

    #[test]
    fn bm25_ranks_matching_chunks_and_uses_path_context() {
        let idx = ChunkedRagIndex::build(&payload(), 2048);
        let top = idx.top_k("copy_raw_unchecked", 3);
        assert_eq!(top[0].layer, "layer_dependencies");
        assert!(
            top[0]
                .text
                .starts_with("[layer_dependencies | crate fastbuf@0.3.1 | file src/lib.rs]")
        );
        // The header is indexed: a query on the file name alone finds the file.
        assert_eq!(
            idx.top_chunks("b.rs", 1)[0].0.context.file.as_deref(),
            Some("src/b.rs")
        );
        // snake_case is split.
        assert!(!idx.top_k("gamma", 1).is_empty());
    }

    #[test]
    fn top_k_is_never_padded_with_zero_score_chunks() {
        let idx = ChunkedRagIndex::build(&payload(), 2048);
        assert!(idx.chunks.len() >= 5);
        let hits = idx.top_k("alpha", 5);
        assert_eq!(hits.len(), 1, "only one chunk mentions alpha");
        assert!(hits.iter().all(|h| h.score > 0.0));
        assert!(idx.top_k("zzzzqqq nonexistent", 5).is_empty());
        assert!(
            idx.top_k("the and why", 5).is_empty(),
            "stopwords alone retrieve nothing"
        );
    }

    #[test]
    fn rare_terms_outweigh_common_ones() {
        let mut p = String::new();
        for i in 0..20 {
            p.push_str(&file_block(
                &format!("src/c{i}.rs"),
                "common common common\n",
            ));
        }
        p.push_str(&file_block("src/rare.rs", "common needle_term\n"));
        let idx = ChunkedRagIndex::build(&p, 2048);
        assert_eq!(
            idx.top_chunks("common needle_term", 1)[0]
                .0
                .context
                .file
                .as_deref(),
            Some("src/rare.rs")
        );
    }
}
