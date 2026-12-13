# Omniscience

> **Zero-RAG Forensic Intelligence for Codebases, Dependencies, Git History, and Autonomous Agent Runs**

Built for **SubQ ContextMax** (`#BuiltWithSavant`) and powered by **SubQ Savant 1.4** (`subq-savant-1.4`).

## How Omniscience Uses SubQ Savant 1.4

Omniscience eliminates chunked vector RAG and lossy context compaction by compiling a project's complete ground truth—active workspace source, transitive `Cargo.lock` dependency trees, full chronological git history, and raw autonomous agent flight logs—into a deterministic, cache-aligned **3.5M-token Context Bundle** (`.omni`).

1. **Single-Pass 4M-Token Ingestion:** `omni-packer` packs all four layers into a contiguous XML-delimited context window with 1-indexed line numbers, crate versions, commit hashes, and step anchors so `subq-savant-1.4` can perform cross-boundary multi-hop reasoning in one request.
2. **Prefix Prompt Caching (`$0.01/1M` cached input):** `omni-subq` places the static 3.5M-token bundle strictly at the prefix of the prompt so subsequent queries, multi-pass forensic audits (`omni audit`), and interactive UI lookups reuse SubQ's KV/sparse-attention cache at ~$0.035 per query.
3. **Zero-RAG vs. Chunked RAG Verification:** `omni bench` runs 5 planted cross-layer multi-hop needle scenarios side-by-side against a local 512-token top-K cosine RAG baseline (`omni-rag-baseline`) to verify multi-hop citation accuracy.

## Quickstart

```bash
export SUBQ_API_KEY="your_subq_key"

# 1. Pack a repository + Cargo.lock deps + git history + agent NDJSON logs
cargo run --release --bin omni -- pack /path/to/repo --traces ./logs/*.ndjson

# 2. Ask a cross-layer question (warms prefix cache on pass 1, ~$0.035/query after)
cargo run --release --bin omni -- ask "Did any agent step touch code paths tied to previously reverted commits?"

# 3. Run the 3-pass automated forensic sweep (Taint, Temporal Regressions, Agent Drift)
cargo run --release --bin omni -- audit

# 4. Run the built-in 5-needle multi-hop benchmark (SubQ Savant 1.4 vs. Chunked RAG)
cargo run --release --bin omni -- bench --live

# 5. Launch the local interactive web dashboard (http://127.0.0.1:9998)
cargo run --release --bin omni -- ui --bundle bundle.omni
```

## License

MIT
