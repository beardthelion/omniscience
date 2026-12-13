# Omniscience — Zero-RAG Forensic Intelligence for Codebases, Dependencies, Git History, and Autonomous Agent Runs

Omniscience is an architectural blueprint and reference implementation for holistic codebase verification, multi-layer root cause discovery, and automated runtime provenance. It replaces chunked retrieval-augmented generation (RAG) and lossy sliding-window agent memory with full-context forensic synthesis powered by SubQ Savant 1.4 (`subq.ai/contextmax`).

## 1. Executive Summary & Core Thesis

Modern software engineering and autonomous agent deployment suffer from three critical visibility failures:

- **The Transitive Blind Spot:** Vulnerabilities, structural bottlenecks, and invariant violations reside not in high-level application code, but across complex dependency graphs (`Cargo.lock`, lockfiles, crates.io source mirrors).
- **The Temporal Blind Spot:** Architectural drift, performance regressions, and broken invariant assumptions can only be identified by cross-referencing months of commit histories, pull request discussions, and abandoned or reverted code changes.
- **The Agentic Non-Determinism Trap:** Multi-hour autonomous developer agents (OpenCode, MCP-instrumented runtimes) execute hundreds of cascading shell scripts, file rewrites, network queries, and tool invocations, quickly exhausting context windows and leading to drift, hallucinated invariants, and silent capability escalations.

### The Breakdown of Chunked RAG and Sliding Windows

- **Top-K Vector Retrieval Disconnect:** RAG computes semantic similarity over 256–512 token chunks. Because semantic similarity is decoupled from structural call graphs and multi-hop causality, vector databases fail to connect root causes (e.g., an implicit drop implementation inside an obscure transitive crate) with downstream symptoms.
- **Context Fragmentation and Boundary Oblivion:** Splitting ASTs, unified diffs, or structured JSON agent traces into arbitrary chunks destroys syntactical hierarchy, line index references, and control-flow chains.
- **Non-Deterministic Summarization Drift:** Sliding-window context strategies discard historical tool-execution outputs, stderr traces, and intermediate git checkouts, leaving models blind to actions executed hundreds of steps prior.

### The Economics of SubQ Savant 1.4

Omniscience eliminates the retrieval layer entirely. By targeting SubQ Savant 1.4, Omniscience packs up to 4,000,000 tokens of verified, deterministic workspace state directly into the model's active attention window:

- **Context Capacity:** 4,000,000 contiguous tokens.
- **Benchmark Accuracy:** 92.6% on the RULER multi-hop retrieval benchmark at full 4M-token scale.
- **Prompt Caching Economics:** At $0.01 per 1,000,000 cached input tokens, a monolithic 3,600,000-token forensic bundle costs ~$0.036 to hold in cache. Iterative forensic queries, automated sweeps, and developer question loops operate at ~$0.03–$0.04 per execution.

| Metric | Traditional Chunked RAG | Sliding Window Memory | SubQ Savant 1.4 (Omniscience) |
| :--- | :--- | :--- | :--- |
| **Max Context Budget** | 8K – 32K tokens | 32K – 128K tokens | 4,000,000 tokens |
| **Cross-Layer Reasoning** | Fails (Top-K decouples context) | Fails (Old states discarded) | Native (92.6% RULER at 4M) |
| **Line-Level Provenance** | Approximate / Lost | Lost through compression | Exact (1-indexed token map) |
| **Transitive Graph Ingestion** | Shallow embeddings only | None | Full source trees unpacked |
| **Query Cost (3.5M Working Set)** | Variable + Indexing storage | Re-summarization overhead | $0.035 – $0.040 (Cached) |

## 2. Unified Concept & Fusion of Three Capabilities

1. **Autonomous Agent Flight Recorder & Provenance Auditor:** Collects raw NDJSON event streams, MCP invocations, agent logs, subprocess outputs, exit codes, and network metadata across multi-hour runs.
2. **Cross-Repo Security & Dependency Blast-Radius Engine:** Inspects `Cargo.lock` and recursively unpacks the full source tree of direct and indirect crates to trace untrusted user input across crate boundaries into unsafe blocks or I/O sinks.
3. **Full-History Git & PR Archeology Engine:** Extracts chronological commit graphs, PR references, and unified diffs (`git log -p -U3`) to detect reverted fixes, abandoned invariants, and temporal regressions.

## 3. Four-Layer Deterministic Context Bundle Specification (`.omni`)

Default ceiling: **3,600,000 tokens**, leaving 400,000 tokens for system instructions, chain-of-thought reasoning, and structured output:

- **Layer 1: Active Workspace (`<layer_workspace>`, ~400K tokens)** — Tracked source files with 1-indexed line numbers, manifests (`Cargo.toml`, `package.json`), CI workflows, schemas, and docs.
- **Layer 2: Transitive Dependency Source Tree (`<layer_dependencies>`, ~1.2M tokens)** — Unpacked third-party crate source trees resolved via `cargo metadata`.
- **Layer 3: Full Git & PR Archeology (`<layer_git_history>`, ~1.0M tokens)** — Chronological commit graph, messages, PR references, and unified diffs (`-U3`).
- **Layer 4: Autonomous Agent Flight Recorder (`<layer_agent_traces>`, ~900K tokens)** — Raw NDJSON logs, MCP tool invocations, stdout/stderr dumps, and intermediate diffs.

## 4. CLI Commands & Local Web Dashboard

- `omni pack [REPO] --traces <FILES> --max-tokens 3600000 --out bundle.omni`
- `omni ask "<QUESTION>" --bundle bundle.omni`
- `omni audit --bundle bundle.omni` (3-pass automated forensic sweep: Taint, Temporal Regressions, Agent Drift)
- `omni bench [--live]` (Runs 5 planted cross-layer multi-hop needles comparing Chunked RAG vs. SubQ Savant 1.4)
- `omni ui --bundle bundle.omni --port 9998` (Embedded Axum web dashboard with 4-layer token map, live cache telemetry, and RAG vs. Savant split view)

## 5. Multi-Hop Evaluation Suite (5 Planted Cross-Layer Needles)

1. **The Reverted Deadlock (Layer 1 <-> Layer 3):** PR #412 fixed an async lock-ordering deadlock; PR #589 accidentally reverted it during a merge; current code reproduces the deadlock under load.
2. **The Transitive CVE Reachability (Layer 1 <-> Layer 2):** User-supplied header length flows through workspace middleware into an `unsafe` buffer copy 3 crates deep in transitive dependencies.
3. **The Silent Capability Escalation (Layer 4 <-> Layer 1):** Agent probes cloud instance metadata (`169.254.169.254`) in step 112 and silently injects an external webhook into `.github/workflows/deploy.yml` in step 389.
4. **The Ghost Configuration (Layer 4 <-> Layer 3):** `MAX_CONCURRENT_DRAIN` validation was stripped in an old commit while runtime fallback remained; an agent overrides it with an unsafe value from stale docs.
5. **The Cross-Crate Retry Storm (Layer 1 + Layer 2 + Layer 4):** Workspace HTTP client configures 3 retries around a payment crate that internally executes 3 retries, causing a 9x retry storm observed in agent integration test logs.
