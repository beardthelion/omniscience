# Omniscience: forensic context bundles for SubQ Savant 1.4

Omniscience packs a repository, its dependency source, its git history and agent logs into one XML bundle and asks a long-context model questions about the whole thing. This document describes the bundle and the tools. Figures attributed to SubQ come from SubQ's own materials (subq.ai/contextmax) and are not verified here.

## 1. Why

- **Transitive blind spot:** bugs can sit in dependency source that application code reaches.
- **Temporal blind spot:** regressions show up by comparing current code with reverted or abandoned changes in history.
- **Agent drift:** long agent runs leave logs that are hard to audit by hand.

Chunked retrieval can answer many such questions, and a good retriever finds a lot of them. The cases that suit a single long context are those where the evidence is spread over layers and the right keywords are not obvious from the question. Whether Savant does better than a strong retriever on real repositories is untested here; see the benchmark section for what is measured.

## 2. SubQ figures (per SubQ, unverified here)

- Context window of up to 4,000,000 tokens.
- A reported 92.6% on the RULER benchmark at that scale.
- Cached input priced at about $0.01 per million tokens, uncached about $0.10, output about $0.50. The CLI uses these as assumed rates for its cost estimate and labels it that way.

Prefix caching only helps if the provider caches the repeated prefix. The CLI keeps the bundle first and the question last so the prefix is byte-identical between queries, and prints the cached-token count the API reports.

## 3. Bundle format

The default requested limit is 3,600,000 tokens. The packer fills to 95% of the request (the margin covers tokenizer differences; tokens are counted with o200k_base). Layer shares of that ceiling, after the wrapper:

| Layer | Element | Share | Contents |
| :--- | :--- | :--- | :--- |
| 4 | `<layer_agent_traces>` | 25% | NDJSON steps, one per line, anchored `step_<n>` by source line |
| 1 | `<layer_workspace>` | 12% | Source, manifests, tests, config, docs; numbered lines |
| 3 | `<layer_git_history>` | 29% | Newest commits first until the budget ends, emitted oldest to newest; `history_window` states what was left out |
| 2 | `<layer_dependencies>` | 34% | Whole crates from `cargo metadata --locked --filter-platform <host>`, normal edges only, ordered by depth then workspace use |

Layers are filled in the order of the table, and unused budget carries forward to the layers after it. Omitted files and crates are listed in `truncation` elements. Contents are CDATA; attributes are escaped. Secret-looking files are skipped and secret patterns in diffs are redacted. Paths are repo-relative or base names.

Errors, not silent fallbacks: missing repo, missing trace file, unexpanded glob, a directory given as a trace, and a zero or tiny token budget.

## 4. CLI

- `omni pack [REPO] [--traces <FILES>...] [--max-tokens N] [--out FILE] [--no-git-history] [--no-dependencies]`
- `omni ask "<QUESTION>" --bundle FILE`
- `omni audit --bundle FILE` (three sweeps: taint, temporal regressions, agent drift)
- `omni bench [--live]`
- `omni ui [--bundle FILE] [--port N]` (127.0.0.1 only; a given bundle path must exist)

## 5. Benchmark

Five planted scenarios, built with the packer's own emitters so the anchors look like real bundle content, hidden among filler and distractors:

1. **Reverted deadlock** (workspace, git): a fix is reverted in a later commit; current code has the old lock order.
2. **Transitive reachability** (workspace, dependencies): a header length reaches an unchecked copy in a dependency crate.
3. **Capability escalation** (traces, workspace): a metadata probe at one step and a CI workflow edit at a later one.
4. **Ghost configuration** (traces, git): a validation stripped in a commit and a later override.
5. **Retry storm** (workspace, dependencies, traces): three retries in the client around a crate that also retries three times.

Each scenario has three anchors. The offline table scores a BM25 top-5 over about 2048-character structure-aware chunks, judged on the retrieved chunks themselves, with no padding of the result list. It also shows the smallest k that covers all anchors. With `--live`, the Savant column scores whether the answer cites each anchor. Limits: the suite is synthetic, written by the same author as the queries, and the baseline is lexical only.
