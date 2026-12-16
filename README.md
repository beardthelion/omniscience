# Omniscience

A Rust tool that packs a repository, its host-linked Cargo dependencies, its git history and agent run logs into one XML context bundle (`.omni`), then sends that bundle in a single request to SubQ Savant 1.4 (`subq-savant-1.4`) for cross-layer forensic questions. Built for SubQ ContextMax.

## 3.4M tokens of a real repository, one request

On 2026-12-13, on a 4-vCPU Linux box, Omniscience packed `Twigpine/node` (a Rust workspace: 783 commits, 326 files, 626 dependency crates) into a 3,419,809-token bundle and asked SubQ Savant 1.4 questions about it, the whole bundle in each request.

The answers were checkable. Asked what changed in one file over the last 30 commits, the model named the only commit that touched it (`f92c6564`) and the current line numbers of three functions, which `git log` and `grep` confirm. That answer needs the git history and the current workspace together.

| | |
| :--- | :--- |
| Pack at the default limit | 3,419,809 tokens, 49.5 s, 155 MiB peak RSS |
| First question | 3,591,684 prompt tokens, 98.3 s to first token, 215.8 s total |
| Second question, same bundle | 0 cached tokens, 168.9 s to first token |
| Third question, same bundle, later | 3,591,680 of 3,591,685 cached (100%), 15.5 s to first token, 114.2 s total |
| Second question, a 500k bundle | 496,468 prompt tokens, 100% cached, 3.4 s to first token |

At SubQ's listed rates ($0.10 per 1M input tokens, $0.01 per 1M cached, $0.50 per 1M output) that is about $0.36 per question at 3.59M tokens uncached. The first two questions came back with nothing cached, a later one was fully cached at about $0.04, so the cache at that size is real but not dependable right after a call. At 500k the repeat was fully cached, about $0.006. Asked at 500k about peer authentication, the model answered what it could and named the files that had been truncated out of the bundle.

`docs/DEMO.md` has the commands behind these numbers.

## Why retrieval can't do this

The questions Omniscience is for span layers. "What changed in this file over the last 30 commits, and what does the code look like now" needs the git history and the current workspace in the same view; "is this vulnerable crate reachable from our code" needs the workspace and the dependency source together. A retriever returns the chunks that share words with the question, and the chunk that closes the case often shares none. The benchmark below shows it: the two scenarios BM25 misses are the ones whose anchors sit in a different layer from the question's words (a trace step plus a CI workflow line for Silent Capability Escalation; a workspace line plus a dependency crate version for Cross-Crate Retry Storm). Savant, reading the whole bundle, cited every anchor in all five. That is the long-context use the entry rests on: one request over workspace, dependencies, history and traces at once, at a size (3.4M tokens) no small-context model can take.

The clip below shows the pack-then-ask flow on this repository packed into its own 3.4M-token bundle.

![Terminal demo: omni pack, then a live question over the bundle](docs/media/demo.gif)

[`demo.mp4`](docs/media/demo.mp4) is the same recording at full quality.

`omni ui` opens the dashboard below on 127.0.0.1 ([`ui.mp4`](docs/media/ui.mp4) shows it in motion).

![Omniscience dashboard: layer composition with coverage bars, question, and the baseline beside Savant](docs/media/ui.png)

Status: the packer, the offline benchmark and the CLI are tested. The SubQ calls are not exercised by the test suite; they need your own `SUBQ_API_KEY`. The SubQ figures in this README (token counts, latency, cache hits, benchmark scores, cost) were measured on live runs on 2026-12-13 and are dated where they appear; prices are SubQ's listed rates.

## What it does

The bundle has four layers, filled in this order: agent traces, workspace, git history, dependencies. Budgets are shares of the packed ceiling (12% workspace, 34% dependencies, 29% git history, 25% traces). Budget a layer does not use moves to the layers packed after it, so a repo with no traces gives that space to the rest.

- **Workspace:** every file the gitignore rules do not exclude (build and VCS directories are skipped), ordered manifests, source, tests, config, docs, fixtures. Files over 1 MiB are skipped. Lines are numbered. Secret-looking files (`.env*`, `*.pem`, `*.key`, `credentials*`, `id_*` and similar) are never packed; `.env.example`-style templates are.
- **Dependencies:** `cargo metadata --locked` for the host target, normal dependencies only (no dev, build or other-platform crates). Crates are ordered by graph depth, then by how often the workspace refers to them, and are included whole or not at all. `--locked` means the target repo is never modified by packing.
- **Git history:** newest commits first until the budget is spent, written oldest to newest, with a `history_window` element saying how many commits are in and how many older ones were left out. Lock files, binary diffs and secret-file diffs are replaced by a placeholder, and obvious secret patterns in diffs are redacted. `--no-git-history` leaves the layer out.
- **Agent traces:** NDJSON, one step per line, anchored as `step_<n>` by source line number. Duplicate file names get a `#2` suffix. Missing files, directories and unexpanded globs are errors.

Everything cut is declared: `truncation` elements list omitted files and crates, and every layer reports included/total in the `pack` output. Contents are CDATA, attributes are escaped, absolute local paths are not written.

Tokens are counted with tiktoken's o200k_base. SubQ's tokenizer is unpublished, so the bundle is packed to 95% of `--max-tokens` to leave a margin; counts against SubQ may differ.

Redaction is pattern-based. It will miss some secrets and may hide some harmless strings. Treat a bundle as sensitive and do not send one containing code you may not share.

## Quickstart

```bash
export SUBQ_API_KEY="your_subq_key"

# 1. Pack. Put the repo before --traces; the shell expands the glob.
cargo run --release --bin omni -- pack /path/to/repo --traces ./logs/*.ndjson --out /tmp/bundle.omni
#    --no-git-history and --no-dependencies leave a layer out. --max-tokens defaults to 3600000.
#    A URL works in place of the path: pack https://github.com/owner/repo
#    (https, git@, ssh and file URLs; a full clone, since history is a layer).
#    --keep-clone DIR keeps the checkout instead of deleting it after the pack.

# 2. Ask a cross-layer question about the bundle
cargo run --release --bin omni -- ask "Did any agent step touch code paths tied to previously reverted commits?" --bundle /tmp/bundle.omni

# 3. Run the 3-pass sweep (taint, temporal regressions, agent drift)
cargo run --release --bin omni -- audit --bundle /tmp/bundle.omni

# 4. Offline needle benchmark: BM25 retrieval over a synthetic suite (no key needed)
cargo run --release --bin omni -- bench
#    --live also asks SubQ and scores whether its answer cites each anchor

# 5. Local dashboard (http://127.0.0.1:9998)
cargo run --release --bin omni -- ui --bundle /tmp/bundle.omni
#    It also packs: paste a repo URL or path in the dashboard and press "Pack repo".
#    With --bundle the result is written back there; without it, the dashboard serves
#    the synthetic demo until you pack something.
```

Keep the output file outside the repo being packed.

For a private repository, set `GITHUB_TOKEN` (or `OMNI_GIT_TOKEN`). It is handed to git through a credential helper scoped to `https://github.com`, so it is only ever sent to GitHub over https, never lands in the clone's `.git/config` and never ends up in the bundle. Other hosts and plain http URLs are cloned without it.

The dashboard answers only requests addressed to 127.0.0.1, localhost or [::1] on its own port, and refuses any cross-site Origin, so a web page you visit cannot make it pack or query anything.

## Benchmark

`omni bench` plants five facts across the four layers of a generated bundle, among filler and look-alike distractors, and checks which anchors (file:line, commit, crate@version, trace step) a retriever's top 5 chunks contain. The retriever is BM25 over structure-aware chunks of about 2048 characters that carry their path, crate, commit or step. It is lexical only, with no embeddings or reranker, so it is a baseline, not a ceiling for retrieval. Offline it passes 3 of 5 scenarios; the table shows the smallest k that covers each. `omni bench` reports the Savant column as "not run" unless you pass `--live`.

Measured on 2026-12-13 with `subq-savant-1.4`, the whole bundle (636,392 o200k tokens, about 651k by SubQ's count) sent with each question. Savant scored 3/3 in every scenario on both of two live runs. A third live run on 2026-12-15 scored 3/3 in every scenario again, while BM25 top-5 covered every anchor in only 3 of the 5.

| Scenario | BM25 top-5 | k for all | Savant 1.4 |
| :--- | :--- | :--- | :--- |
| The Reverted Deadlock | 3/3 PASS | 3 | 3/3 PASS |
| Transitive CVE Reachability | 3/3 PASS | 4 | 3/3 PASS |
| Silent Capability Escalation | 1/3 FAIL | >50 | 3/3 PASS |
| The Ghost Configuration | 3/3 PASS | 2 | 3/3 PASS |
| Cross-Crate Retry Storm | 1/3 FAIL | >50 | 3/3 PASS |

Each live run is five calls, about $0.16 when three of them hit the prefix cache and about $0.33 when none did, at the rates above. The planted queries and facts share an author, so this says little about real repositories; the 3.4M run at the top is the real-repository evidence.

## Cargo.lock

`Cargo.lock` is committed because this is a binary workspace and builds should be reproducible. The packer never reads a lock file as content and strips lock-file hunks from diffs.

## License

MIT
