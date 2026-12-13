# Demo: a 3.4M-token repository bundle in one request

What this shows: the packer fills a real repository into a multi-million-token bundle, and Savant answers a question about it that needs the workspace, the dependency source and the git history together, in one request.

Environment: 2026-12-13, 4-vCPU Linux box, model `subq-savant-1.4`, `SUBQ_API_KEY` set. The repository packed was `Twigpine/node` at 783 commits, 326 files and 626 dependency crates.

```bash
cargo build
./target/debug/omni pack ~/projects/twigpine-node --out /tmp/b.omni

./target/debug/omni ask "Across the workspace and git history: what changed in \
crates/twigpine-node/src/git/issues.rs over the last 30 commits, and was any of it \
later reverted? Name the commits and the current state of the code." \
  --bundle /tmp/b.omni
```

| Step | Result |
| :--- | :--- |
| Pack | 3,419,809 tokens, 49.5 s, 155 MiB peak RSS |
| Ask | 3,591,684 prompt tokens, 6,928 output, 98.3 s to first token, 215.8 s total |
| Same bundle, second question | 0 cached tokens, 168.9 s to first token |
| 500k bundle, second question | 496,468 prompt tokens, 100% cached, 3.4 s to first token |

The answer named one commit, `f92c6564` (`fix(node): paginate the issue list and follow the cursor in the CLI (#827)`), and the current line numbers of `list_issues_page` (373), `cap_encoded_page` (587) and `is_valid_issue_id` (650). All of it checks out:

```bash
git log --oneline -30 -- crates/twigpine-node/src/git/issues.rs   # f92c6564 is the only one
grep -n "fn list_issues_page\|fn cap_encoded_page\|fn is_valid_issue_id" \
  crates/twigpine-node/src/git/issues.rs
```

A second question over the same bundle ("which dependency crate is referenced most often, and what is it used for") was answered from the dependency layer and the workspace together, with paths.

Worth knowing:

- The 3.4M prefix was not cached on the second call, but a later question on the same bundle was 100% cached: 15.5 s to the first token and about $0.04 against $0.36 uncached. The cache at that size is real but not dependable immediately after a call. At 500k the repeat was fully cached.
- The API allows 5,000,000 input tokens per minute. The client retries a 429 or 5xx up to three times, honouring `Retry-After`.
- The bundle is a bounded selection. The model is told to say what was left out, and at 500k it did: asked about peer authentication, it named the truncated files and declined to guess.
