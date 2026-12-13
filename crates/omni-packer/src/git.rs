//! Layer 3: git history.
//!
//! The newest commits are selected first and then emitted oldest to newest, so a layer that
//! overflows keeps recent history and says how much older history it dropped. Commits are
//! split only at lines that are a real `===COMMIT <40-hex sha> | ` header, diffs of secret,
//! lock and binary files are replaced by a one-line placeholder, and everything else is
//! redacted before it is counted.

use crate::layer::{LayerCoverage, LayerOutput};
use crate::redact::{is_secret_file, redact_secrets};
use crate::tokens::count_tokens;
use crate::workspace::is_noise_file;
use crate::xml::commit_block;
use anyhow::{Context, Result, bail};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Command, Stdio};

/// A single commit's diff is cut to this many bytes so one huge commit cannot hide the rest.
pub const MAX_COMMIT_BYTES: usize = 200_000;

const WINDOW_RESERVE_TOKENS: usize = 200;

/// True for the exact header line the packer asks git to print.
pub fn is_commit_header(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("===COMMIT ") else {
        return false;
    };
    let bytes = rest.as_bytes();
    bytes.len() >= 43 && bytes[..40].iter().all(u8::is_ascii_hexdigit) && &bytes[40..43] == b" | "
}

/// Feeds each commit entry (header line plus diff) to `f`, stopping when it returns false.
pub fn for_each_entry<R: BufRead>(
    mut reader: R,
    mut f: impl FnMut(String) -> Result<bool>,
) -> Result<()> {
    let mut current = String::new();
    let mut buf = Vec::new();
    loop {
        buf.clear();
        if reader.read_until(b'\n', &mut buf)? == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&buf);
        if is_commit_header(&line) && !current.is_empty() && !f(std::mem::take(&mut current))? {
            return Ok(());
        }
        current.push_str(&line);
    }
    if !current.is_empty() {
        f(current)?;
    }
    Ok(())
}

/// Replaces the diff of secret-like, lock and binary files with a placeholder line.
pub fn filter_diff(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut skipping = false;
    for line in body.split_inclusive('\n') {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            let path = rest
                .trim_end()
                .rsplit_once(" b/")
                .map(|(_, p)| p)
                .unwrap_or("");
            skipping = is_secret_file(Path::new(path)) || is_noise_file(Path::new(path));
            if skipping {
                out.push_str(&format!(
                    "diff --git {}\n[diff omitted: secret-like, lock or binary file]\n",
                    rest.trim_end()
                ));
                continue;
            }
        }
        if !skipping {
            out.push_str(line);
        }
    }
    out
}

fn cap_diff(diff: String) -> String {
    if diff.len() <= MAX_COMMIT_BYTES {
        return diff;
    }
    let mut cut = MAX_COMMIT_BYTES;
    while !diff.is_char_boundary(cut) {
        cut -= 1;
    }
    if let Some(nl) = diff[..cut].rfind('\n') {
        cut = nl + 1;
    }
    format!(
        "{}[diff truncated: {} bytes omitted]\n",
        &diff[..cut],
        diff.len() - cut
    )
}

/// Turns one raw entry into a `<commit>` block, or None if it lacks a valid header.
pub fn format_entry(entry: &str) -> Option<(String, String)> {
    let (header, body) = entry.split_once('\n').unwrap_or((entry, ""));
    if !is_commit_header(header) {
        return None;
    }
    let sha = header[10..50].to_string();
    let text = redact_secrets(&format!("{header}\n{}", cap_diff(filter_diff(body))));
    Some((sha.clone(), commit_block(&sha, &text)))
}

fn git_ok(root: &Path, args: &[&str]) -> bool {
    Command::new("git")
        .args(args)
        .current_dir(root)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub fn pack_git_history(root: &Path, budget: usize, enabled: bool) -> Result<LayerOutput> {
    const TAG: &str = "layer_git_history";
    if !enabled {
        return Ok(LayerOutput::note(
            TAG,
            "commits",
            budget,
            "git history excluded by the no-git-history option",
        ));
    }
    if !git_ok(root, &["rev-parse", "--is-inside-work-tree"]) {
        let mut out = LayerOutput::note(
            TAG,
            "commits",
            budget,
            "not a git repository: no history to pack",
        );
        out.warnings
            .push("git history skipped: target is not a git repository".into());
        return Ok(out);
    }
    if !git_ok(root, &["rev-parse", "--verify", "-q", "HEAD"]) {
        return Ok(LayerOutput::note(
            TAG,
            "commits",
            budget,
            "repository has no commits yet",
        ));
    }
    let total: usize = Command::new("git")
        .args(["rev-list", "--count", "HEAD", "--", "."])
        .current_dir(root)
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
        .unwrap_or(0);

    let open = format!("<{TAG}>\n");
    let close = format!("</{TAG}>\n");
    let mut used = count_tokens(&open) + count_tokens(&close);
    let limit = budget.saturating_sub(WINDOW_RESERVE_TOKENS);

    let mut child = Command::new("git")
        .args([
            "log",
            "-p",
            "-U3",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--date=iso-strict",
            "--pretty=format:===COMMIT %H | %ad | %an | %s===",
            "--",
            ".",
        ])
        .current_dir(root)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("could not run git")?;
    let stdout = child.stdout.take().context("git stdout")?;
    let mut stderr = child.stderr.take().context("git stderr")?;
    let err_thread = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr.read_to_string(&mut s);
        s
    });

    let mut selected: Vec<(String, String)> = Vec::new();
    let mut stopped = false;
    for_each_entry(BufReader::new(stdout), |entry| {
        if limit.saturating_sub(used) < 100 {
            stopped = true;
            return Ok(false);
        }
        let Some((sha, block)) = format_entry(&entry) else {
            return Ok(true);
        };
        let tokens = count_tokens(&block);
        if used + tokens > limit {
            if selected.is_empty() {
                return Ok(true);
            }
            stopped = true;
            return Ok(false);
        }
        used += tokens;
        selected.push((sha, block));
        Ok(true)
    })?;
    if stopped {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let err = err_thread.join().unwrap_or_default();
    if !stopped && !status.success() {
        bail!(
            "git log failed: {}",
            err.lines().next().unwrap_or("no error output")
        );
    }

    let included = selected.len();
    let total = total.max(included);
    let window = format!(
        "<history_window total_commits=\"{total}\" included_commits=\"{included}\" newest=\"{}\" oldest_included=\"{}\" omitted_older=\"{}\" selection=\"newest first\" order=\"oldest to newest\"/>\n",
        selected.first().map(|s| s.0.as_str()).unwrap_or(""),
        selected.last().map(|s| s.0.as_str()).unwrap_or(""),
        total - included
    );
    let mut xml = open;
    xml.push_str(&window);
    for (_, block) in selected.iter().rev() {
        xml.push_str(block);
    }
    xml.push_str(&close);
    let tokens = count_tokens(&xml);
    Ok(LayerOutput {
        coverage: LayerCoverage {
            budget,
            used: tokens,
            included,
            total,
            unit: "commits".into(),
            truncated: included < total,
        },
        xml,
        tokens,
        warnings: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Cursor;

    fn git(dir: &Path, args: &[&str], date: &str) {
        let status = Command::new("git")
            .args([
                "-c",
                "user.name=Test Author",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .env("GIT_AUTHOR_DATE", date)
            .env("GIT_COMMITTER_DATE", date)
            .current_dir(dir)
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?}");
    }

    fn init() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        git(
            dir.path(),
            &["init", "-q", "-b", "main"],
            "2026-01-01T00:00:00Z",
        );
        dir
    }

    fn commit(dir: &Path, n: usize, files: &[(&str, String)]) {
        for (rel, body) in files {
            let p = dir.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, body).unwrap();
        }
        git(dir, &["add", "-A"], "2026-01-01T00:00:00Z");
        git(
            dir,
            &["commit", "-q", "-m", &format!("commit number {n}")],
            &format!("2026-01-0{n}T12:00:00Z"),
        );
    }

    fn body(tag: &str, lines: usize) -> String {
        (0..lines)
            .map(|i| format!("fn {tag}_{i}() {{ let value = {i}; }}\n"))
            .collect()
    }

    fn header(sha_char: char, subject: &str) -> String {
        format!(
            "===COMMIT {} | 2026-01-01T00:00:00Z | A | {subject}===\n",
            sha_char.to_string().repeat(40)
        )
    }

    #[test]
    fn splits_only_on_real_line_anchored_headers() {
        let text = format!(
            "{}\n+        for chunk in log_text.split(\"===COMMIT \") {{\n===COMMIT not-a-sha | x | y | z===\n{}diff --git a/f b/f\n",
            header('a', "subject mentions ===COMMIT inline"),
            header('b', "second")
        );
        let mut entries = Vec::new();
        for_each_entry(Cursor::new(text), |e| {
            entries.push(e);
            Ok(true)
        })
        .unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].contains("not-a-sha") && entries[0].contains("split(\"===COMMIT \")"));
        assert!(is_commit_header(entries[1].lines().next().unwrap()));
    }

    #[test]
    fn stops_early_when_asked() {
        let text = format!(
            "{}x\n{}y\n{}z\n",
            header('a', "1"),
            header('b', "2"),
            header('c', "3")
        );
        let mut seen = 0;
        for_each_entry(Cursor::new(text), |_| {
            seen += 1;
            Ok(seen < 2)
        })
        .unwrap();
        assert_eq!(seen, 2);
    }

    #[test]
    fn secret_lock_and_binary_diffs_become_placeholders() {
        let diff = "diff --git a/.env b/.env\n+SECRET=abc\ndiff --git a/Cargo.lock b/Cargo.lock\n+name = \"x\"\ndiff --git a/src/a.rs b/src/a.rs\n+fn a() {}\ndiff --git a/k/id_rsa b/k/id_rsa\n+KEY\n";
        let out = filter_diff(diff);
        assert!(!out.contains("SECRET=abc") && !out.contains("name = ") && !out.contains("+KEY"));
        assert!(out.contains("+fn a() {}"));
        assert_eq!(out.matches("[diff omitted").count(), 3);
    }

    #[test]
    fn newest_commits_win_and_output_stays_chronological() {
        let repo = init();
        for n in 1..=5 {
            commit(
                repo.path(),
                n,
                &[(&format!("src/f{n}.rs"), body(&format!("f{n}"), 30))],
            );
        }
        let all = pack_git_history(repo.path(), 100_000, true).unwrap();
        assert_eq!((all.coverage.included, all.coverage.total), (5, 5));
        assert!(!all.coverage.truncated);
        let budget = all.tokens * 7 / 10;
        let out = pack_git_history(repo.path(), budget, true).unwrap();
        let (inc, total) = (out.coverage.included, out.coverage.total);
        assert!((1..5).contains(&inc) && total == 5, "{inc}/{total}");
        assert!(out.xml.contains("commit number 5") && !out.xml.contains("commit number 1"));
        let pos = |n: usize| out.xml.find(&format!("commit number {n}"));
        assert!(
            pos(4).unwrap() < pos(5).unwrap(),
            "must read oldest to newest"
        );
        assert!(out.xml.contains(&format!("omitted_older=\"{}\"", 5 - inc)));
        assert!(
            out.coverage.truncated && out.tokens <= budget,
            "{} > {budget}",
            out.tokens
        );
        roxmltree::Document::parse(&out.xml).expect("well-formed");
    }

    #[test]
    fn one_giant_commit_is_capped_not_dropped() {
        let repo = init();
        commit(repo.path(), 1, &[("src/big.rs", body("big", 20_000))]);
        commit(repo.path(), 2, &[("src/small.rs", body("small", 3))]);
        let out = pack_git_history(repo.path(), 200_000, true).unwrap();
        assert_eq!(out.coverage.included, 2);
        assert!(out.xml.contains("[diff truncated:"));
    }

    #[test]
    fn deleted_secrets_and_inline_secrets_stay_out() {
        let repo = init();
        commit(
            repo.path(),
            1,
            &[
                (".env", "PASSWORD=Sup3rSecretValue99\n".into()),
                (
                    "src/a.rs",
                    "const T: &str = \"AKIAABCDEFGHIJKLMNOP\";\n".into(),
                ),
            ],
        );
        git(repo.path(), &["rm", "-q", ".env"], "2026-01-02T00:00:00Z");
        git(
            repo.path(),
            &["commit", "-q", "-m", "commit number 2"],
            "2026-01-02T12:00:00Z",
        );
        let out = pack_git_history(repo.path(), 100_000, true).unwrap();
        for leaked in ["Sup3rSecretValue99", "AKIAABCDEFGHIJKLMNOP"] {
            assert!(!out.xml.contains(leaked), "{leaked}");
        }
        assert!(out.xml.contains("[diff omitted") && out.xml.contains("[REDACTED AWS KEY ID]"));
    }

    #[test]
    fn commit_text_containing_the_marker_is_not_split() {
        let repo = init();
        commit(
            repo.path(),
            1,
            &[("src/p.rs", "for c in t.split(\"===COMMIT \") {}\n".into())],
        );
        fs::write(repo.path().join("src/q.rs"), "fn q() {}\n").unwrap();
        git(repo.path(), &["add", "-A"], "2026-01-02T00:00:00Z");
        git(
            repo.path(),
            &["commit", "-q", "-m", "subject with ===COMMIT inside"],
            "2026-01-02T12:00:00Z",
        );
        let out = pack_git_history(repo.path(), 100_000, true).unwrap();
        assert_eq!((out.coverage.included, out.coverage.total), (2, 2));
    }

    #[test]
    fn disabled_non_git_and_empty_repos_say_so() {
        let repo = init();
        let off = pack_git_history(repo.path(), 5_000, false).unwrap();
        assert!(
            off.xml.contains("no-git-history")
                && off.coverage.included == 0
                && off.warnings.is_empty()
        );
        let empty = pack_git_history(repo.path(), 5_000, true).unwrap();
        assert!(empty.xml.contains("no commits yet"));
        let plain = tempfile::tempdir().unwrap();
        let none = pack_git_history(plain.path(), 5_000, true).unwrap();
        assert!(none.xml.contains("not a git repository") && none.warnings.len() == 1);
    }
}
