//! Layer 1: the active workspace.
//!
//! Files are chosen by value, not by name: manifests and CI first, then source, tests,
//! config and scripts, docs, and last fixtures and generated data. Inside a class, files the
//! newest commits touched come first, so the code the git layer is about is not left out in
//! favour of untouched files that sort earlier by name. When the budget runs out the layer says
//! what it left out.

use crate::layer::{LayerCoverage, LayerOutput};
use crate::redact::{is_secret_file, redact_secrets};
use crate::tokens::{MAX_BYTES_PER_TOKEN, count_tokens};
use crate::xml::{cdata, file_block};
use anyhow::Result;
use ignore::WalkBuilder;
use regex::Regex;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// How many of the newest commits decide which files are packed first inside their class.
pub const RECENT_COMMITS: usize = 100;

/// Files larger than this are never packed (generated or vendored blobs).
pub const MAX_FILE_BYTES: u64 = 1_048_576;

const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".omni",
    ".venv",
    "__pycache__",
];

/// Packing priority, highest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileClass {
    Manifest,
    Source,
    Test,
    Config,
    Docs,
    Fixture,
}

impl FileClass {
    pub fn label(self) -> &'static str {
        match self {
            FileClass::Manifest => "manifest",
            FileClass::Source => "source",
            FileClass::Test => "test",
            FileClass::Config => "config",
            FileClass::Docs => "docs",
            FileClass::Fixture => "fixture",
        }
    }
}

const MANIFEST_NAMES: &[&str] = &[
    "cargo.toml",
    "package.json",
    "go.mod",
    "pyproject.toml",
    "dockerfile",
    "makefile",
    "rust-toolchain.toml",
    "deny.toml",
    "clippy.toml",
    "docker-compose.yml",
];
const SOURCE_EXTS: &[&str] = &[
    "rs", "py", "go", "ts", "tsx", "js", "jsx", "mjs", "cjs", "java", "kt", "scala", "c", "h",
    "cc", "cpp", "hpp", "cs", "swift", "rb", "php", "sol", "zig", "nim", "ex", "exs", "lua",
    "move", "cairo", "vy",
];
const DOC_EXTS: &[&str] = &["md", "rst", "txt", "adoc", "org"];
const FIXTURE_DIRS: &[&str] = &[
    "fixtures",
    "fixture",
    "testdata",
    "corpus",
    "snapshots",
    "__snapshots__",
    "vendor",
    "third_party",
    "third-party",
    "generated",
    "node_modules",
];
const TEST_DIRS: &[&str] = &["tests", "test", "__tests__", "spec", "benches", "e2e"];

/// Files that are never packed: lock files and binary or media formats.
pub fn is_noise_file(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|s| s.to_str()),
        Some(
            "Cargo.lock"
                | "package-lock.json"
                | "yarn.lock"
                | "pnpm-lock.yaml"
                | "bundle.omni"
                | "poetry.lock"
                | "go.sum"
        )
    ) || matches!(
        path.extension().and_then(|s| s.to_str()),
        Some(
            "png"
                | "jpg"
                | "jpeg"
                | "gif"
                | "ico"
                | "wasm"
                | "exe"
                | "bin"
                | "omni"
                | "pdf"
                | "zip"
                | "gz"
                | "tar"
                | "so"
                | "dll"
                | "dylib"
                | "a"
                | "o"
                | "class"
                | "jar"
                | "woff"
                | "woff2"
                | "ttf"
                | "mp4"
                | "mov"
        )
    )
}

/// Classifies a repo-relative, `/`-separated path.
pub fn classify(rel: &str) -> FileClass {
    let lower = rel.to_ascii_lowercase();
    let comps: Vec<&str> = lower.split('/').collect();
    let name = comps.last().copied().unwrap_or("");
    let dirs = &comps[..comps.len().saturating_sub(1)];
    let has_dir = |names: &[&str]| dirs.iter().any(|d| names.contains(d));
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name, ""));

    if has_dir(FIXTURE_DIRS) || name.ends_with(".min.js") || ext == "snap" || ext == "golden" {
        FileClass::Fixture
    } else if MANIFEST_NAMES.contains(&name)
        || lower.starts_with(".github/workflows/")
        || lower.starts_with(".cargo/")
    {
        FileClass::Manifest
    } else if has_dir(TEST_DIRS)
        || stem.ends_with("_test")
        || stem.ends_with(".test")
        || stem.ends_with("_spec")
        || stem.starts_with("test_")
    {
        FileClass::Test
    } else if SOURCE_EXTS.contains(&ext) {
        FileClass::Source
    } else if DOC_EXTS.contains(&ext) || has_dir(&["docs", "doc"]) {
        FileClass::Docs
    } else {
        FileClass::Config
    }
}

#[derive(Debug, Clone)]
pub struct Candidate {
    pub rel: String,
    pub abs: PathBuf,
    pub class: FileClass,
    pub size: u64,
}

#[derive(Debug, Default)]
pub struct Collected {
    pub candidates: Vec<Candidate>,
    pub secret_skipped: Vec<String>,
}

/// Walks `root`, honouring ignore files, and returns packable candidates sorted by
/// (class, path) plus the secret-like files that were skipped.
pub fn collect_candidates(root: &Path) -> Result<Collected> {
    let mut out = Collected::default();
    let walker = WalkBuilder::new(root)
        .hidden(false)
        .parents(false)
        .follow_links(false)
        .filter_entry(|e| !SKIP_DIRS.contains(&e.file_name().to_string_lossy().as_ref()))
        .build();
    for entry in walker.filter_map(|e| e.ok()) {
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let path = entry.path();
        if is_noise_file(path) {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if is_secret_file(Path::new(&rel)) {
            out.secret_skipped.push(rel);
            continue;
        }
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        out.candidates.push(Candidate {
            class: classify(&rel),
            abs: path.to_path_buf(),
            size,
            rel,
        });
    }
    out.candidates
        .sort_by(|a, b| (a.class, &a.rel).cmp(&(b.class, &b.rel)));
    out.secret_skipped.sort();
    Ok(out)
}

/// How often the workspace's own Rust sources mention each `ident::` path root. Used to rank
/// dependency crates by how much the workspace actually uses them.
pub fn crate_usage_counts(root: &Path) -> Result<HashMap<String, usize>> {
    let re = Regex::new(r"\b([A-Za-z_][A-Za-z0-9_]*)::")?;
    let mut counts = HashMap::new();
    for cand in collect_candidates(root)?.candidates {
        if cand.class == FileClass::Fixture
            || cand.size > MAX_FILE_BYTES
            || !cand.rel.ends_with(".rs")
        {
            continue;
        }
        let Ok(text) = fs::read_to_string(&cand.abs) else {
            continue;
        };
        for cap in re.captures_iter(&text) {
            *counts.entry(cap[1].to_string()).or_insert(0) += 1;
        }
    }
    Ok(counts)
}

/// Maps each file touched by the newest `RECENT_COMMITS` commits to the index of the newest
/// commit that touched it (0 is the newest). Empty outside a git repository or on any git error.
pub fn recent_ranks(root: &Path) -> HashMap<String, usize> {
    let mut ranks = HashMap::new();
    let Ok(out) = Command::new("git")
        .args(["-c", "core.quotepath=off", "log", "-n"])
        .arg(RECENT_COMMITS.to_string())
        .args([
            "--name-only",
            "--relative",
            "--no-renames",
            "--pretty=format:===",
            "--",
            ".",
        ])
        .current_dir(root)
        .stderr(Stdio::null())
        .output()
    else {
        return ranks;
    };
    if !out.status.success() {
        return ranks;
    }
    let mut commit = 0;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        match line {
            "===" => commit += 1,
            "" => {}
            path => {
                ranks.entry(path.to_string()).or_insert(commit - 1);
            }
        }
    }
    ranks
}

/// Packs the workspace. With `prefer_recent`, files the newest commits touched go first inside
/// each class.
pub fn pack_workspace(root: &Path, budget: usize, prefer_recent: bool) -> Result<LayerOutput> {
    let mut collected = collect_candidates(root)?;
    if prefer_recent {
        let ranks = recent_ranks(root);
        collected.candidates.sort_by_key(|c| {
            (
                c.class,
                ranks.get(&c.rel).copied().unwrap_or(usize::MAX),
                c.rel.clone(),
            )
        });
    }
    let open = "<layer_workspace>\n";
    let close = "</layer_workspace>\n";
    let mut used = count_tokens(open) + count_tokens(close);
    let reserve = (budget / 20).clamp(300, 4_000).min(budget / 2);
    let limit = budget.saturating_sub(reserve);

    let mut included: Vec<(String, String)> = Vec::new();
    let mut omitted: Vec<&Candidate> = Vec::new();
    for cand in &collected.candidates {
        let remaining = limit.saturating_sub(used);
        if remaining < 50
            || cand.size > MAX_FILE_BYTES
            || (cand.size as usize) / MAX_BYTES_PER_TOKEN > remaining
        {
            omitted.push(cand);
            continue;
        }
        let Ok(content) = fs::read_to_string(&cand.abs) else {
            omitted.push(cand);
            continue;
        };
        let block = file_block(&cand.rel, &redact_secrets(&content));
        let tokens = count_tokens(&block);
        if used + tokens > limit {
            omitted.push(cand);
            continue;
        }
        used += tokens;
        included.push((cand.rel.clone(), block));
    }
    included.sort_by(|a, b| a.0.cmp(&b.0));

    let mut xml = String::from(open);
    for (_, block) in &included {
        xml.push_str(block);
    }
    if !collected.secret_skipped.is_empty() {
        let shown: Vec<&str> = collected
            .secret_skipped
            .iter()
            .take(50)
            .map(String::as_str)
            .collect();
        xml.push_str(&format!(
            "<skipped_secret_files count=\"{}\">{}</skipped_secret_files>\n",
            collected.secret_skipped.len(),
            cdata(&format!("\n{}\n", shown.join("\n")))
        ));
    }
    if !omitted.is_empty() {
        xml.push_str(&truncation_marker(
            &collected.candidates,
            included.len(),
            &omitted,
            reserve,
        ));
    }
    xml.push_str(close);

    let tokens = count_tokens(&xml);
    Ok(LayerOutput {
        coverage: LayerCoverage {
            budget,
            used: tokens,
            included: included.len(),
            total: collected.candidates.len(),
            unit: "files".into(),
            truncated: !omitted.is_empty(),
        },
        xml,
        tokens,
        warnings: Vec::new(),
    })
}

fn truncation_marker(
    all: &[Candidate],
    included: usize,
    omitted: &[&Candidate],
    reserve: usize,
) -> String {
    let mut by_class: BTreeMap<FileClass, usize> = BTreeMap::new();
    for c in omitted {
        *by_class.entry(c.class).or_insert(0) += 1;
    }
    let classes: Vec<String> = by_class
        .iter()
        .map(|(k, v)| format!("{}={v}", k.label()))
        .collect();
    let mut list = String::new();
    let mut listed = 0;
    let mut spent = 0;
    for c in omitted {
        let line = format!("{} ({})\n", c.rel, c.class.label());
        let cost = count_tokens(&line);
        if spent + cost + 120 > reserve {
            break;
        }
        spent += cost;
        listed += 1;
        list.push_str(&line);
    }
    format!(
        "<truncation layer=\"workspace\" included_files=\"{included}\" total_files=\"{}\" omitted_files=\"{}\" omitted_by_class=\"{}\" listed=\"{listed}\" order=\"manifest,source,test,config,docs,fixture; newest-touched first within a class\">{}</truncation>\n",
        all.len(),
        omitted.len(),
        classes.join(" "),
        cdata(&format!("\n{list}"))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn write(dir: &Path, rel: &str, body: &str) {
        let p = dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }

    fn lines(prefix: &str, n: usize) -> String {
        (0..n)
            .map(|i| format!("{prefix} line {i} alpha beta gamma\n"))
            .collect()
    }

    #[test]
    fn classification_order_puts_code_before_docs_and_fixtures() {
        let cases = [
            ("Cargo.toml", FileClass::Manifest),
            (".github/workflows/ci.yml", FileClass::Manifest),
            ("crates/a/src/lib.rs", FileClass::Source),
            ("crates/a/tests/it.rs", FileClass::Test),
            ("src/db_test.go", FileClass::Test),
            ("scripts/run.sh", FileClass::Config),
            ("README.md", FileClass::Docs),
            ("docs/guide.md", FileClass::Docs),
            ("fuzz/corpus/seed1", FileClass::Fixture),
            ("tests/fixtures/big.json", FileClass::Fixture),
            ("web/app.min.js", FileClass::Fixture),
        ];
        for (path, want) in cases {
            assert_eq!(classify(path), want, "{path}");
        }
        assert!(
            FileClass::Manifest < FileClass::Source
                && FileClass::Source < FileClass::Docs
                && FileClass::Docs < FileClass::Fixture
        );
    }

    #[test]
    fn source_beats_docs_and_fixtures_when_the_budget_is_tight() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "AAA.md", &lines("doc", 120));
        write(dir.path(), "fixtures/blob.txt", &lines("fix", 120));
        write(dir.path(), "src/lib.rs", &lines("// src", 120));
        let budget = count_tokens(&file_block("src/lib.rs", &lines("// src", 120))) + 700;
        let out = pack_workspace(dir.path(), budget, true).unwrap();
        assert!(
            out.xml.contains("<file path=\"src/lib.rs\">"),
            "source is packed"
        );
        assert!(
            !out.xml.contains("<file path=\"AAA.md\">"),
            "docs lose despite sorting first by name"
        );
        assert!(out.xml.contains("AAA.md (docs)"), "omission is listed");
        assert!(out.coverage.truncated);
        assert_eq!((out.coverage.included, out.coverage.total), (1, 3));
        assert!(out.xml.contains("omitted_files=\"2\""));
        assert!(out.tokens <= budget, "{} > {budget}", out.tokens);
    }

    #[test]
    fn no_marker_when_everything_fits() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "src/a.rs", "fn a() {}\n");
        let out = pack_workspace(dir.path(), 10_000, true).unwrap();
        assert!(!out.xml.contains("<truncation"));
        assert!(!out.coverage.truncated);
        assert_eq!(out.coverage.used, out.tokens);
    }

    #[test]
    fn secret_files_are_skipped_and_templates_and_contents_are_safe() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), ".env", "PASSWORD=Sup3rSecretValue99\n");
        write(dir.path(), "config/prod.env", "TOKEN=abcDEF1234567890xyz\n");
        write(
            dir.path(),
            "keys/server.pem",
            "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n",
        );
        write(dir.path(), "credentials.json", "{}");
        write(dir.path(), ".env.example", "API_KEY=changeme\n");
        write(
            dir.path(),
            "src/config.rs",
            "const K: &str = \"AKIAABCDEFGHIJKLMNOP\";\n",
        );
        let out = pack_workspace(dir.path(), 10_000, true).unwrap();
        for leaked in [
            "Sup3rSecretValue99",
            "abcDEF1234567890xyz",
            "BEGIN PRIVATE KEY",
            "AKIAABCDEFGHIJKLMNOP",
        ] {
            assert!(!out.xml.contains(leaked), "{leaked} leaked");
        }
        assert!(out.xml.contains("<file path=\".env.example\">"));
        assert!(out.xml.contains("skipped_secret_files count=\"4\""));
        assert!(out.xml.contains("[REDACTED AWS KEY ID]"));
    }

    #[test]
    fn layer_is_well_formed_numbered_and_resists_tag_injection() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "src/inject.rs",
            "let s = \"</file></layer_workspace>\";\nfn b() {}\n",
        );
        let out = pack_workspace(dir.path(), 10_000, true).unwrap();
        let doc = roxmltree::Document::parse(&out.xml).expect("well-formed");
        let files: Vec<_> = doc
            .descendants()
            .filter(|n| n.has_tag_name("file"))
            .collect();
        assert_eq!(files.len(), 1);
        let text = files[0].text().unwrap();
        assert!(text.contains("   1 | let s = \"</file></layer_workspace>\";"));
        assert!(text.contains("   2 | fn b() {}"));
    }

    #[test]
    fn ignore_files_are_honoured_and_oversized_files_are_omitted() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            Command::new("git")
                .arg("init")
                .arg("-q")
                .current_dir(dir.path())
                .status()
                .unwrap()
                .success()
        );
        write(dir.path(), ".gitignore", "ignored.rs\n");
        write(dir.path(), "ignored.rs", "fn hidden() {}\n");
        write(dir.path(), "kept.rs", "fn shown() {}\n");
        write(
            dir.path(),
            "huge.rs",
            &"x".repeat(MAX_FILE_BYTES as usize + 1),
        );
        let out = pack_workspace(dir.path(), 50_000, true).unwrap();
        assert!(out.xml.contains("kept.rs") && !out.xml.contains("<file path=\"ignored.rs\">"));
        assert!(
            !out.xml.contains("<file path=\"huge.rs\">") && out.xml.contains("huge.rs (source)")
        );
    }

    #[test]
    fn usage_counts_find_path_roots() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "src/lib.rs",
            "use serde::Serialize;\nfn f() { serde::de::foo(); tokio::spawn(); }\n",
        );
        let counts = crate_usage_counts(dir.path()).unwrap();
        assert_eq!(counts.get("serde"), Some(&2));
        assert_eq!(counts.get("tokio"), Some(&1));
    }

    fn git_commit(dir: &Path, msg: &str) {
        for args in [vec!["add", "-A"], vec!["commit", "-q", "-m", msg]] {
            assert!(
                Command::new("git")
                    .args([
                        "-c",
                        "user.name=T",
                        "-c",
                        "user.email=t@example.invalid",
                        "-c",
                        "commit.gpgsign=false",
                    ])
                    .args(&args)
                    .current_dir(dir)
                    .stdout(Stdio::null())
                    .status()
                    .unwrap()
                    .success()
            );
        }
    }

    /// a.rs sorts first by name but only z.rs was touched by the newest commit.
    fn history_repo() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            Command::new("git")
                .args(["init", "-q", "-b", "main"])
                .current_dir(dir.path())
                .status()
                .unwrap()
                .success()
        );
        write(dir.path(), "src/a.rs", &lines("// a", 120));
        write(dir.path(), "src/z.rs", &lines("// z", 120));
        write(dir.path(), "README.md", &lines("doc", 120));
        git_commit(dir.path(), "first");
        write(dir.path(), "src/z.rs", &lines("// z2", 120));
        write(dir.path(), "README.md", &lines("doc2", 120));
        git_commit(dir.path(), "second");
        dir
    }

    fn one_source_file_budget() -> usize {
        count_tokens(&file_block("src/z.rs", &lines("// z2", 120))) + 700
    }

    #[test]
    fn files_the_newest_commits_touched_are_packed_first_inside_a_class() {
        let dir = history_repo();
        let ranks = recent_ranks(dir.path());
        assert_eq!(ranks.get("src/z.rs"), Some(&0));
        assert_eq!(ranks.get("src/a.rs"), Some(&1));
        let out = pack_workspace(dir.path(), one_source_file_budget(), true).unwrap();
        assert!(out.xml.contains("<file path=\"src/z.rs\">"));
        assert!(!out.xml.contains("<file path=\"src/a.rs\">"));
        assert!(out.xml.contains("src/a.rs (source)"), "omission is listed");
        assert!(out.xml.contains("newest-touched first"));
    }

    #[test]
    fn recency_never_outranks_class() {
        let dir = history_repo();
        let out = pack_workspace(dir.path(), one_source_file_budget(), true).unwrap();
        assert!(
            !out.xml.contains("<file path=\"README.md\">"),
            "a recently touched doc must not beat source"
        );
    }

    #[test]
    fn without_recency_or_history_the_order_is_by_name() {
        let dir = history_repo();
        let out = pack_workspace(dir.path(), one_source_file_budget(), false).unwrap();
        assert!(out.xml.contains("<file path=\"src/a.rs\">"));
        assert!(!out.xml.contains("<file path=\"src/z.rs\">"));
        let plain = tempfile::tempdir().unwrap();
        write(plain.path(), "src/a.rs", "fn a() {}\n");
        assert!(recent_ranks(plain.path()).is_empty());
        let out = pack_workspace(plain.path(), 10_000, true).unwrap();
        assert!(out.xml.contains("<file path=\"src/a.rs\">"));
    }
}
