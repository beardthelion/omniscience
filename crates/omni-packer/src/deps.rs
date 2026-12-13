//! Layer 2: dependency source.
//!
//! Only crates the host build actually links are packed: normal (non-dev, non-build)
//! dependencies of the workspace members, resolved for the host target. Crates are ordered by how
//! directly the workspace uses them (graph depth first, then how often workspace code names the
//! crate), a single crate cannot take more than a slice of the layer, and a crate is only
//! emitted if at least one of its files fits.

use crate::layer::{LayerCoverage, LayerOutput};
use crate::redact::redact_secrets;
use crate::tokens::{MAX_BYTES_PER_TOKEN, count_tokens};
use crate::workspace::MAX_FILE_BYTES;
use crate::xml::{cdata, dep_file_block, escape_attr};
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::cmp::Reverse;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use walkdir::WalkDir;

#[derive(Debug, Deserialize)]
pub struct CargoMetadata {
    pub packages: Vec<Package>,
    #[serde(default)]
    pub workspace_members: Vec<String>,
    pub resolve: Option<Resolve>,
}

#[derive(Debug, Deserialize)]
pub struct Package {
    pub id: String,
    pub name: String,
    pub version: String,
    pub manifest_path: PathBuf,
    pub source: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct Resolve {
    pub nodes: Vec<Node>,
}

#[derive(Debug, Deserialize)]
pub struct Node {
    pub id: String,
    #[serde(default)]
    pub deps: Vec<NodeDep>,
}

#[derive(Debug, Deserialize)]
pub struct NodeDep {
    pub pkg: String,
    #[serde(default)]
    pub dep_kinds: Vec<DepKind>,
}

#[derive(Debug, Deserialize)]
pub struct DepKind {
    /// `null` for a normal dependency, `"dev"` or `"build"` otherwise.
    pub kind: Option<String>,
}

/// A third-party crate selected for packing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepCrate {
    pub name: String,
    pub version: String,
    pub manifest_dir: PathBuf,
    /// 1 for a direct dependency of the workspace, 2 for theirs, and so on.
    pub depth: usize,
    /// How many times workspace sources name this crate as a path root.
    pub refs: usize,
}

/// Parses the `host:` line of `rustc -vV`.
pub fn host_triple(rustc_vv: &str) -> Option<String> {
    rustc_vv
        .lines()
        .find_map(|l| l.strip_prefix("host: "))
        .map(|s| s.trim().to_string())
}

/// Runs `cargo metadata --locked` for the host target. `--locked` means cargo refuses to
/// rewrite `Cargo.lock`, so packing never modifies the repo it reads.
pub fn run_cargo_metadata(root: &Path) -> Result<CargoMetadata> {
    let host = Command::new("rustc")
        .arg("-vV")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| host_triple(&String::from_utf8_lossy(&o.stdout)));
    let mut cmd = Command::new("cargo");
    cmd.args(["metadata", "--format-version", "1", "--locked"]);
    if let Some(host) = &host {
        cmd.args(["--filter-platform", host]);
    }
    let output = cmd
        .current_dir(root)
        .output()
        .context("could not run cargo")?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        bail!(
            "cargo metadata --locked failed: {}",
            err.lines().next().unwrap_or("no error output")
        );
    }
    serde_json::from_slice(&output.stdout).context("could not parse cargo metadata output")
}

/// Selects the host-linked normal dependencies of the workspace, nearest and most used first.
pub fn select_dependencies(meta: &CargoMetadata, usage: &HashMap<String, usize>) -> Vec<DepCrate> {
    let Some(resolve) = &meta.resolve else {
        return Vec::new();
    };
    let pkgs: HashMap<&str, &Package> = meta.packages.iter().map(|p| (p.id.as_str(), p)).collect();
    let nodes: HashMap<&str, &Node> = resolve.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    // 0-1 BFS: edges into local path crates cost 0, edges into registry or git crates cost 1.
    let mut dist: HashMap<&str, usize> = HashMap::new();
    let mut queue: VecDeque<(&str, usize)> = VecDeque::new();
    for member in &meta.workspace_members {
        dist.insert(member.as_str(), 0);
        queue.push_back((member.as_str(), 0));
    }
    while let Some((id, d)) = queue.pop_front() {
        if dist.get(id).is_some_and(|&best| best < d) {
            continue;
        }
        let Some(node) = nodes.get(id) else { continue };
        for dep in &node.deps {
            if !dep.dep_kinds.iter().any(|k| k.kind.is_none()) {
                continue;
            }
            let Some(target) = pkgs.get(dep.pkg.as_str()) else {
                continue;
            };
            let weight = usize::from(target.source.is_some());
            let nd = d + weight;
            if dist.get(dep.pkg.as_str()).is_none_or(|&cur| nd < cur) {
                dist.insert(dep.pkg.as_str(), nd);
                if weight == 0 {
                    queue.push_front((dep.pkg.as_str(), nd));
                } else {
                    queue.push_back((dep.pkg.as_str(), nd));
                }
            }
        }
    }

    let mut out: Vec<DepCrate> = dist
        .iter()
        .filter_map(|(id, &depth)| {
            let pkg = pkgs.get(id)?;
            pkg.source.as_ref()?;
            Some(DepCrate {
                name: pkg.name.clone(),
                version: pkg.version.clone(),
                manifest_dir: pkg.manifest_path.parent()?.to_path_buf(),
                depth,
                refs: usage.get(&pkg.name.replace('-', "_")).copied().unwrap_or(0),
            })
        })
        .collect();
    out.sort_by(|a, b| {
        (a.depth, Reverse(a.refs), &a.name, &a.version).cmp(&(
            b.depth,
            Reverse(b.refs),
            &b.name,
            &b.version,
        ))
    });
    out
}

fn crate_sources(dir: &Path) -> Vec<(String, PathBuf, u64)> {
    let src = dir.join("src");
    let mut files: Vec<(String, PathBuf, u64)> = WalkDir::new(&src)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_type().is_file() && e.path().extension().and_then(|s| s.to_str()) == Some("rs")
        })
        .filter_map(|e| {
            let rel = e
                .path()
                .strip_prefix(dir)
                .ok()?
                .to_string_lossy()
                .replace('\\', "/");
            let size = e.metadata().ok()?.len();
            Some((rel, e.into_path(), size))
        })
        .collect();
    files.sort_by_key(|(rel, _, _)| {
        (
            !matches!(rel.as_str(), "src/lib.rs" | "src/main.rs"),
            rel.clone(),
        )
    });
    files
}

const CRATE_HEADER_TOKENS: usize = 60;

/// Share of the layer one crate may use, with a floor so small budgets still fit a crate.
pub fn default_crate_cap(budget: usize) -> usize {
    (budget / 20).max(20_000)
}

pub fn pack_crates(crates: &[DepCrate], budget: usize) -> LayerOutput {
    pack_crates_with(crates, budget, default_crate_cap(budget))
}

pub fn pack_crates_with(crates: &[DepCrate], budget: usize, per_crate_cap: usize) -> LayerOutput {
    let open = "<layer_dependencies>\n";
    let close = "</layer_dependencies>\n";
    let mut used = count_tokens(open) + count_tokens(close);
    let reserve = (budget / 20).clamp(300, 6_000).min(budget / 2);
    let limit = budget.saturating_sub(reserve);

    let mut body = String::new();
    let mut included = 0;
    let mut omitted: Vec<&DepCrate> = Vec::new();
    for (i, c) in crates.iter().enumerate() {
        let remaining = limit.saturating_sub(used);
        if remaining < 200 {
            omitted.extend(&crates[i..]);
            break;
        }
        let crate_budget = remaining
            .min(per_crate_cap)
            .saturating_sub(CRATE_HEADER_TOKENS);
        let mut blocks = String::new();
        let mut tokens = 0;
        let mut left_out = 0;
        let files = crate_sources(&c.manifest_dir);
        let candidates = files.len();
        for (rel, path, size) in files {
            if size > MAX_FILE_BYTES
                || (size as usize) / MAX_BYTES_PER_TOKEN > crate_budget.saturating_sub(tokens)
            {
                left_out += 1;
                continue;
            }
            let Ok(content) = fs::read_to_string(&path) else {
                left_out += 1;
                continue;
            };
            let block = dep_file_block(&rel, &redact_secrets(&content));
            let t = count_tokens(&block);
            if tokens + t > crate_budget {
                left_out += 1;
                continue;
            }
            tokens += t;
            blocks.push_str(&block);
        }
        if candidates == left_out {
            omitted.push(c);
            continue;
        }
        let truncated = if left_out > 0 {
            format!(" truncated_files=\"{left_out}\"")
        } else {
            String::new()
        };
        let header = format!(
            "<crate name=\"{}\" version=\"{}\" depth=\"{}\" workspace_refs=\"{}\"{truncated}>\n",
            escape_attr(&c.name),
            escape_attr(&c.version),
            c.depth,
            c.refs
        );
        let footer = "</crate>\n";
        let total = count_tokens(&header) + tokens + count_tokens(footer);
        if used + total > limit {
            omitted.push(c);
            continue;
        }
        used += total;
        included += 1;
        body.push_str(&header);
        body.push_str(&blocks);
        body.push_str(footer);
    }

    let mut xml = String::from(open);
    xml.push_str(&body);
    if !omitted.is_empty() {
        let mut list = String::new();
        let mut spent = 0;
        let mut listed = 0;
        for c in &omitted {
            let line = format!("{}@{} (depth {})\n", c.name, c.version, c.depth);
            let cost = count_tokens(&line);
            if spent + cost + 120 > reserve {
                break;
            }
            spent += cost;
            listed += 1;
            list.push_str(&line);
        }
        xml.push_str(&format!(
            "<truncation layer=\"dependencies\" included_crates=\"{included}\" candidate_crates=\"{}\" omitted_crates=\"{}\" listed=\"{listed}\" order=\"depth, then workspace references\">{}</truncation>\n",
            crates.len(),
            omitted.len(),
            cdata(&format!("\n{list}"))
        ));
    }
    xml.push_str(close);
    let tokens = count_tokens(&xml);
    LayerOutput {
        coverage: LayerCoverage {
            budget,
            used: tokens,
            included,
            total: crates.len(),
            unit: "crates".into(),
            truncated: !omitted.is_empty(),
        },
        xml,
        tokens,
        warnings: Vec::new(),
    }
}

pub fn pack_dependencies(
    root: &Path,
    budget: usize,
    usage: &HashMap<String, usize>,
) -> LayerOutput {
    if !root.join("Cargo.toml").exists() {
        return LayerOutput::note(
            "layer_dependencies",
            "crates",
            budget,
            "no Cargo.toml: nothing to resolve",
        );
    }
    match run_cargo_metadata(root) {
        Ok(meta) => pack_crates(&select_dependencies(&meta, usage), budget),
        Err(e) => {
            let mut out = LayerOutput::note(
                "layer_dependencies",
                "crates",
                budget,
                "dependency layer is empty because cargo metadata failed; see bundle warnings",
            );
            out.warnings.push(format!("dependencies skipped: {e:#}. Generate Cargo.lock in the target repo first; omni never writes to it."));
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(name: &str, ver: &str, registry: bool) -> String {
        let id = format!("{name} {ver}");
        let source = if registry {
            "\"registry+https://github.com/rust-lang/crates.io-index\""
        } else {
            "null"
        };
        format!(
            "{{\"id\":\"{id}\",\"name\":\"{name}\",\"version\":\"{ver}\",\"manifest_path\":\"/reg/{name}-{ver}/Cargo.toml\",\"source\":{source}}}"
        )
    }

    fn node(id: &str, deps: &[(&str, Option<&str>)]) -> String {
        let deps: Vec<String> = deps
            .iter()
            .map(|(pkg, kind)| {
                let kind = kind
                    .map(|k| format!("\"{k}\""))
                    .unwrap_or_else(|| "null".into());
                format!("{{\"pkg\":\"{pkg}\",\"dep_kinds\":[{{\"kind\":{kind},\"target\":null}}]}}")
            })
            .collect();
        format!("{{\"id\":\"{id}\",\"deps\":[{}]}}", deps.join(","))
    }

    fn fixture_meta() -> CargoMetadata {
        // app -> serde (normal), tokio (normal), criterion (dev), cc (build), localdep (path)
        // tokio -> bytes (normal); serde -> serde_derive (normal); localdep -> itoa (normal)
        let pkgs = [
            pkg("app", "0.1.0", false),
            pkg("localdep", "0.1.0", false),
            pkg("serde", "1.0.0", true),
            pkg("tokio", "1.0.0", true),
            pkg("bytes", "1.0.0", true),
            pkg("serde_derive", "1.0.0", true),
            pkg("criterion", "0.5.0", true),
            pkg("cc", "1.0.0", true),
            pkg("itoa", "1.0.0", true),
        ];
        let nodes = [
            node(
                "app 0.1.0",
                &[
                    ("serde 1.0.0", None),
                    ("tokio 1.0.0", None),
                    ("criterion 0.5.0", Some("dev")),
                    ("cc 1.0.0", Some("build")),
                    ("localdep 0.1.0", None),
                ],
            ),
            node("localdep 0.1.0", &[("itoa 1.0.0", None)]),
            node("tokio 1.0.0", &[("bytes 1.0.0", None)]),
            node("serde 1.0.0", &[("serde_derive 1.0.0", None)]),
        ];
        let json = format!(
            "{{\"packages\":[{}],\"workspace_members\":[\"app 0.1.0\"],\"resolve\":{{\"nodes\":[{}]}}}}",
            pkgs.join(","),
            nodes.join(",")
        );
        serde_json::from_str(&json).unwrap()
    }

    #[test]
    fn selects_only_normal_dependencies() {
        let usage = HashMap::new();
        let names: Vec<String> = select_dependencies(&fixture_meta(), &usage)
            .into_iter()
            .map(|c| c.name)
            .collect();
        assert!(
            !names.contains(&"criterion".to_string()),
            "dev dependency packed"
        );
        assert!(
            !names.contains(&"cc".to_string()),
            "build dependency packed"
        );
        assert!(
            !names.contains(&"app".to_string()) && !names.contains(&"localdep".to_string()),
            "local crates are not dependency source"
        );
        for want in ["serde", "tokio", "bytes", "serde_derive", "itoa"] {
            assert!(names.contains(&want.to_string()), "{want} missing");
        }
    }

    #[test]
    fn orders_by_depth_then_workspace_use() {
        let usage = HashMap::from([
            ("tokio".to_string(), 40),
            ("serde".to_string(), 5),
            ("bytes".to_string(), 99),
        ]);
        let sel = select_dependencies(&fixture_meta(), &usage);
        let order: Vec<(&str, usize)> = sel.iter().map(|c| (c.name.as_str(), c.depth)).collect();
        // itoa hangs off a path crate, so it is as direct as serde and tokio.
        assert_eq!(
            order,
            vec![
                ("tokio", 1),
                ("serde", 1),
                ("itoa", 1),
                ("bytes", 2),
                ("serde_derive", 2)
            ]
        );
        assert_eq!(sel[0].refs, 40);
    }

    #[test]
    fn host_triple_is_read_from_rustc_output() {
        let out =
            "rustc 1.100.1\nbinary: rustc\nhost: x86_64-unknown-linux-gnu\nrelease: 1.100.1\n";
        assert_eq!(
            host_triple(out).as_deref(),
            Some("x86_64-unknown-linux-gnu")
        );
        assert_eq!(host_triple("nothing"), None);
    }

    fn crate_dir(root: &Path, name: &str, files: &[(&str, usize)]) -> DepCrate {
        let dir = root.join(name);
        for (rel, lines) in files {
            let p = dir.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            let body: String = (0..*lines)
                .map(|i| format!("pub fn f{i}() -> usize {{ {i} }}\n"))
                .collect();
            fs::write(p, body).unwrap();
        }
        DepCrate {
            name: name.into(),
            version: "1.0.0".into(),
            manifest_dir: dir,
            depth: 1,
            refs: 0,
        }
    }

    #[test]
    fn crates_are_whole_or_absent_never_empty_shells() {
        let tmp = tempfile::tempdir().unwrap();
        let crates = vec![
            crate_dir(tmp.path(), "a", &[("src/lib.rs", 400)]),
            crate_dir(tmp.path(), "b", &[("src/lib.rs", 400)]),
            crate_dir(tmp.path(), "c", &[("src/lib.rs", 400)]),
            crate_dir(tmp.path(), "nosrc", &[("README.md", 1)]),
        ];
        let one = count_tokens(&dep_file_block(
            "src/lib.rs",
            &fs::read_to_string(crates[0].manifest_dir.join("src/lib.rs")).unwrap(),
        ));
        let out = pack_crates_with(&crates, one * 2 + 700, usize::MAX);
        let doc = roxmltree::Document::parse(&out.xml).expect("well-formed");
        let packed: Vec<_> = doc
            .descendants()
            .filter(|n| n.has_tag_name("crate"))
            .collect();
        assert!(
            !packed.is_empty() && packed.len() < 3,
            "packed {}",
            packed.len()
        );
        for c in &packed {
            assert!(
                c.children().any(|n| n.has_tag_name("dep_file")),
                "empty crate shell"
            );
        }
        assert!(out.coverage.truncated && out.xml.contains("<truncation"));
        assert!(out.xml.contains("c@1.0.0 (depth 1)") && out.xml.contains("nosrc@1.0.0 (depth 1)"));
        assert_eq!(
            (out.coverage.included, out.coverage.total),
            (packed.len(), 4)
        );
    }

    #[test]
    fn one_crate_cannot_eat_the_layer_and_dep_files_are_numbered() {
        let tmp = tempfile::tempdir().unwrap();
        let big = crate_dir(
            tmp.path(),
            "big",
            &[("src/lib.rs", 10), ("src/huge.rs", 3000)],
        );
        let small = crate_dir(tmp.path(), "small", &[("src/lib.rs", 10)]);
        let out = pack_crates_with(&[big, small], 60_000, 2_000);
        assert!(
            out.xml.contains("<crate name=\"small\"") && out.xml.contains("truncated_files=\"1\"")
        );
        assert!(
            !out.xml.contains("src/huge.rs\">"),
            "huge file should not fit under the crate cap"
        );
        assert!(out.xml.contains("   1 | pub fn f0()"));
        assert!(out.xml.contains("workspace_refs=\"0\""));
        assert!(out.tokens <= 60_000);
    }

    #[test]
    fn lib_rs_is_packed_first() {
        let tmp = tempfile::tempdir().unwrap();
        let c = crate_dir(
            tmp.path(),
            "z",
            &[("src/a.rs", 5), ("src/lib.rs", 5), ("src/b.rs", 5)],
        );
        let names: Vec<String> = crate_sources(&c.manifest_dir)
            .into_iter()
            .map(|f| f.0)
            .collect();
        assert_eq!(names, vec!["src/lib.rs", "src/a.rs", "src/b.rs"]);
    }

    #[test]
    fn metadata_never_writes_into_the_repo() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join("src")).unwrap();
        fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname = \"fx\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(tmp.path().join("src/lib.rs"), "").unwrap();
        // No Cargo.lock: --locked must fail instead of creating one.
        let out = pack_dependencies(tmp.path(), 10_000, &HashMap::new());
        assert!(
            !tmp.path().join("Cargo.lock").exists(),
            "packing created Cargo.lock in the target repo"
        );
        assert!(
            out.warnings.iter().any(|w| w.contains("Cargo.lock")),
            "{:?}",
            out.warnings
        );
        assert!(out.xml.contains("<layer_dependencies>"));

        // With a lock file present it resolves and leaves the file untouched.
        assert!(
            Command::new("cargo")
                .args(["generate-lockfile", "--offline"])
                .current_dir(tmp.path())
                .status()
                .unwrap()
                .success()
        );
        let before = fs::read(tmp.path().join("Cargo.lock")).unwrap();
        let out = pack_dependencies(tmp.path(), 10_000, &HashMap::new());
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
        assert_eq!(fs::read(tmp.path().join("Cargo.lock")).unwrap(), before);
        assert_eq!(out.coverage.total, 0);
    }

    #[test]
    fn non_cargo_repos_get_a_note() {
        let tmp = tempfile::tempdir().unwrap();
        let out = pack_dependencies(tmp.path(), 10_000, &HashMap::new());
        assert!(out.xml.contains("no Cargo.toml") && out.warnings.is_empty());
    }
}
