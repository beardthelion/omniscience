//! Evidence anchors: the file:line, commit, crate@version and step references an answer must
//! cite. They are matched against what the bundle actually emits, not against strings invented
//! for the benchmark.

use crate::index::Chunk;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Anchor {
    /// A workspace file and a 1-indexed line.
    Line { path: String, line: usize },
    /// A commit, by full 40-hex sha.
    Commit { sha: String },
    /// A dependency crate at an exact version.
    Crate { name: String, version: String },
    /// A trace step, `[step_N]`.
    Step { n: usize },
    /// A literal, matched case-insensitively.
    Text(String),
}

impl Anchor {
    /// The citation an answer would write, e.g. `src/a.rs:42` or `commit:3f9a1c2`.
    pub fn label(&self) -> String {
        match self {
            Anchor::Line { path, line } => format!("{path}:{line}"),
            Anchor::Commit { sha } => format!("commit:{}", &sha[..7.min(sha.len())]),
            Anchor::Crate { name, version } => format!("{name}@{version}"),
            Anchor::Step { n } => format!("step_{n}"),
            Anchor::Text(t) => t.clone(),
        }
    }
}

fn numbered_line(line: &str) -> Option<usize> {
    let (num, _) = line.trim_start().split_once(" | ")?;
    num.parse().ok()
}

/// True if the retrieved chunks contain the evidence the anchor points at.
pub fn found_in_chunks(anchor: &Anchor, chunks: &[&Chunk]) -> bool {
    chunks.iter().any(|c| match anchor {
        Anchor::Line { path, line } => {
            c.context.krate.is_none()
                && c.context.file.as_deref() == Some(path.as_str())
                && c.text.lines().any(|l| numbered_line(l) == Some(*line))
        }
        Anchor::Commit { sha } => c.context.commit.as_deref() == Some(sha.as_str()),
        Anchor::Crate { name, version } => c
            .context
            .krate
            .as_ref()
            .is_some_and(|(n, v)| n == name && v == version),
        Anchor::Step { n } => c.text.contains(&format!("[step_{n}] ")),
        Anchor::Text(t) => c.text.to_lowercase().contains(&t.to_lowercase()),
    })
}

/// True if `needle` occurs in `haystack` and is not immediately followed by more of the same
/// token (so `step_11` does not match `step_112`, nor `0.3.1` match `0.3.10`).
fn has_boundary_match(haystack: &str, needle: &str) -> bool {
    haystack.match_indices(needle).any(|(i, _)| {
        !haystack[i + needle.len()..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// True if a free-text answer cites the anchor. Commits may be cited by any prefix of at least
/// seven hex digits.
pub fn found_in_answer(anchor: &Anchor, answer: &str) -> bool {
    let lower = answer.to_lowercase();
    match anchor {
        Anchor::Line { path, line } => {
            has_boundary_match(&lower, &format!("{}:{line}", path.to_lowercase()))
        }
        Anchor::Commit { sha } => lower.contains(&sha[..7.min(sha.len())].to_lowercase()),
        Anchor::Crate { name, version } => {
            has_boundary_match(&lower, &format!("{name}@{version}").to_lowercase())
        }
        Anchor::Step { n } => has_boundary_match(&lower, &format!("step_{n}")),
        Anchor::Text(t) => lower.contains(&t.to_lowercase()),
    }
}

pub fn count_found_in_answer(anchors: &[Anchor], answer: &str) -> usize {
    anchors
        .iter()
        .filter(|a| found_in_answer(a, answer))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::ChunkedRagIndex;
    use omni_packer::xml::{commit_block, file_block};

    #[test]
    fn answers_are_matched_on_citations() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let ans =
            "Seen at src/a.rs:42 via commit 0123456 and fastbuf@0.3.1, see step_112 and PR #412.";
        assert!(found_in_answer(
            &Anchor::Line {
                path: "src/a.rs".into(),
                line: 42
            },
            ans
        ));
        assert!(
            !found_in_answer(
                &Anchor::Line {
                    path: "src/a.rs".into(),
                    line: 4
                },
                ans
            ),
            "prefix of 42 must not match"
        );
        assert!(found_in_answer(&Anchor::Commit { sha: sha.into() }, ans));
        assert!(found_in_answer(
            &Anchor::Crate {
                name: "fastbuf".into(),
                version: "0.3.1".into()
            },
            ans
        ));
        assert!(!found_in_answer(
            &Anchor::Crate {
                name: "fastbuf".into(),
                version: "0.3.1".into()
            },
            "fastbuf@0.3.10"
        ));
        assert!(!found_in_answer(
            &Anchor::Crate {
                name: "fastbuf".into(),
                version: "0.3.10".into()
            },
            "fastbuf@0.3.1"
        ));
        assert!(
            found_in_answer(&Anchor::Step { n: 112 }, ans)
                && !found_in_answer(&Anchor::Step { n: 11 }, ans)
        );
        assert!(found_in_answer(&Anchor::Text("pr #412".into()), ans));
        assert_eq!(
            count_found_in_answer(&[Anchor::Step { n: 112 }, Anchor::Step { n: 7 }], ans),
            1
        );
    }

    #[test]
    fn chunk_matching_uses_context_not_literal_strings() {
        let mut p = String::from("<layer_workspace>\n");
        let body: String = (1..=300).map(|i| format!("line number {i}\n")).collect();
        p.push_str(&file_block("src/a.rs", &body));
        p.push_str("</layer_workspace>\n<layer_git_history>\n");
        let sha = "f".repeat(40);
        p.push_str(&commit_block(
            &sha,
            &format!("===COMMIT {sha} | d | a | s===\n+x"),
        ));
        p.push_str("</layer_git_history>\n");
        let idx = ChunkedRagIndex::build(&p, 600);
        assert!(idx.chunks.len() > 3);
        let line250: Vec<&Chunk> = idx
            .chunks
            .iter()
            .filter(|c| c.text.contains("line number 250"))
            .collect();
        assert_eq!(line250.len(), 1);
        // The literal "src/a.rs:250" appears nowhere, yet the chunk is evidence for it.
        assert!(!p.contains("src/a.rs:250"));
        assert!(found_in_chunks(
            &Anchor::Line {
                path: "src/a.rs".into(),
                line: 250
            },
            &line250
        ));
        assert!(!found_in_chunks(
            &Anchor::Line {
                path: "src/a.rs".into(),
                line: 251
            },
            &line250[..0]
        ));
        assert!(!found_in_chunks(
            &Anchor::Line {
                path: "src/other.rs".into(),
                line: 250
            },
            &line250
        ));
        let all: Vec<&Chunk> = idx.chunks.iter().collect();
        assert!(found_in_chunks(&Anchor::Commit { sha }, &all));
        assert!(!found_in_chunks(
            &Anchor::Commit {
                sha: "e".repeat(40)
            },
            &all
        ));
    }
}
