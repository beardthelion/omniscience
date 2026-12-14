//! Where a pack target comes from: a local repository, or a URL that is cloned first.
//!
//! Cloning is deliberately boring: a full `git clone`, because the git-history layer is a
//! third of the bundle and a shallow clone would silently gut it. The clone lands in a
//! temporary directory that is removed when the pack finishes, unless `--keep-clone` names
//! a directory.

use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;
use walkdir::WalkDir;

/// A clone bigger than this is refused instead of packed. The packer reads every file to
/// count its tokens and would spend minutes on a checkout that is mostly vendored data.
const MAX_CLONE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// A resolved pack target. The clone, if any, lives as long as this value.
pub struct RepoSource {
    path: PathBuf,
    _clone: Option<TempDir>,
}

impl RepoSource {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// A URL with a scheme, or the scp-like `git@host:owner/repo` form.
pub fn looks_like_url(input: &str) -> bool {
    ["http://", "https://", "git://", "ssh://", "file://"]
        .iter()
        .any(|prefix| input.starts_with(prefix))
        || (input.starts_with("git@") && input.contains(':'))
}

/// Decide between "pack this path" and "clone this URL, then pack it".
///
/// An existing path always wins, so a directory named like a URL is never cloned over.
pub fn resolve(input: &str, keep: Option<&Path>) -> Result<RepoSource> {
    let local = Path::new(input);
    if local.exists() || !looks_like_url(input) {
        return Ok(RepoSource {
            path: local.to_path_buf(),
            _clone: None,
        });
    }

    let (dest, guard) = match keep {
        Some(dir) => {
            if dir.exists() {
                bail!("--keep-clone {} already exists", dir.display());
            }
            (dir.to_path_buf(), None)
        }
        None => {
            let tmp =
                TempDir::new().context("could not create a temporary directory for the clone")?;
            (tmp.path().join("repo"), Some(tmp))
        }
    };

    clone(input, &dest)?;
    let size = dir_size(&dest);
    if size > MAX_CLONE_BYTES {
        bail!(
            "{} is {:.1} GB, over the {} GB clone limit; clone it yourself and pass the path",
            input,
            size as f64 / 1e9,
            MAX_CLONE_BYTES / (1024 * 1024 * 1024)
        );
    }
    Ok(RepoSource {
        path: dest,
        _clone: guard,
    })
}

fn clone(url: &str, dest: &Path) -> Result<()> {
    let mut cmd = Command::new("git");
    // Never sit waiting on a username prompt in a non-interactive run.
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    if let Ok(token) = std::env::var("GITHUB_TOKEN").or_else(|_| std::env::var("OMNI_GIT_TOKEN")) {
        // A token in the URL is written to .git/config and then packed with the history
        // layer. The helper reads it from the environment instead, so it is never on disk.
        cmd.env("OMNI_CLONE_TOKEN", token);
        cmd.arg("-c").arg(
            "credential.helper=!f() { echo username=x-access-token; echo \"password=$OMNI_CLONE_TOKEN\"; }; f",
        );
    }
    cmd.arg("clone").arg("--quiet").arg("--").arg(url).arg(dest);
    let out = cmd
        .output()
        .with_context(|| "could not run git; is it installed?")?;
    if !out.status.success() {
        bail!(
            "git clone {} failed: {}",
            url,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

fn dir_size(dir: &Path) -> u64 {
    WalkDir::new(dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    }

    fn a_repo(dir: &Path) {
        fs::create_dir_all(dir).unwrap();
        git(dir, &["init", "-q"]);
        fs::write(dir.join("README.md"), "hello").unwrap();
        git(dir, &["add", "."]);
        git(dir, &["commit", "-q", "-m", "first"]);
    }

    #[test]
    fn url_detection() {
        for url in [
            "https://github.com/beardthelion/omniscience",
            "http://example.invalid/x.git",
            "git@github.com:beardthelion/omniscience.git",
            "ssh://git@example.invalid/x",
            "file:///tmp/x",
        ] {
            assert!(looks_like_url(url), "{url}");
        }
        for path in [".", "..", "repo", "/tmp/x", "a/b", "https_cache"] {
            assert!(!looks_like_url(path), "{path}");
        }
    }

    #[test]
    fn an_existing_path_is_never_cloned() {
        let tmp = TempDir::new().unwrap();
        let src = resolve(tmp.path().to_str().unwrap(), None).unwrap();
        assert_eq!(src.path(), tmp.path());
    }

    #[test]
    fn a_file_url_is_cloned_and_removed_with_the_source() {
        let tmp = TempDir::new().unwrap();
        let origin = tmp.path().join("origin");
        a_repo(&origin);

        let url = format!("file://{}", origin.display());
        let src = resolve(&url, None).unwrap();
        assert!(src.path().join("README.md").exists());
        assert!(
            src.path().join(".git").is_dir(),
            "history needs a full clone"
        );

        let cloned = src.path().to_path_buf();
        drop(src);
        assert!(
            !cloned.exists(),
            "the clone should go when the source is dropped"
        );
    }

    #[test]
    fn keep_clone_leaves_the_checkout_and_refuses_to_reuse_it() {
        let tmp = TempDir::new().unwrap();
        let origin = tmp.path().join("origin");
        a_repo(&origin);
        let url = format!("file://{}", origin.display());
        let keep = tmp.path().join("kept");

        {
            let src = resolve(&url, Some(&keep)).unwrap();
            assert_eq!(src.path(), keep);
        }
        assert!(keep.join("README.md").exists(), "keep-clone must survive");

        let again = resolve(&url, Some(&keep));
        assert!(again.is_err());
    }

    #[test]
    fn a_token_is_not_written_into_the_clone() {
        let tmp = TempDir::new().unwrap();
        let origin = tmp.path().join("origin");
        a_repo(&origin);
        let url = format!("file://{}", origin.display());
        // SAFETY: single-threaded test, and the variable is only read by the child git.
        unsafe { std::env::set_var("GITHUB_TOKEN", "ghp_secret_do_not_leak") };
        let src = resolve(&url, None).unwrap();
        let config = fs::read_to_string(src.path().join(".git/config")).unwrap();
        unsafe { std::env::remove_var("GITHUB_TOKEN") };
        assert!(!config.contains("ghp_secret_do_not_leak"), "{config}");
    }
}
