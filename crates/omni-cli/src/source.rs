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

/// The only place a clone token is ever sent: GitHub, over https. A token offered to any
/// host that answers 401 would hand it to whoever runs that host, and over plain http to
/// anyone on the path as well.
fn token_allowed_for(url: &str) -> bool {
    let Some(rest) = url
        .get(..8)
        .filter(|scheme| scheme.eq_ignore_ascii_case("https://"))
        .map(|_| &url[8..])
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    authority.eq_ignore_ascii_case("github.com")
}

fn clone(url: &str, dest: &Path) -> Result<()> {
    let token = std::env::var("GITHUB_TOKEN")
        .or_else(|_| std::env::var("OMNI_GIT_TOKEN"))
        .ok();
    let out = clone_command(url, dest, token.as_deref())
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

fn clone_command(url: &str, dest: &Path, token: Option<&str>) -> Command {
    let mut cmd = Command::new("git");
    // Never sit waiting on a username prompt in a non-interactive run.
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    if let Some(token) = token.filter(|_| token_allowed_for(url)) {
        // A token in the URL is written to .git/config and then packed with the history
        // layer. The helper reads it from the environment instead, so it is never on disk.
        // It is scoped to https://github.com, so a redirect elsewhere never sees it either.
        cmd.env("OMNI_CLONE_TOKEN", token);
        cmd.arg("-c").arg(
            "credential.https://github.com.helper=!f() { echo username=x-access-token; echo \"password=$OMNI_CLONE_TOKEN\"; }; f",
        );
    }
    cmd.arg("clone").arg("--quiet").arg("--").arg(url).arg(dest);
    cmd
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

    #[test]
    fn only_github_over_https_gets_the_token() {
        for url in [
            "https://github.com/beardthelion/omniscience",
            "https://github.com/beardthelion/omniscience.git",
            "HTTPS://GitHub.com/beardthelion/omniscience",
        ] {
            assert!(token_allowed_for(url), "{url}");
        }
        for url in [
            "http://github.com/beardthelion/omniscience",
            "https://github.com.evil.example/x",
            "https://evil.example/github.com/x",
            "https://user@github.com/x",
            "https://github.com:8443/x",
            "https://gist.github.com/x",
            "http://127.0.0.1:8765/x.git",
            "git@github.com:beardthelion/omniscience.git",
            "ssh://git@github.com/beardthelion/omniscience",
            "git://github.com/beardthelion/omniscience",
            "file:///tmp/x",
        ] {
            assert!(!token_allowed_for(url), "{url}");
        }
    }

    fn has_token_helper(cmd: &Command) -> bool {
        let args: Vec<_> = cmd.get_args().map(|a| a.to_string_lossy()).collect();
        let envs: Vec<_> = cmd.get_envs().map(|(k, _)| k.to_string_lossy()).collect();
        args.iter().any(|a| a.contains("OMNI_CLONE_TOKEN"))
            || envs.iter().any(|k| k == "OMNI_CLONE_TOKEN")
    }

    #[test]
    fn the_helper_is_scoped_to_github_and_only_added_for_it() {
        let dest = Path::new("/nonexistent/dest");
        let github = clone_command("https://github.com/o/r", dest, Some("t"));
        assert!(has_token_helper(&github));
        let scoped = github.get_args().any(|a| {
            a.to_string_lossy()
                .starts_with("credential.https://github.com.helper=")
        });
        assert!(scoped, "the helper must not be a bare credential.helper");

        for url in ["http://127.0.0.1:1/x.git", "https://example.invalid/x.git"] {
            assert!(
                !has_token_helper(&clone_command(url, dest, Some("t"))),
                "{url}"
            );
        }
        assert!(!has_token_helper(&clone_command(
            "https://github.com/o/r",
            dest,
            None
        )));
    }

    /// A plain-http server that answers every request with a Basic auth challenge and
    /// reports whether any request came back carrying credentials.
    #[test]
    fn a_401_over_http_never_receives_the_token() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        use std::sync::mpsc;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (seen_tx, seen_rx) = mpsc::channel::<String>();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                    let _ = seen_tx.send(line.clone());
                    line.clear();
                }
                let _ = stream.write_all(
                    b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });

        let tmp = TempDir::new().unwrap();
        let url = format!("http://127.0.0.1:{port}/o/r.git");
        let out = clone_command(&url, &tmp.path().join("repo"), Some("FAKE-TOKEN"))
            .output()
            .unwrap();
        assert!(!out.status.success());

        let headers: Vec<String> = seen_rx.try_iter().collect();
        assert!(
            headers.iter().any(|h| h.starts_with("GET ")),
            "git never reached the server: {headers:?}"
        );
        assert!(
            !headers
                .iter()
                .any(|h| h.to_ascii_lowercase().starts_with("authorization:")),
            "credentials were sent: {headers:?}"
        );
    }
}
