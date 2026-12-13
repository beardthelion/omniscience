//! Keeps credentials out of the bundle: a filename deny-list for the workspace and
//! pattern redaction for every text the packer emits (files, diffs and traces).

use regex::{Captures, Regex};
use std::path::Path;
use std::sync::OnceLock;

/// True for files that normally hold credentials. Template files such as `.env.example`
/// and public keys (`id_rsa.pub`) are allowed.
pub fn is_secret_file(path: &Path) -> bool {
    let in_secret_dir = path.components().any(|c| {
        matches!(
            c.as_os_str().to_str(),
            Some(".ssh" | ".aws" | ".gnupg" | ".kube" | ".docker")
        )
    });
    if in_secret_dir {
        return true;
    }
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    if name == ".env" || name.ends_with(".env") {
        return true;
    }
    if let Some(suffix) = name.strip_prefix(".env.") {
        return !matches!(
            suffix,
            "example" | "sample" | "template" | "dist" | "defaults"
        );
    }
    if name.starts_with("id_") {
        return !name.ends_with(".pub");
    }
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name.as_str(), ""));
    let is_doc_or_source = matches!(
        ext,
        "md" | "rst" | "adoc" | "rs" | "py" | "go" | "ts" | "js" | "java" | "c" | "h"
    );
    if (name.starts_with("credentials")
        || name.starts_with("service-account")
        || name.starts_with("serviceaccount"))
        && !is_doc_or_source
    {
        return true;
    }
    if matches!(
        name.as_str(),
        ".netrc" | ".npmrc" | ".pypirc" | ".htpasswd" | "terraform.tfstate" | ".git-credentials"
    ) {
        return true;
    }
    if matches!(
        ext,
        "pem" | "key" | "p12" | "pfx" | "jks" | "keystore" | "ppk" | "tfvars" | "kdbx"
    ) {
        return true;
    }
    matches!(stem, "secret" | "secrets")
        && matches!(
            ext,
            "json" | "yml" | "yaml" | "toml" | "txt" | "ini" | "conf"
        )
}

struct Patterns {
    simple: Vec<(Regex, &'static str)>,
    assignment: Regex,
    url_credentials: Regex,
}

fn patterns() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| {
        let simple = [
            (r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----", "[REDACTED PRIVATE KEY]"),
            (r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----", "[REDACTED PRIVATE KEY]"),
            (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "[REDACTED AWS KEY ID]"),
            (r"\bgh[pousr]_[A-Za-z0-9]{30,}\b", "[REDACTED GITHUB TOKEN]"),
            (r"\bgithub_pat_[A-Za-z0-9_]{20,}", "[REDACTED GITHUB TOKEN]"),
            (r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,}", "[REDACTED API KEY]"),
            (r"\bxox[abprs]-[A-Za-z0-9\-]{10,}", "[REDACTED SLACK TOKEN]"),
            (r"\bAIza[0-9A-Za-z_\-]{35}\b", "[REDACTED GOOGLE API KEY]"),
            (r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", "[REDACTED JWT]"),
        ]
        .into_iter()
        .map(|(re, rep)| (Regex::new(re).expect("static pattern"), rep))
        .collect();
        Patterns {
            simple,
            assignment: Regex::new(
                r#"(?i)(\b[A-Za-z0-9_.\-]*(?:secret|passw(?:or)?d|token|api[_\-]?key|apikey|private[_\-]?key|access[_\-]?key)[A-Za-z0-9_.\-]*["']?\s*[:=]\s*["']?)([A-Za-z0-9_\-/+=.]{16,})"#,
            )
            .expect("static pattern"),
            url_credentials: Regex::new(r"(://[^/\s:@]+:)([^@\s/]{3,})(@)").expect("static pattern"),
        }
    })
}

/// Replaces obvious credentials with `[REDACTED ...]` markers. Assignments such as
/// `API_KEY=...` are only redacted when the value mixes letters and digits, so identifiers
/// and prose are left alone. It errs toward redacting: a public hex address assigned to a
/// `*_TOKEN` variable is redacted too.
pub fn redact_secrets(text: &str) -> String {
    let p = patterns();
    let mut out = text.to_string();
    for (re, rep) in &p.simple {
        if re.is_match(&out) {
            out = re.replace_all(&out, *rep).into_owned();
        }
    }
    out = p
        .assignment
        .replace_all(&out, |c: &Captures| {
            let value = &c[2];
            let has_digit = value.bytes().any(|b| b.is_ascii_digit());
            let has_alpha = value.bytes().any(|b| b.is_ascii_alphabetic());
            if has_digit && has_alpha {
                format!("{}[REDACTED]", &c[1])
            } else {
                c[0].to_string()
            }
        })
        .into_owned();
    p.url_credentials
        .replace_all(&out, "${1}[REDACTED]${3}")
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_list_covers_credential_files() {
        for p in [
            ".env",
            "app/.env.local",
            ".env.production",
            "config/prod.env",
            "certs/server.pem",
            "k/tls.key",
            "id_rsa",
            "home/.ssh/config",
            "credentials.json",
            "credentials",
            "secrets.yml",
            "infra/prod.tfvars",
            ".npmrc",
            "svc/service-account-prod.json",
            "ID_ED25519",
        ] {
            assert!(is_secret_file(Path::new(p)), "{p} should be denied");
        }
    }

    #[test]
    fn deny_list_keeps_templates_public_keys_and_lookalike_source() {
        for p in [
            ".env.example",
            ".env.sample",
            "id_rsa.pub",
            "crates/cli/src/secret_file.rs",
            "src/webhook_secret.rs",
            "tests/secret_args.rs",
            "src/keys.rs",
            "docs/credentials-guide.md",
            "src/env.rs",
        ] {
            assert!(!is_secret_file(Path::new(p)), "{p} should be kept");
        }
    }

    #[test]
    fn redacts_private_keys_and_vendor_tokens() {
        let pem = "+-----BEGIN OPENSSH PRIVATE KEY-----\n+b3BlbnNzaC1rZXk\n+-----END OPENSSH PRIVATE KEY-----\n";
        let out = redact_secrets(pem);
        assert!(out.contains("[REDACTED PRIVATE KEY]") && !out.contains("b3BlbnNz"));

        let ghp = format!("t = ghp_{}", "a1B2".repeat(10));
        assert_eq!(redact_secrets(&ghp), "t = [REDACTED GITHUB TOKEN]");
        assert_eq!(
            redact_secrets("k=AKIAABCDEFGHIJKLMNOP"),
            "k=[REDACTED AWS KEY ID]"
        );
        assert!(redact_secrets("sk-proj-abcdefghijklmnopqrstuvwx").starts_with("[REDACTED"));
        assert_eq!(
            redact_secrets("postgres://app:hunter22@db/x"),
            "postgres://app:[REDACTED]@db/x"
        );
    }

    #[test]
    fn redacts_assignments_that_look_like_secrets_only() {
        assert_eq!(
            redact_secrets("DB_PASSWORD=Sup3rSecretValue99"),
            "DB_PASSWORD=[REDACTED]"
        );
        assert_eq!(
            redact_secrets("\"api_key\": \"k9f8a7b6c5d4e3f2a1\""),
            "\"api_key\": \"[REDACTED]\""
        );
        // identifiers and prose are left alone
        let code = "let token = generate_token_value_here();\nfn token_len(secret: &str) -> usize";
        assert_eq!(redact_secrets(code), code);
        assert_eq!(
            redact_secrets("Password = postgresPassword"),
            "Password = postgresPassword"
        );
    }
}
