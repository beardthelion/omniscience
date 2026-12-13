//! XML-safe emitters for the bundle.
//!
//! Attribute values are entity-escaped. File, diff and trace contents go inside CDATA
//! sections (with `]]>` split across two sections) so source code stays readable and a line
//! such as `</file>` in a repo cannot close a bundle element. Characters XML 1.0 cannot carry
//! are replaced with U+FFFD. Every emitter lives here so the packer and the synthetic
//! benchmark bundle cannot drift apart.

use std::borrow::Cow;

fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

/// Replaces characters that are illegal in XML 1.0 with U+FFFD.
pub fn sanitize(s: &str) -> Cow<'_, str> {
    if s.chars().all(is_xml_char) {
        return Cow::Borrowed(s);
    }
    Cow::Owned(
        s.chars()
            .map(|c| if is_xml_char(c) { c } else { '\u{FFFD}' })
            .collect(),
    )
}

/// Escapes a string for use inside a double-quoted attribute value.
pub fn escape_attr(s: &str) -> String {
    let clean = sanitize(s);
    let mut out = String::with_capacity(clean.len());
    for c in clean.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            '\t' => out.push_str("&#9;"),
            c => out.push(c),
        }
    }
    out
}

/// Wraps text in a CDATA section, splitting any `]]>` it contains.
pub fn cdata(s: &str) -> String {
    let clean = sanitize(s);
    format!("<![CDATA[{}]]>", clean.replace("]]>", "]]]]><![CDATA[>"))
}

/// Prefixes each line with its 1-indexed number, `{:>4} | line`.
pub fn number_lines(content: &str) -> String {
    content
        .lines()
        .enumerate()
        .map(|(i, line)| format!("{:>4} | {line}", i + 1))
        .collect::<Vec<_>>()
        .join("\n")
}

/// A workspace file with 1-indexed line numbers.
pub fn file_block(path: &str, content: &str) -> String {
    format!(
        "<file path=\"{}\">{}</file>\n",
        escape_attr(path),
        cdata(&format!("\n{}\n", number_lines(content)))
    )
}

/// A dependency source file with 1-indexed line numbers.
pub fn dep_file_block(path: &str, content: &str) -> String {
    format!(
        "<dep_file path=\"{}\">{}</dep_file>\n",
        escape_attr(path),
        cdata(&format!("\n{}\n", number_lines(content)))
    )
}

/// Opening tag of a dependency crate. `truncated_files` is the number of its files left out.
pub fn crate_open(
    name: &str,
    version: &str,
    depth: usize,
    refs: usize,
    truncated_files: usize,
) -> String {
    let truncated = if truncated_files > 0 {
        format!(" truncated_files=\"{truncated_files}\"")
    } else {
        String::new()
    };
    format!(
        "<crate name=\"{}\" version=\"{}\" depth=\"{depth}\" workspace_refs=\"{refs}\"{truncated}>\n",
        escape_attr(name),
        escape_attr(version)
    )
}

/// One commit: the `===COMMIT` header line followed by its diff.
pub fn commit_block(sha: &str, text: &str) -> String {
    format!(
        "<commit sha=\"{}\">{}</commit>\n",
        escape_attr(sha),
        cdata(&format!("\n{}\n", text.trim_end_matches('\n')))
    )
}

/// The `===COMMIT` header line the packer asks git to print.
pub fn commit_header(sha: &str, date: &str, author: &str, subject: &str) -> String {
    format!("===COMMIT {sha} | {date} | {author} | {subject}===")
}

/// One trace log: every step is `[step_N] raw line`.
pub fn trace_block(source: &str, steps: &[(usize, String)]) -> String {
    let body: String = steps
        .iter()
        .map(|(n, line)| format!("[step_{n}] {line}\n"))
        .collect();
    format!(
        "<trace_log source=\"{}\">{}</trace_log>\n",
        escape_attr(source),
        cdata(&format!("\n{body}"))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parses(xml: &str) -> roxmltree::Document<'_> {
        roxmltree::Document::parse(xml).expect("well-formed XML")
    }

    #[test]
    fn attributes_are_entity_escaped() {
        let s = escape_attr("a\"b'c<d>&e\nf");
        assert_eq!(s, "a&quot;b&apos;c&lt;d&gt;&amp;e&#10;f");
        let doc_text = format!("<x a=\"{s}\"/>");
        assert_eq!(
            parses(&doc_text).root_element().attribute("a"),
            Some("a\"b'c<d>&e\nf")
        );
    }

    #[test]
    fn cdata_survives_terminators_and_tag_lookalikes() {
        let hostile = "x ]]> y\n</file>\n</layer_workspace>\n<file path=\"evil\">";
        let xml = format!("<r>{}</r>", cdata(hostile));
        let doc = parses(&xml);
        assert_eq!(doc.root_element().text(), Some(hostile));
    }

    #[test]
    fn illegal_control_characters_are_replaced() {
        let xml = format!("<r>{}</r>", cdata("a\u{0}b\u{1b}c\u{FFFE}d"));
        assert_eq!(
            parses(&xml).root_element().text(),
            Some("a\u{FFFD}b\u{FFFD}c\u{FFFD}d")
        );
        assert_eq!(escape_attr("a\u{0}b"), "a\u{FFFD}b");
    }

    #[test]
    fn file_block_numbers_lines_and_stays_well_formed() {
        let block = file_block("src/a&b.rs", "fn main() {}\nlet s = \"</file>\";\n");
        let doc = parses(&block);
        let file = doc.root_element();
        assert_eq!(file.attribute("path"), Some("src/a&b.rs"));
        let text = file.text().unwrap();
        assert!(text.contains("   1 | fn main() {}"));
        assert!(text.contains("   2 | let s = \"</file>\";"));
    }

    #[test]
    fn commit_and_trace_blocks_are_well_formed() {
        let header = commit_header(
            &"a".repeat(40),
            "2026-01-01T00:00:00Z",
            "A <b>",
            "fix & ]]> more",
        );
        let commit = commit_block(&"a".repeat(40), &format!("{header}\ndiff"));
        assert!(
            parses(&commit)
                .root_element()
                .text()
                .unwrap()
                .contains("fix & ]]> more")
        );
        let trace = trace_block(
            "run \"1\".ndjson",
            &[(1, "{\"a\":\"</trace_log>\"}".into())],
        );
        let doc = parses(&trace);
        assert_eq!(
            doc.root_element().attribute("source"),
            Some("run \"1\".ndjson")
        );
        assert!(doc.root_element().text().unwrap().contains("[step_1] {"));
    }
}
