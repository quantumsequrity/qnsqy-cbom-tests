//! What the migration can use already: the libraries of programs, by whether
//! their version has post-quantum algorithms. The reports for people say it
//! before the findings.

use super::html::esc;
use super::tables::markdown_text;
use crate::error::terminal;
use crate::model::Inventory;
use std::fmt::Write as _;

/// The most lines about libraries in one report.
const MAX_LIBRARIES: usize = 12;

const HEADING: &str = "Libraries and post-quantum cryptography";
const NOTE: &str = "As the project of each library delivers it. Whether a program uses it is \
                    decided by the program and its settings.";

/// Each library with a known standing: whether it has them, its name with the
/// version, and what it has, or the version from which on it has them.
fn rows(inv: &Inventory) -> Vec<(bool, String, String)> {
    let known = crate::plan::libraries(inv);
    let have = known
        .have
        .into_iter()
        .map(|(name, what)| (true, name, what.to_string()));
    let lack = known
        .lack
        .into_iter()
        .map(|(name, since)| (false, name, format!("from {since} on")));
    have.chain(lack).collect()
}

/// The lines beyond the ones that are shown.
fn more(rows: usize) -> Option<String> {
    (rows > MAX_LIBRARIES).then(|| format!("{} more are in the CBOM.", rows - MAX_LIBRARIES))
}

/// The block of the plain report. Nothing where no standing is known.
pub(super) fn text(out: &mut String, inv: &Inventory) {
    let rows = rows(inv);
    if rows.is_empty() {
        return;
    }
    let _ = writeln!(out, "\n{HEADING}");
    for (has, name, what) in rows.iter().take(MAX_LIBRARIES) {
        let word = if *has { "yes " } else { "no  " };
        let _ = writeln!(out, "  {word} {}: {what}", terminal(name));
    }
    if let Some(more) = more(rows.len()) {
        let _ = writeln!(out, "  {more}");
    }
    let _ = writeln!(out, "  {NOTE}");
}

/// `yes: ` or `no: `, with what follows.
fn answer(has: bool, what: &str) -> String {
    format!("{}: {what}", if has { "yes" } else { "no" })
}

/// The block in Markdown.
pub(super) fn markdown(out: &mut String, inv: &Inventory) {
    let rows = rows(inv);
    if rows.is_empty() {
        return;
    }
    let _ = writeln!(
        out,
        "\n### {HEADING}\n\n| Library | Post-quantum algorithms |\n|---|---|"
    );
    for (has, name, what) in rows.iter().take(MAX_LIBRARIES) {
        let _ = writeln!(out, "| {} | {} |", markdown_text(name), answer(*has, what));
    }
    if let Some(more) = more(rows.len()) {
        let _ = writeln!(out, "\n{more}");
    }
    let _ = writeln!(out, "\n{NOTE}");
}

/// The block of the web page.
pub(super) fn html(out: &mut String, inv: &Inventory) {
    let rows = rows(inv);
    if rows.is_empty() {
        return;
    }
    let _ = writeln!(
        out,
        "<h2>{HEADING}</h2>\n<table>\n<tr><th>Library</th><th>Post-quantum algorithms</th></tr>"
    );
    for (has, name, what) in rows.iter().take(MAX_LIBRARIES) {
        let _ = writeln!(
            out,
            "<tr><td>{}</td><td>{}</td></tr>",
            esc(name),
            esc(&answer(*has, what))
        );
    }
    let more = more(rows.len()).map_or(String::new(), |more| format!("{more} "));
    let _ = writeln!(
        out,
        "<tr><td colspan=\"2\" class=\"note\">{more}{NOTE}</td></tr>\n</table>"
    );
}

#[cfg(test)]
mod tests {
    use crate::model::{Asset, AssetKind, Basis, Inventory, LibraryAsset, Occurrence};

    fn with(libraries: &[(&str, Option<&str>)]) -> Inventory {
        let mut inv = Inventory::new(10);
        for (at, (library, version)) in libraries.iter().enumerate() {
            inv.insert(Asset::new(
                format!("crypto/library/{at}"),
                (*library).to_string(),
                AssetKind::Library(LibraryAsset {
                    library: (*library).to_string(),
                    version: version.map(ToString::to_string),
                }),
                Basis::Read,
                Occurrence::at(&format!("usr/lib/{at}.so")),
            ));
        }
        inv.finish();
        crate::assess::assess(&mut inv);
        inv
    }

    const FOUR: &[(&str, Option<&str>)] = &[
        ("OpenSSL", Some("3.5.10")),
        ("OpenSSL", Some("3.0.13")),
        ("Go standard library", Some("1.27.5")),
        ("NSS", None),
        ("libmd", Some("1.1.0")),
    ];

    #[test]
    fn the_top_of_the_report_says_which_libraries_can_do_post_quantum() {
        let text = crate::output::text::report(&with(FOUR));
        let block = "Libraries and post-quantum cryptography\n  \
                     yes  Go standard library 1.27.5: ML-KEM, also in its TLS as X25519MLKEM768\n  \
                     yes  OpenSSL 3.5.10: ML-KEM, ML-DSA and SLH-DSA\n  \
                     no   OpenSSL 3.0.13: from OpenSSL 3.5 on\n";
        assert!(text.contains(block), "{text}");
        let first = text.find("Libraries and post-quantum").unwrap();
        assert!(first < text.find("How complete").unwrap());
    }

    #[test]
    fn the_other_reports_for_people_say_it_too() {
        let inv = with(FOUR);
        let table = "### Libraries and post-quantum cryptography\n\n\
                     | Library | Post-quantum algorithms |\n|---|---|\n\
                     | Go standard library 1.27.5 | yes: ML-KEM, also in its TLS as X25519MLKEM768 |\n\
                     | OpenSSL 3.5.10 | yes: ML-KEM, ML-DSA and SLH-DSA |\n\
                     | OpenSSL 3.0.13 | no: from OpenSSL 3.5 on |\n";
        let page = crate::output::tables::markdown(&inv);
        assert!(page.contains(table), "{page}");
        assert!(page.find(table).unwrap() < page.find("## Findings").unwrap());
        let page = crate::output::html::report(&inv, "2027-01-15T08:00:00Z");
        let row = "<tr><td>OpenSSL 3.0.13</td><td>no: from OpenSSL 3.5 on</td></tr>";
        assert!(page.contains(row), "{page}");
    }

    #[test]
    fn nothing_is_said_where_nothing_is_known() {
        let inv = with(&[("NSS", None), ("libmd", Some("1.1.0"))]);
        for page in [
            crate::output::text::report(&inv),
            crate::output::tables::markdown(&inv),
            crate::output::html::report(&inv, "2027-01-15T08:00:00Z"),
        ] {
            assert!(!page.contains("Libraries and post-quantum"), "{page}");
        }
    }

    #[test]
    fn a_long_list_is_cut_and_a_name_cannot_write_into_the_page() {
        let names: Vec<String> = (0..20).map(|at| format!("3.0.{at}<b>|\n")).collect();
        let many: Vec<(&str, Option<&str>)> = names
            .iter()
            .map(|version| ("OpenSSL", Some(version.as_str())))
            .collect();
        let inv = with(&many);
        let text = crate::output::text::report(&inv);
        assert!(text.contains("  8 more are in the CBOM.\n"), "{text}");
        assert!(!text.contains("<b>|\n"));
        let page = crate::output::tables::markdown(&inv);
        assert!(page.contains("\n8 more are in the CBOM.\n"), "{page}");
        assert!(page.contains("| OpenSSL 3.0.0\\<b\\>\\| "), "{page}");
        let page = crate::output::html::report(&inv, "2027-01-15T08:00:00Z");
        assert!(page.contains("8 more are in the CBOM."), "{page}");
        assert!(page.contains("OpenSSL 3.0.0&lt;b&gt;|"), "{page}");
    }
}
