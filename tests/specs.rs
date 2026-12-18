//! The requirement IDs cited in the repository match those of `specs/`.
//!
//! `specs/README.md` explains the convention. An acceptance criterion counts as
//! implemented once a comment in `src/` or `tests/` cites it.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// The IDs of every `spec.md`, each with its slug.
#[derive(Default)]
struct Requirements {
    active: BTreeSet<String>,
    /// Struck through: removed, or replaced by another one.
    retired: BTreeSet<String>,
}

impl Requirements {
    fn read() -> Self {
        let mut requirements = Self::default();
        for entry in fs::read_dir(root().join("specs")).unwrap() {
            let directory = entry.unwrap().path();
            if !directory.is_dir() {
                continue;
            }
            let slug = directory.file_name().unwrap().to_str().unwrap();
            let spec = fs::read_to_string(directory.join("spec.md")).unwrap();
            for line in spec.lines() {
                requirements.add(slug, line);
            }
        }
        assert!(!requirements.active.is_empty());
        requirements
    }

    /// Adds the ID that a heading or a list item defines, if any.
    fn add(&mut self, slug: &str, line: &str) {
        let Some(item) = line.strip_prefix("### ").or(line.strip_prefix("- ")) else {
            return;
        };
        let (ids, text, end) = match item.strip_prefix("~~") {
            Some(text) => (&mut self.retired, text, "~~"),
            None => (&mut self.active, item, ":"),
        };
        if let Some((id, rest)) = split_id(text)
            && rest.starts_with(end)
        {
            assert!(
                ids.insert(format!("{slug}#{id}")),
                "{slug}#{id} is defined twice"
            );
        }
    }
}

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// Splits a text that starts with a requirement ID after that ID.
fn split_id(text: &str) -> Option<(String, &str)> {
    let (kind, rest) = ["FR-", "AC-", "NFR-"]
        .into_iter()
        .find_map(|kind| Some((kind, text.strip_prefix(kind)?)))?;
    let end = rest.find(|c: char| !c.is_ascii_digit() && c != '.');
    // A full stop after the ID ends the sentence.
    let number = rest[..end.unwrap_or(rest.len())].trim_end_matches('.');
    (!number.is_empty()).then(|| (format!("{kind}{number}"), &rest[number.len()..]))
}

/// The IDs cited with their slug in a file, or in every file of a directory.
fn citations(path: &Path) -> BTreeSet<String> {
    if path.is_dir() {
        return fs::read_dir(path)
            .unwrap()
            .flat_map(|entry| citations(&entry.unwrap().path()))
            .collect();
    }
    let text = fs::read_to_string(path).unwrap();
    text.match_indices('#')
        .filter_map(|(position, _)| {
            let (before, after) = text.split_at(position);
            let slug = before
                .rsplit(|c: char| !c.is_ascii_lowercase() && !c.is_ascii_digit() && c != '-')
                .next()?;
            let (id, _) = split_id(after.strip_prefix('#')?)?;
            (!slug.is_empty()).then(|| format!("{slug}#{id}"))
        })
        .collect()
}

fn cited_by_code() -> BTreeSet<String> {
    let [src, tests] = ["src", "tests"].map(|name| citations(&root().join(name)));
    &src | &tests
}

#[test]
fn every_cited_requirement_exists() {
    let requirements = Requirements::read();
    let mut cited = cited_by_code();
    for name in [
        "specs",
        "format.md",
        "README.md",
        "SECURITY.md",
        "deny.toml",
    ] {
        cited.extend(citations(&root().join(name)));
    }
    let known = &requirements.active | &requirements.retired;
    let unknown: Vec<_> = cited.difference(&known).collect();
    assert!(unknown.is_empty(), "not in specs/: {unknown:#?}");
}

#[test]
#[ignore = "specs can be ahead of the code between releases"]
fn every_criterion_is_implemented() {
    let requirements = Requirements::read();
    let cited = cited_by_code();
    let missing: Vec<_> = requirements
        .active
        .difference(&cited)
        .filter(|id| id.contains("#AC-"))
        .collect();
    let outdated: Vec<_> = requirements.retired.intersection(&cited).collect();
    assert!(
        missing.is_empty() && outdated.is_empty(),
        "without a test: {missing:#?}\nretired but still cited: {outdated:#?}"
    );
}
