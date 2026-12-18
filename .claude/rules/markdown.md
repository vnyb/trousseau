---
paths:
  - "**/*.md"
---

# Markdown rules

## Writing

- Write in plain English, with short sentences and the active voice.
- Say each thing once, in one file, and link to it from elsewhere.
- Describe what exists. Mark clearly anything planned or undecided.
- No marketing words, no emoji, no badge without a working target.
- Use one term per concept. Terms defined in a `spec.md` keep that meaning.
- In a `spec.md`, MUST, MUST NOT and MAY are requirement keywords. Never
  renumber an existing requirement ID.
- Files in `specs/` also follow `specs/README.md`.

## Formatting

- Wrap prose at 80 columns. Do not wrap tables, URLs, code or frontmatter.
- One `#` title per file, sentence case, no skipped heading level.
- Blank line around headings, lists, tables and code blocks.
- `-` for bullets, with continuation lines aligned on the text.
- Number a list only when the order matters.
- Give every code block a language: `rust`, `toml`, `sh`, `text`.
- Put code, file names and commands in backticks.
- Use relative links inside the repository, with text that names the target.
- End the file with a single newline, without trailing spaces.

## Examples

- Rust examples in `README.md` compile and are run as doctests.
- Shell blocks hold commands that can be pasted, without a `$` prompt.
- Keys and secrets in examples are obviously fake.
