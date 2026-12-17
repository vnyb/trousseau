# Trousseau

Rust library crate that encrypts secrets before an application stores them.

- `spec.md` says what to build. It is a draft: it may change, and some choices
  are still open.
- `format.md` describes the ciphertext format byte by byte. Its test vectors are
  in `test-vectors/`. It is a draft until the first release.
- There is no code yet. Do not create the crate or implement anything until
  asked.

## Working with the spec

- Read `spec.md` before designing, writing or reviewing code. Read `format.md`
  too for anything that touches ciphertexts, keys or contexts.
- If the spec is silent, ambiguous or seems wrong, ask. Do not settle the point
  in code, and do not edit `spec.md` unless asked.
- Cite requirement IDs (`FR-3`, `AC-3.1`, `NFR-5`) in plans, reviews and tests.

## Commands

They apply once `Cargo.toml` exists. All must pass before work is called done.

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo nextest run --all-features
cargo test --doc --all-features   # nextest does not run doctests
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
cargo deny check                  # advisories, licences, sources
```

## Rules

Conventions are in `.claude/rules/` and load when a matching file is opened:

- `rust.md`: Rust sources and Cargo manifests
- `markdown.md`: Markdown files

## Agents

- `rust-developer` writes and fixes code and tests.
- `security-officer` audits and reports. It never edits files.

Have `security-officer` review any change to cryptography, key handling, parsing
of untrusted input, errors, the public API or dependencies. Give its findings to
`rust-developer`, then have the fixes reviewed again.

## External audit plugins

Trail of Bits publishes plugins that complement `security-officer` once there is
code to audit: `zeroize-audit`, `constant-time-analysis` and `rust-review`. The
user installs them, after `/plugin marketplace add trailofbits/skills`. If they
are installed, run them from the main conversation before a release.

Do not copy their text into this repository: they are under CC BY-SA 4.0, and
this project is `MIT OR Apache-2.0`.

## Conventions

- Code, comments, documentation and commit messages are in English.
- Never put a real secret in the repository. Test keys are fixed, obviously fake
  values.
