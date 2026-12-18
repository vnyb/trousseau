# Trousseau

Rust library crate that encrypts secrets before an application stores them.

- `specs/` says what to build (`spec.md`), and why it is built this way
  (`design.md`, optional), with one directory per feature. `specs/README.md`
  holds the conventions.
- `format.md` describes the ciphertext format byte by byte. Its test vectors are
  in `test-vectors/`. Version 1 is final: never change it, nor the existing
  values of its vectors.
- `src/` holds the crate and `tests/` the tests of its public API.

## Working with the specs

- Before designing, writing or reviewing code, read
  `specs/crate-baseline/spec.md`, then the spec and design of the feature and
  the specs in its `depends-on`. Read `format.md` too for anything that touches
  ciphertexts, keys or contexts.
- Merging into `main` approves a spec or a design. Implement a new or changed
  behaviour only once its `spec.md`, and its `design.md` if it needs one, are in
  `origin/main`. Never merge a pull request: the user does.
- Write specs with `/write-spec` and designs with `/write-design`. Have
  `security-officer` review both before the merge.
- If a spec is silent, ambiguous or seems wrong, ask. Do not settle the point in
  code, and do not edit `specs/` unless asked.
- Cite requirement IDs with their slug (`encryption#FR-3`, `encryption#AC-3.1`,
  `crate-baseline#NFR-5`) in plans, reviews and tests.

## Commands

All must pass before work is called done.

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo nextest run --all-features
cargo test --doc --all-features   # nextest does not run doctests
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
cargo deny check                  # advisories, licences, sources
```

Before a release, this must pass too. It lists the acceptance criteria without a
test:

```sh
cargo test --test specs -- --ignored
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
