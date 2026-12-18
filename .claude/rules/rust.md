---
paths:
  - "**/*.rs"
  - "**/Cargo.toml"
---

# Rust rules

## Toolchain

- Edition 2024, stable toolchain only.
- `rust-version` is set in `Cargo.toml`. Raise it only in a minor or major
  release, never in a patch, and record it in the changelog.
- Configure lints in the `[lints]` table of `Cargo.toml`, not in source files.
- Silence a lint with `#[expect(lint, reason = "...")]` on the smallest item,
  not with `#[allow]`.

## Safety

- `unsafe_code = "forbid"`.
- Library code does not panic on any input. Deny `clippy::unwrap_used`,
  `expect_used`, `panic`, `indexing_slicing` and `arithmetic_side_effects`. Use
  `get`, `split_at_checked`, `checked_*` and `?`. Tests may unwrap and panic.
- Convert integers with `From` or `TryFrom`. Avoid `as`.
- Check lengths before allocating from untrusted input.

## Secrets

- Wrap each secret in its own type, erased on drop with `zeroize`. Never pass a
  key around as a bare array or `Vec<u8>`.
- Secret types do not derive `Debug`, `Clone`, `Copy`, `PartialEq`, `Hash` or
  `Serialize`, and do not implement `Display`. Write `Debug` by hand, without
  the content.
- Reserve the full capacity of a secret buffer up front: a reallocation leaves
  an unerased copy behind.
- Compare secret values with `ctutils`, never with `==`. Do not branch or index
  on secret data.
- Never write a cryptographic primitive. Use a maintained library, and take
  randomness from the operating system, with its failure returned as an error.

## API

- Follow the [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/).
- Keep items private by default, then `pub(crate)`. Every `pub` item is a
  semver commitment.
- Make invalid states unrepresentable: validate in constructors, use newtypes
  rather than bare strings, integers or booleans.
- Borrow parameters (`&[u8]`, `&str`) and return owned values.
- Mark with `#[must_use]` what is useless when ignored.
- Do not expose a type from a dependency in the public API: its major releases
  would become ours.

## Errors

- Return typed errors that implement `std::error::Error`. Public error enums are
  `#[non_exhaustive]`. No `anyhow`, no `Box<dyn Error>`, no string errors.
- Messages are lowercase, without a final full stop, and contain no input data.

## Documentation

- `missing_docs` is denied. Document what the signature does not say, with
  `# Errors` where relevant and a tested example for each main entry point.
- Examples use `?`, not `unwrap`.
- Comments explain why, not what.

## Tests

- Unit tests sit in a `tests` module beside the code. Tests of the public API go
  in `tests/`.
- Name a test after the behaviour it checks. When it covers an acceptance
  criterion, cite it: `// encryption#AC-4.3`.
- Test the failures as much as the successes, and match the exact error variant.
- Use property tests for round trips and parsers.
- Published test vectors are never edited. A failing vector means the code is
  wrong.

## Dependencies

- Each one needs a reason. Prefer the standard library, then what is already in
  the tree.
- Before adding one, check its maintenance, licence, `unsafe` code, transitive
  dependencies and `rust-version`.
- Enable only the features used, with `default-features = false` when that
  removes something.
- Cargo features are additive, and none weakens security.
