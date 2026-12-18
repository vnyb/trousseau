# Specifications

This project follows spec driven development: a feature is implemented only once
its specification, and its design if it needs one, are merged into `main`.

## Layout

```text
specs/
├── README.md              this file
├── TEMPLATE-spec.md       structure of a spec.md
├── TEMPLATE-design.md     structure of a design.md
└── <slug>/
    ├── spec.md            what and why: the requirements
    └── design.md          why this way: the technical choices (optional)
```

- [`crate-baseline`](crate-baseline/spec.md): the purpose of the crate, its
  threat model, and the requirements that apply to all of it.
- [`keyring`](keyring/spec.md): keys, keyrings and key IDs.
- [`encryption`](encryption/spec.md): encryption, decryption, contexts,
  ciphertexts and re-encryption.
- [`fingerprints`](fingerprints/spec.md): recognising a value without storing
  it.

Every other spec depends on `crate-baseline`. It has no `design.md`: a decision
that applies to the whole crate goes in the design of `keyring`, on which the
other features depend.

[`format.md`](../format.md) stays outside `specs/`. It is neither a spec nor a
design, but the published contract for other implementations, with its own
stability rules. Specs and designs link to it and do not repeat it.

## A spec describes a feature

A spec describes a feature, not a change request. When the feature evolves,
amend its spec. Create a new one only for a new feature, never for a new
version.

Specs and designs describe the target state, never the change that leads to it.
They must read correctly to someone who knows nothing of earlier versions. The
change itself is in the `git diff`, so they hold no dates and no changelog. Only
the "Proposal" section of a design is temporary (see below).

## Slugs

- A slug is the directory name. It is short, in kebab-case, and names the
  feature: `encryption`, not `add-encryption`.
- It has no number, no date and no verb describing a change.
- It never changes, because references use it.

## What goes where

`spec.md` holds the purpose, non-goals, terms, threat model, requirements and
acceptance criteria. `design.md` holds what the code cannot say: the technical
decisions, the rejected options and why, the limits accepted, and the
requirements that no automatic test can show.

If a statement would still be true with a completely different implementation,
it belongs in `spec.md`. There is one exception: whatever the security of
callers or the compatibility of stored data relies on is a requirement, even if
it names a technique. The closed list of algorithms, the source of nonces and
the key derivation are requirements.

A design does not describe the code. Modules, types and functions are in `src/`
and the rustdoc, and the tests cite the requirements that they show. A copy of
these in a design would become wrong without anyone noticing.

A design is useful above all before the code exists. Its "Proposal" section then
holds what has to be approved: the public interface, any change to `format.md`
and the implementation steps. The pull request that adds the code removes it.

A feature without a decision worth recording has no `design.md`.

A design never introduces a requirement. If one is missing or wrong, fix
`spec.md` first.

## Identifiers

- `FR-n`: functional requirement, in `spec.md`.
- `AC-n.m`: acceptance criterion of `FR-n`, in `spec.md`.
- `NFR-n`: security or quality requirement, in `spec.md`.
- `D-n`: technical decision, in `design.md`.
- `Q-n`: open question, in either file.

Rules:

- Each feature has its own series. From anywhere else, write the slug:
  `encryption#FR-3`, `encryption#D-2`. The slug can be left out only inside the
  spec and design of that feature.
- An ID is never renumbered or reused. A new item takes the number after the
  highest one ever used in its series. Gaps are normal: `crate-baseline`,
  `keyring` and `encryption` share out one original series.
- An acceptance criterion whose meaning changes is removed, and a new one takes
  its place. Otherwise the old test would still cite it, and the change would
  look implemented. A rewording keeps its ID.
- A removed requirement or reversed decision keeps only its struck-through ID
  and the reason or replacement: `~~FR-4~~: replaced by FR-9`.
- A resolved question is deleted once its answer is written where it belongs.
  Its number goes on a `Retired: Q-1, Q-3.` line under "Open questions".

## Approval

No file states its own status. Git and the tests give it:

- **Proposed**: in an open pull request.
- **Approved**: merged into `main`. Only the maintainer merges.
- **Implemented**: every acceptance criterion is cited by a test.

A spec or a design is merged only when it is complete, and each open question is
resolved or explicitly deferred.

`main` can therefore describe a behaviour that is not coded yet. To know what a
published version does, read the specs at its tag.

`tests/specs.rs` compares the IDs in `specs/` with those cited elsewhere. An
unknown ID always fails. This command lists the criteria without a test, and the
removed ones that the code still cites. It must pass before a release:

```sh
cargo test --test specs -- --ignored
```

It does not show that a test is right, only that it exists. Reviews check the
rest, including the `NFR`s.

In the front matter of a `spec.md`, `depends-on` lists the specs to read before
it.

## Workflow

1. Open a pull request with `spec.md`, and `design.md` if there is a technical
   choice to approve, written from the templates or amended. Have
   `security-officer` review them.
2. The maintainer merges it, which approves them.
3. Open a second pull request with the code and its tests, which cite the
   requirement IDs. It removes the "Proposal" section of the design, and
   corrects its decisions if the implementation shows that they have to change.

A fix that restores the specified behaviour needs only the code and its test. To
remove a feature, delete its directory in the pull request that removes its
code.
