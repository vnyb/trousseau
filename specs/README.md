# Specifications

This project follows spec driven development: a feature is implemented only once
its specification and its design are approved.

## Layout

```text
specs/
├── README.md              this file
├── TEMPLATE-spec.md       structure of a spec.md
├── TEMPLATE-design.md     structure of a design.md
└── <slug>/
    ├── spec.md            what and why: the requirements
    └── design.md          how, and why this way: the technical choices
```

- [`crate-baseline`](crate-baseline/spec.md): the purpose of the crate, its
  threat model, and the requirements that apply to all of it.
- [`keyring`](keyring/spec.md): keys, keyrings and key IDs.
- [`encryption`](encryption/spec.md): encryption, decryption, contexts,
  ciphertexts and re-encryption.

Every other spec depends on `crate-baseline`. It has no `design.md`: the design
of each feature says how that feature meets the shared requirements.

The designs of `keyring` and `encryption` are not written yet.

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
the implementation plan of a design is transitional: it becomes `None.` once the
design is `implemented`.

## Slugs

- A slug is the directory name. It is short, in kebab-case, and names the
  feature: `encryption`, not `add-encryption`.
- It has no number, no date and no verb describing a change.
- It never changes, because references use it.

## What goes where

`spec.md` holds the purpose, non-goals, terms, threat model, requirements and
acceptance criteria. `design.md` holds the structure of the solution, its public
interface, the decisions with their rejected alternatives, and the tests that
show each requirement.

If a statement would still be true with a completely different implementation,
it belongs in `spec.md`. There is one exception: whatever the security of
callers or the compatibility of stored data relies on is a requirement, even if
it names a technique. The closed list of algorithms, the source of nonces and
the key derivation are requirements.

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
- A removed requirement or reversed decision keeps only its struck-through ID
  and the reason or replacement: `~~FR-4~~: replaced by FR-9`.
- A resolved question is deleted once its answer is written where it belongs.
  Its number goes on a `Retired: Q-1, Q-3.` line under "Open questions".

## Status

The front matter of each file has a `status`:

- `draft`: being written.
- `review`: complete, waiting for approval.
- `approved`: accepted, implementation may start. Every open question is
  resolved or explicitly deferred.
- `implemented`: the code matches the document.
- `deprecated`: the feature is being removed (`spec.md` only).
- `superseded`: replaced by the spec named in `superseded-by`.

Only the maintainer sets `approved` and `implemented`. A design cannot be
approved before its spec.

`depends-on` lists the specs to read before this one.

## Workflow

1. Write `spec.md` from the template, or amend it and set it back to `draft`.
2. Have `security-officer` review it, resolve the open questions, then get it
   approved.
3. Do the same with `design.md`.
4. Implement, citing requirement IDs in the tests.
5. Once the code matches both files, the maintainer sets them to `implemented`.

A spec, its design and its code never disagree on the main branch: change them
in the same pull request. A fix that restores the specified behaviour needs no
change to the spec.
