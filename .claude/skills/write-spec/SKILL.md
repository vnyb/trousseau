---
name: write-spec
description: Write or amend the spec.md (requirements only, what and why) of a feature in specs/<slug>/. Use to specify a new feature or change the requirements of an existing one. Never writes design.md or code.
argument-hint: "[slug] [feature description]"
---

# Write a spec

Produce `specs/<slug>/spec.md`. This skill covers requirements only: it never
edits `design.md`, `format.md` or code.

## 1. Load the conventions

Read `specs/README.md`, `specs/TEMPLATE-spec.md`,
`specs/crate-baseline/spec.md` and `.claude/rules/markdown.md`. If they
contradict this skill, follow them.

## 2. Identify the feature

1. Read the front matter and purpose of each `specs/*/spec.md`.
2. If one covers the feature, amend it. Otherwise create a new one. If it is not
   clear which, ask.
3. For a new spec, propose a slug and have the user confirm it: slugs never
   change.

## 3. Gather the requirements

1. Read the specs it depends on, the specs they refer to, and `format.md` if
   ciphertexts, keys or contexts are involved.
2. List what the feature changes in other specs: terms, threat model, shared
   requirements. Show the list to the user. Amend those specs only if they
   agree.
3. Ask for what you cannot infer, in a few grouped questions, each with the
   options and your recommendation. Typical gaps:
   - what an attacker learns or can do, and what is not protected;
   - what must stay stable for data already stored;
   - limits on sizes, and each error the caller must tell apart;
   - what a hurried caller could get wrong;
   - what is out of scope.
4. Anything still unknown becomes a `Q-n`. Never invent an answer.

## 4. Write

For a new spec, follow the template. To amend one:

- keep every existing ID, and give new items the number after the highest ever
  used in their series;
- reduce a removed requirement to its struck-through ID and the reason;
- if the meaning of an acceptance criterion changes, remove it and add another;
- move the number of a resolved question to the `Retired:` line;
- leave unrelated sections alone.

In both cases:

- Describe the target state, without reference to an earlier version.
- Keep implementation choices out, except those that `specs/README.md` counts as
  requirements. Put the other technical ideas in your final report.
- Link to what another spec already states instead of repeating it.

## 5. Check

- `depends-on` lists every spec to read before this one.
- Each `FR` has at least one acceptance criterion, with an observable result.
- Each `NFR` can be verified.
- IDs are unique, and existing ones are unchanged.
- Each slug and each `<slug>#ID` reference exists.
- The threat model says what the feature reveals.
- Every unresolved point is an open question.

## 6. Report

State the file written, the IDs added, changed or removed, the open questions
that block the merge, and the ideas set aside for `design.md`. Recommend a
review by `security-officer`.

Merging approves the spec, so never merge it. Do not commit unless asked.
