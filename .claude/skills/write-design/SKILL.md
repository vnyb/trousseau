---
name: write-design
description: Write or update the design.md of a feature in specs/<slug>/, which records the technical decisions, the rejected options and why. Use before implementation to get choices approved, or later to record a decision. Never describes the code, and never modifies spec.md or code.
argument-hint: "<slug> [draft | update]"
---

# Write a design

Produce or update `specs/<slug>/design.md`. It records what the code cannot say:
the choices agreed with the user, the rejected options and why. This skill never
edits `spec.md`, `format.md` or code.

## Principles

- **Nothing that the code says.** If a reader can find it in `src/`, the rustdoc
  or the tests, leave it out: no list of modules, types, functions or tests.
- **Only choices worth remembering.** Record a decision if someone could reverse
  it without knowing what it would break. Skip the obvious ones and those that
  the conventions settle. Three useful decisions are better than ten.
- **Only agreed decisions.** Propose options and recommend one, but write a
  `D-n` only once the user has confirmed it. Until then it is a `Q-n`.
- **No new requirement.** If one is missing or wrong, stop and tell the user to
  amend the spec first, with `/write-spec`.
- **Target state.** Do not describe the change from an earlier version.

If no choice is worth recording, say so and write no file.

## 1. Load the context

Read `specs/README.md`, `specs/TEMPLATE-design.md`,
`.claude/rules/markdown.md`, the `spec.md` of the feature, its `design.md` if
there is one, and the specs in `depends-on` with their designs. Read `format.md`
too for anything that touches ciphertexts, keys or contexts.

If there is no `spec.md`, stop and suggest `/write-spec`. If the spec has open
questions that block the design, say so first.

## 2. Find the decisions

- **Before the code**: list the choices with several reasonable options that
  matter for security, compatibility or the public API.
- **Once the code exists**: look for the choices that it makes without saying
  why, and for those that contradict a recorded decision. Look for the reasons
  in the comments and the git history. Tell the user which reasons are written
  and which are your guess.

For a cryptographic choice, name the standard or the published analysis that it
relies on, and check it at the source rather than from memory.

Present the decisions in groups, each with its options, the requirements
involved and your recommendation. Let the user decide.

## 3. Write

Follow the template, and give a new decision the next free `D-n`. Reduce a
reversed decision to its struck-through ID and its replacement.

- State the limits of each decision plainly, above all for security.
- Under "Requirements without a test", list only those that no automatic test
  shows.
- Before the code, fill "Proposal" with the public interface, any change to
  `format.md` and the steps. Once the code exists, remove that section.

## 4. Check

- Every decision was confirmed by the user.
- No sentence would become wrong after a harmless refactoring, outside
  "Proposal".
- Each decision names at least one rejected option, and why it lost.
- Every ID cited exists, and nothing contradicts `format.md`.
- Every undecided point is an open question, resolved or explicitly deferred
  before the merge.

## 5. Report

State the decisions added or superseded, the questions left, and any requirement
to amend. Recommend a review by `security-officer`.

Merging approves the design, so never merge it. Do not commit unless asked.
