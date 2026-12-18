---
name: write-design
description: Write or update the design.md (technical choices, how and why this way) of a feature in specs/<slug>/, from its spec.md. Use before implementation, or to record decisions made during development. Records only decisions the user agreed to. Never modifies spec.md or code.
argument-hint: "<slug> [draft | update]"
---

# Write a design

Produce or update `specs/<slug>/design.md`. It records the technical choices
agreed with the user, their reasons and the rejected alternatives. This skill
never edits `spec.md`, `format.md` or code.

## Principles

- **Only agreed decisions.** Propose options and recommend one, but write a
  `D-n` only once the user has confirmed it. Until then it is a `Q-n`.
- **No paraphrase of the code.** Name a code element only if it anchors a
  decision or an interface. If a harmless refactoring would make a sentence
  wrong, leave it out.
- **No new requirement.** If one is missing or wrong, stop and tell the user to
  amend the spec first, with `/write-spec`.
- **Target state.** Do not describe the change from an earlier version.

## 1. Load the context

Read `specs/README.md`, `specs/TEMPLATE-design.md`, `.claude/rules/markdown.md`,
the `spec.md` of the feature, its `design.md` if there is one, and the specs in
`depends-on` with their designs. Read `format.md` too for anything that touches
ciphertexts, keys or contexts.

If there is no `spec.md`, stop and suggest `/write-spec`. If the spec has open
questions that block the design, say so first.

## 2. Draft, when there is no design yet

1. Read the code that the feature touches.
2. List the decision points: each choice with several reasonable options that
   matters for security, compatibility or the public API. Skip what the
   conventions already settle. If the code already exists, its choices are
   decision points too: ask for the reasons, do not guess them.
3. Present them in groups, each with its options, the requirements involved and
   your recommendation. Let the user decide.
4. Write the file from the template. A draft may be partial: write
   `To be decided, see Q-n` rather than guess.

For a cryptographic choice, name the standard or the published analysis that it
relies on, and check it at the source rather than from memory.

## 3. Update, once code has been written

1. Compare the design with the code and tests changed since its last commit.
2. List the gaps: decisions made in code but not recorded, code that contradicts
   a decision, questions now answered, requirements without a test.
3. Ask the user about each gap. Record only what they confirm.
4. Give a new decision the next free `D-n`. Reduce a reversed one to its
   struck-through ID and its replacement. Update the traceability and the plan.

## 4. Check

- Every recorded decision was confirmed by the user.
- Every `FR` and `NFR` of the spec, and each `NFR` of `crate-baseline` that
  applies, appears in the traceability.
- Every ID cited exists, and no requirement is introduced.
- Nothing contradicts `format.md`.
- Every undecided point is an open question, resolved or explicitly deferred
  before the merge.

## 5. Report

State the file written, the decisions added or superseded, the questions left,
and any requirement to amend. Recommend a review by `security-officer`.

Merging approves the design, so never merge it. Do not commit unless asked.
