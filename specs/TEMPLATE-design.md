---
slug: <slug>
title: <Title>, design
status: draft
---

# <Title>, design

<!--
How, and why this way. Describe the target state, not the change.
Cite requirements by ID, never restate them, never add one.
Record only decisions the maintainer has agreed to. Do not paraphrase the code.
Conventions: specs/README.md. Remove these comments once a section is written.
If a section does not apply, keep its heading and write "None."

Optional section, only if it helps: risks and their mitigation.
-->

## 1. Overview

<!-- The solution in a few paragraphs, readable on its own. -->

## 2. Structure

<!-- The modules, what each is responsible for, and where secrets live. -->

- **<Module>**: <responsibility>.

## 3. Public interface

<!-- What callers see: types, functions, errors. How misuse is prevented. -->

## 4. Data formats

<!--
Link to format.md for anything published. Describe here only what it does not
cover, and any change that it needs.
-->

## 5. Decisions

### D-1: <Title>

- **Context**: what forces the choice, with the requirement IDs.
- **Options**: each one considered, with its advantages and drawbacks.
- **Decision**: the option chosen.
- **Reason**: why it wins.
- **Consequences**: what is accepted, and what becomes harder.

## 6. Security

<!--
How the design meets the security requirements of this spec and of
crate-baseline: separation of key uses, erasure, constant time, errors,
untrusted input.
-->

## 7. Traceability

<!--
Every FR and NFR of the spec, and each NFR of crate-baseline that applies: what
addresses it, and the test that shows it.
-->

- FR-1: <section or decision>. Test: <file and name>.

## 8. Implementation plan

<!-- Ordered steps, each testable on its own. "None." once implemented. -->

1. [ ] <Step> (FR-1)

## 9. Open questions

- [ ] Q-1: <Question, with the options and a recommendation.>
