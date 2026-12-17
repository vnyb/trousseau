# Security policy

Trousseau is in development. It has had no independent security audit.

## Reporting a vulnerability

Do not open a public issue, pull request or discussion for a vulnerability.

Report it privately on GitHub: open the **Security** tab of the repository, then
choose **Report a vulnerability**. Only the maintainers can see the report.

Include, as far as you can:

- the version or the commit affected;
- what an attacker can do, and what access they need;
- the steps or the code that reproduce the problem;
- a suggested fix, if you have one.

Never include a real key, secret or ciphertext. Use fake values made for the
report.

## What happens next

The maintainers confirm or reject the report, and discuss the fix with you in
the private report. Please keep the details private until a fix is available.

A confirmed vulnerability in a published version is disclosed in a GitHub
security advisory, which credits you unless you prefer otherwise.

## Supported versions

Nothing is published yet, so fixes are made only on the `main` branch. After the
first release, only the latest release will receive security fixes.

The [specification](spec.md#fr-9-format-stability) says what happens to stored
data if a ciphertext format version or an algorithm becomes unsafe.

## Scope

The [threat model](spec.md#4-threat-model) lists what the library protects
against and what it does not. A report is in scope if it shows that:

- a protection in the threat model fails;
- a [security requirement](spec.md#6-security-requirements) is not met, such as
  a secret in an error message or a panic on untrusted input;
- the [ciphertext format](format.md) has a flaw, even if the code follows it.

The limits stated in the threat model are not vulnerabilities. If the
documentation makes one of them easy to miss, open a public issue.

Report a vulnerability in a dependency to its own project. Report it here too if
it affects users of Trousseau.
