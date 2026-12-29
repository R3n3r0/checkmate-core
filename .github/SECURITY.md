# Security Policy

checkmate runs third-party code (plugins) and performs network scans on behalf
of its users, so we take security reports seriously. Thank you for helping keep
the project and its users safe.

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub issues,
discussions, or pull requests.**

Instead, use one of these private channels:

- GitHub's **[private vulnerability reporting](https://github.com/R3n3r0/checkmate/security/advisories/new)**
  (preferred), or
- email **paolorusso1991@gmail.com**.

Please include, as far as you can:

- the type of issue (sandbox escape, authentication bypass, SSRF via a plugin,
  secret disclosure, etc.);
- the affected component and file paths or routes;
- steps to reproduce, or a proof of concept;
- the impact, and any suggested mitigation.

## What to expect

- We aim to acknowledge a report within **3 business days**.
- We will confirm the issue, keep you updated on remediation, and agree a
  coordinated disclosure date with you.
- We credit reporters in the advisory unless you prefer to stay anonymous.

## Scope

In scope: the scanning engine, the plugin runtimes and sandbox, authentication
and authorization, the API, secret handling, and the bundled plugins.

Out of scope: issues that require a trusted (`.so`, in-process) plugin you
installed yourself — a trusted plugin is, by design, as privileged as the host;
and findings produced by a scan against a target you are not authorized to test.

## Security architecture

The threat model and the security design (API access control, the untrusted
plugin sandbox, the effects model, secret handling) are documented in
[`docs/SECURITY.md`](../docs/SECURITY.md) and the `docs/DESIGN-*` pages. Reading
them first will make a report more precise.
