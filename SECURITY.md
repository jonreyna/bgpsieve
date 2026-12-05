# Security Policy

## Reporting a vulnerability

Please don't open a public GitHub issue for security bugs.

Use [GitHub private vulnerability reporting](https://github.com/jonreyna/bgpsieve/security/advisories/new) to send a report privately. If you prefer email, write to `jon@jonreyna.dev`.

Include which part of bgpsieve is affected (the Go library, `bgpsieve` CLI, `bgpsieved` HTTP service, or container image), steps to reproduce it, and what the impact is. I aim to acknowledge reports within a few days and coordinate a fix before any details are published.

## Scope

Security reports cover the codebase in this repository, the published `ghcr.io/jonreyna/bgpsieved` container image, and the public demo at `https://bgpsieve.jonreyna.dev`.

If you test against the demo, please keep traffic light: don't run load tests or flood the upstream IRR servers behind it.

## Supported versions

Until `v1.0.0` is tagged, security fixes go to `main`. Once releases start, the latest minor release and `main` receive fixes.
