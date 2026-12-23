---
name: Pull request
about: Propose a change to ScopeGate
title: "[CHANGE] "
labels: []
assignees: ""

## Description

Describe what this PR changes and why.

## Related issue

Links to or references the issue this addresses (if any).

## Checklist

- [ ] I ran `cargo fmt --all -- --check`
- [ ] I ran `cargo clippy --all-targets --all-features -- -D warnings`
- [ ] I ran `cargo test --all --all-features`
- [ ] I ran `cargo audit` and `cargo deny check` when dependencies changed
- [ ] I ran relevant bench/fuzz/load or dashboard checks and attached outcomes
- [ ] I updated affected documentation (README, docs, CONTRIBUTING, SECURITY)
- [ ] I did not claim guarantees that are not implemented and evidenced
- [ ] Security: this PR contains no exploit details or proof-of-concept data; security-sensitive work was coordinated through a private GitHub security advisory per `SECURITY.md`

## Security note

ScopeGate is a pre-beta preview; do not treat this change as production-hardened, security-audited, or release-signed-off. Do not disclose exploit details in public issues or PRs — report privately through `SECURITY.md`.
