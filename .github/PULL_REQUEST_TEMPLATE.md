---
name: Pull request
about: Propose a change to ScopeGate
title: "[CHANGE] "
labels: []
assignees: ""
---

## Description

Describe what this PR changes and why.

## Related issue

Link to the issue this resolves (e.g. `Closes #123`). Every PR should reference an issue.

- [ ] I claimed the linked issue (starred the repository, then `/claim` or `/assign`) and posted my understanding of the problem and planned approach on the issue before starting work.

## Implementation summary

A concise summary of the changes, per file where helpful.

## Testing evidence

Include actual command output or CI evidence that your change was tested (e.g. `cargo test --all --all-features`, `cd dashboard && npm run build`, `python3 -m pytest bench -q`). Do not claim tests you did not run. For bench/fuzz/load, attach outcomes or note environment limits.

## Documentation impact

Documentation changed (README, docs, CONTRIBUTING, SECURITY) or `none`.

## Security considerations

Is this security-sensitive (auth, authorization, Biscuit tokens, Cedar policy, credentials, approvals, audit, MCP dispatch)?
- If yes: it was coordinated through a private GitHub security advisory per `SECURITY.md` and requires explicit human maintainer review before merge.
- If no: state `none`.

This PR contains no exploit details or proof-of-concept data.

## Screenshots (UI work)

Add screenshots for dashboard/UI changes.

## AI assistance disclosure

Did you use AI coding assistance? `none` / `minor` / `substantial`.
If substantial, describe how and confirm you understand every line, verified the output, and understand this is not a security sign-off.

## WOCS labels

Maintainers apply `wocs` plus exactly one `level 1`/`level 2`/`level 3` before merge. Difficulty is assigned by a maintainer or mentor — do not self-assign.

## Security note

ScopeGate is pre-beta preview: not production-hardened, not externally security-audited, not release-signed-off. Do not describe changes as production-ready. Do not disclose exploit details in public issues or PRs — report privately through `SECURITY.md`.
