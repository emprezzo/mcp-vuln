# mcp-vuln: fresh-chat handoff (2026-12-08)

Authoritative context is the [emprezzo/mcp-vuln](https://github.com/emprezzo/mcp-vuln)
repository. This is a project summary, not a chat transcript. Read
[PROJECT.md](PROJECT.md), [STATE.md](STATE.md), then [AGENTS.md](AGENTS.md).
Inspect the current Git state, PRs and CI before continuing.

Baseline: the first implementation merged to `main` in
[PR #1](https://github.com/emprezzo/mcp-vuln/pull/1) (merge commit 2e2e483).
A live lookup against the GitHub Advisory API passed on 2026-12-08. Read STATE.md
for the current branch, open PRs and checks.

## Continue this work

1. Run the next action in STATE.md.
2. Then take the next slice from "Scope still to develop" in PROJECT.md, using the
   [mcp-tool-increment skill](.agents/skills/mcp-tool-increment/SKILL.md).

Preserve: tool names and output fields, read-only tools, offline tests, input
validation, the audit log, and secrets only in environment variables.

## Paste into a fresh chat

> Read PROJECT.md, STATE.md and SESSION_HANDOFF.md in emprezzo/mcp-vuln. Check Git
> status, open PRs and CI. Run the next action in STATE.md, then continue with the
> next tested increment. Preserve the contracts in PROJECT.md. Update STATE.md as you
> progress, and finish code changes with commit, push and a pull request.
