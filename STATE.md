# Current checkpoint: first implementation merged; client setup docs in review

Updated 2026-12-08 (America/Chicago). Branch `docs/connect-clients`.
Recorded against revision 2e2e483a8a7daa0ebf68fe67228478f296cf1fb0 (`main` after
[PR #1](https://github.com/emprezzo/mcp-vuln/pull/1) merged), the parent of the
commit that adds this checkpoint.

## Implemented on main

- MCP server with three read-only tools (`check_package`, `check_dependencies`,
  `get_advisory`) over stdio and Streamable HTTP at `/mcp`, plus REST routes under `/v1`.
- SQLite cache with a TTL, normalized advisory tables, and a `tool_calls` audit log.
- Fix-version selection per vulnerable range, and the lowest full-fix upgrade for pip.
- Optional API key, DNS-rebinding host check, non-root Docker image.
- Agent and handoff files: [AGENTS.md](AGENTS.md), [PROJECT.md](PROJECT.md), this
  file, [SESSION_HANDOFF.md](SESSION_HANDOFF.md), [development guide](docs/development.md),
  and skills under `.agents/skills/`.

## In this branch

README section [Connect your AI assistant](README.md#connect-your-ai-assistant):
VS Code and Claude Code configs for a shared HTTP deployment and for local stdio.
Documentation only; no code changed. There are no known unsaved edits.

## Verification

- Local on this branch: `ruff check .` passed; `pytest -q` ran 20 tests, all passed.
- Live GitHub Advisory API, 2026-12-08, user-reported from the user's machine:
  `/v1/check` for pip `requests` 2.19.0 returned 5 findings, highest severity high,
  recommended version 2.33.0. Details are in the PR #1 description.
- Not run: the shared-service configs in the new README section. No shared
  deployment exists yet, so the remote `type: http` setup is untested.
- Not yet run live: `check_dependencies`, `get_advisory`, a cache hit, a non-pip
  ecosystem, and an MCP client (Copilot or Claude Code) calling the tools.

## Next action

Open Copilot Agent mode in VS Code with the repo's `.vscode/mcp.json` (local stdio)
and ask "Is requests 2.19.0 vulnerable?" to verify an MCP client end to end. Then
choose a hosting platform for the shared service and record it in PROJECT.md.
