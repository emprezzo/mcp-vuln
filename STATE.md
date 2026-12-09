# Current checkpoint: first implementation verified, ready to merge

Updated 2026-12-08 (America/Chicago). Branch `feat/vuln-mcp-server`.
Recorded against revision de57f860e525ff073d8d2c6bafde8423587ce058, the parent of
the commit that adds this checkpoint.

## Implemented

- MCP server with three read-only tools (`check_package`, `check_dependencies`,
  `get_advisory`) over stdio and Streamable HTTP at `/mcp`, plus REST routes under `/v1`.
- SQLite cache with a TTL, normalized advisory tables, and a `tool_calls` audit log.
- Fix-version selection per vulnerable range, and the lowest full-fix upgrade for pip.
- Optional API key, DNS-rebinding host check, non-root Docker image.
- Agent and handoff files: [AGENTS.md](AGENTS.md), [PROJECT.md](PROJECT.md), this
  file, [SESSION_HANDOFF.md](SESSION_HANDOFF.md), [development guide](docs/development.md),
  and skills under `.agents/skills/`.

`main` holds only a starter commit (README and `.gitignore`). All code is in
[PR #1](https://github.com/emprezzo/mcp-vuln/pull/1), open and not merged.
There are no known unsaved edits.

## Verification

- Local: `ruff check .` passed; `pytest -q` ran 20 tests, all passed. Tests use a
  fake GitHub API.
- CI [run 48212171670](https://github.com/emprezzo/mcp-vuln/actions/runs/48212171670)
  on de57f86: all four jobs succeeded (test 3.11, 3.12, 3.13; docker).
- Live GitHub Advisory API, 2026-12-08, user-reported (run on the user's machine;
  the build environment cannot reach `api.github.com`):
  `GET /v1/check?ecosystem=pip&package=requests&version=2.19.0` returned
  `vulnerable: true`, 5 findings, `highest_severity: high`, `recommended_version: 2.33.0`,
  `cache_hit: false`. Findings: CVE-2018-18074 (high, fixed in 2.20.0),
  CVE-2023-32681 (2.31.0), CVE-2024-35195 (2.32.0), CVE-2024-47081 (2.32.4),
  CVE-2026-25645 (2.33.0). This confirms the real response fields parse as designed,
  including CVSS scores, ranges, fix versions and severity ordering.
- Not yet run live: `check_dependencies`, `get_advisory`, a cache hit, a non-pip
  ecosystem, and an MCP client (Copilot or Claude Code) calling the tools.

## Next action

Merge [PR #1](https://github.com/emprezzo/mcp-vuln/pull/1) into `main` (the user
merges it, or explicitly approves an agent merging it). Then rewrite this checkpoint
on `main` to say it merged, and take the next slice from "Scope still to develop"
in [PROJECT.md](PROJECT.md).
