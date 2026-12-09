# Current checkpoint: first implementation in review

Updated 2026-12-08 (America/Chicago). Branch `feat/vuln-mcp-server`.
Recorded against revision 550debb490e0ad3557b59a1fe0ae5f2d4bb2ee85, the parent of
the commit that adds these handoff files.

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

- Local: `ruff check .` and `ruff format --check .` passed; `pytest -q` ran 20 tests,
  all passed. Tests use a fake GitHub API.
- Local smoke test on the implementation commit: the HTTP server answered `/health`
  and listed all three tools at `/mcp`; the stdio server listed all three tools.
- CI [run 48211425369](https://github.com/emprezzo/mcp-vuln/actions/runs/48211425369)
  on 550debb: all four jobs succeeded (test 3.11, 3.12, 3.13; docker).
- Not run: any request to the live GitHub Advisory API. The build environment
  could not reach `api.github.com`. Response fields were checked against GitHub's
  REST documentation only.

## Next action

On a machine with internet access, run `pip install -e ".[dev]"`, start
`vuln-mcp --port 8000`, then run
`curl "localhost:8000/v1/check?ecosystem=pip&package=requests&version=2.19.0"`.
Expect `vulnerable: true` with CVE-2018-18074 and CVE-2023-32681 among the findings.
Record the result here, then merge PR #1.
