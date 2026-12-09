# mcp-vuln: durable project facts

## Goal

Give AI agents (GitHub Copilot, Claude Code) and scripts one trustworthy way to ask
"does this package version have known vulnerabilities, and what version fixes them?"
Answers come from the GitHub Advisory Database and are explainable: every finding
carries its GHSA ID, CVE, severity, vulnerable range and fix version. Success means
correct answers, a small read-only surface, and tests that prove both.

## Confirmed user decisions

- Stack: Python, FastAPI, SQL, GitHub (repository, Actions CI).
- The server is an MCP server built with FastAPI that checks vulnerability data
  through the GitHub Advisory Database.
- Code changes finish with commit, push, and a pull request.
- Repository: [emprezzo/mcp-vuln](https://github.com/emprezzo/mcp-vuln).

## Design decisions (made during implementation; not separately user-confirmed)

- MCP Python SDK 2.x (`MCPServer`, formerly `FastMCP`), mounted inside FastAPI at
  `/mcp` over Streamable HTTP in stateless mode. The same tools also run over stdio.
- REST routes under `/v1` share the same service layer as the MCP tools.
- GitHub matches versions server side via `GET /advisories?affects=pkg@version`.
  Do not reimplement per-ecosystem version rules unless that call proves insufficient.
- SQLite cache with a TTL (default 6 hours) and a `tool_calls` audit log. The SQL is
  plain so it can move to Postgres. No hosted database has been chosen.
- Every tool is read-only and annotated `read_only_hint=True`. No tool writes to
  GitHub, opens PRs, or changes files. Adding a write action is a scope change:
  ask the user first.
- Only reviewed advisories are queried (the API default). Withdrawn advisories are
  stored but never reported.

## Architecture and constraints

- `src/vuln_mcp/`: `server.py` (FastAPI app, MCP tools, REST, API-key middleware),
  `service.py` (use cases), `github_client.py` (HTTP), `db.py` + `schema.sql` (SQL),
  `models.py` (Pydantic schemas, which are also the MCP tool schemas),
  `config.py` (environment variables).
- Python >= 3.11. CI runs 3.11, 3.12 and 3.13.
- Tool names `check_package`, `check_dependencies`, `get_advisory` and their output
  fields are a public interface for agents. Renaming or removing a field breaks callers.
- Input is validated by strict patterns before any network call. Batches are capped
  at 50 dependencies and 5 concurrent GitHub requests.
- `recommended_version` is computed for pip only. Other ecosystems report
  `fixed_in` per advisory, or null when the matching range cannot be determined.
- `/mcp` rejects Host headers not in `VULN_MCP_ALLOWED_HOSTS` (DNS-rebinding protection).
  When `VULN_MCP_API_KEY` is set, every route except `/health` needs a bearer token.

## Scope still to develop

Live-API verification, recommended upgrades for npm and other ecosystems, malware
advisories (`type=malware`), EPSS or CISA KEV prioritization, lockfile parsing,
and a shared Postgres deployment are future work.

Read [STATE.md](STATE.md) for current verified status and the next step, and
[development.md](docs/development.md) for commands. This file holds durable facts,
not test counts or an activity log.
