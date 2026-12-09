# Development and validation

## Commands

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check .
pytest -q                          # offline; GitHub API is mocked
vuln-mcp --port 8000               # HTTP: /mcp, /v1, /docs
vuln-mcp --stdio                   # local MCP server
docker build -t vuln-mcp . && docker run -p 8000:8000 vuln-mcp
```

A live check needs network access to `api.github.com`:

```bash
curl "localhost:8000/v1/check?ecosystem=pip&package=requests&version=2.19.0"
```

CI ([workflow](../.github/workflows/ci.yml)) runs ruff, pytest on Python 3.11 to 3.13,
`pip-audit`, and a Docker health-check smoke test on every push to `main` and every PR.
After CI passes on `main` or a `v*.*.*` tag, the [publish workflow](../.github/workflows/publish.yml)
pushes a signed image to GitHub Container Registry. See the
[deployment guide](deployment.md) for running it on Kubernetes.

## Checkpoint and handoff

Follow [AGENTS.md](../AGENTS.md) for task-specific reading. Use the
[session handoff](../SESSION_HANDOFF.md) and [current checkpoint](../STATE.md) to
resume. Verify the branch, revision, working tree, PR and CI status against the
current checkout before relying on a checkpoint.

Update the checkpoint after meaningful progress, before a long operation, and before
handing off unfinished work. Replace obsolete status and include enough to resume
from the repository alone:

- Goal, current revision and branch, open PRs, and relevant contracts.
- Saved and unsaved edits, decisions and reasons, blockers, the last completed
  operation, and the exact next command or action.
- Checks actually run with their results, and checks still pending with the reason.

Keep durable facts in [PROJECT.md](../PROJECT.md). Omit credentials and tokens.
Use relative links in project Markdown.

## Architecture

```
agent ──stdio or HTTP /mcp──┐
                            ▼
script/CI ── REST /v1 ──► server.py ──► service.py ──► github_client.py ──► GitHub API
                                            │
                                          db.py ──► SQLite (schema.sql)
```

- `server.py` owns transport concerns only: tool registration, REST routes, error
  mapping (rate limit → `ToolError` or HTTP 503), auth and host checks.
- `service.py` owns behavior: cache freshness, grouping SQL rows into findings,
  choosing the fix version, batch concurrency, audit logging.
- `models.py` defines both the REST response models and the MCP tool schemas, so
  one change updates both surfaces.
- To add a tool, add a service method, a tool in `build_mcp`, a matching REST route,
  and tests in both `tests/test_service.py` and `tests/test_server.py`.

## SQL cache and audit log

- `lookups` + `lookup_results` record which advisories GitHub matched to an exact
  `(ecosystem, package, version)` and when. A lookup older than
  `VULN_MCP_CACHE_TTL_HOURS` is fetched again.
- `advisories` + `affected_packages` hold advisory details and every vulnerable range.
  Package names are normalized (PEP 503 for pip, lowercase for npm and others).
- `tool_calls` records every call: tool, arguments, result count, cache hit.
- Schema changes go in `schema.sql` with `IF NOT EXISTS`. There are no migrations
  yet; an incompatible change needs a migration plan first.

## Security boundaries

- All tools are read-only. Keep `READ_ONLY` annotations on every tool.
- Inputs are pattern-validated in `models.py` before any network or SQL call.
  SQL uses parameters only.
- `GITHUB_TOKEN` and `VULN_MCP_API_KEY` come from the environment. Never log them.
- The container runs as a non-root user.
