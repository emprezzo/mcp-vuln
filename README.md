# vuln-mcp

An MCP server and REST API that checks whether a package version has known security
vulnerabilities, using the [GitHub Advisory Database](https://github.com/advisories).
AI agents such as GitHub Copilot and Claude Code call it as a tool. Scripts and CI jobs
call the same logic over REST.

## Architecture

```
 Copilot / Claude Code ──stdio or HTTP /mcp──┐
                                             ▼
 CI job / script ──────── REST /v1 ──► FastAPI app ──► VulnerabilityService
                                                          │            │
                                         SQLite cache + audit log   GitHub Advisory API
                                         (schema.sql)               GET /advisories?affects=pkg@ver
```

| File | Role |
|---|---|
| `server.py` | FastAPI app. Mounts the MCP server at `/mcp` and adds REST routes under `/v1` |
| `service.py` | Shared logic: cache check, fix-version selection, batch checks |
| `github_client.py` | Async `httpx` client with pagination and rate-limit handling |
| `db.py`, `schema.sql` | Normalized SQL cache (advisories, affected ranges, lookups) and audit log |
| `models.py` | Pydantic schemas, which also become the MCP tools' input and output schemas |

## MCP tools (all read-only)

| Tool | Input | Returns |
|---|---|---|
| `check_package` | ecosystem, package, version | Advisories, severity, CVE, `fixed_in`, and the lowest upgrade that fixes everything (pip) |
| `check_dependencies` | ecosystem, up to 50 pinned deps | One report per dep, most severe first |
| `get_advisory` | GHSA or CVE ID | Full advisory with every affected package and range |

## Run it

```bash
pip install -e ".[dev]"
export GITHUB_TOKEN=...            # optional; raises the limit from 60 to 5,000 requests/hour

vuln-mcp --stdio                   # local MCP server (see .vscode/mcp.json for Copilot)
vuln-mcp --port 8000               # HTTP: MCP at /mcp, REST at /v1, Swagger docs at /docs

curl "localhost:8000/v1/check?ecosystem=pip&package=requests&version=2.19.0"
```

To use it from Copilot or Claude Code, see [Connect your AI assistant](#connect-your-ai-assistant).

| Env var | Default | Purpose |
|---|---|---|
| `GITHUB_TOKEN` | none | Higher GitHub rate limit; needs no scopes |
| `VULN_MCP_DB` | `vuln_cache.db` | SQLite file path |
| `VULN_MCP_CACHE_TTL_HOURS` | `6` | How long a lookup is reused before GitHub is asked again |
| `VULN_MCP_API_KEY` | none | If set, HTTP callers must send `Authorization: Bearer <key>` |
| `VULN_MCP_ALLOWED_HOSTS` | localhost | Host headers `/mcp` accepts (DNS-rebinding protection) |

## Connect your AI assistant

There are two ways to connect. Use the **shared service** if your team runs one;
use **local** to develop or try the server on your own machine.

### Shared service (no install)

Replace `vuln-mcp.example.com` with your deployment's hostname.

**VS Code (GitHub Copilot):** add this to `.vscode/mcp.json` in a repo, or run
**MCP: Open User Configuration** to use it in every project.

```json
{
  "inputs": [
    { "id": "vuln-key", "type": "promptString", "description": "vuln-mcp API key", "password": true }
  ],
  "servers": {
    "vuln-check": {
      "type": "http",
      "url": "https://vuln-mcp.example.com/mcp",
      "headers": { "Authorization": "Bearer ${input:vuln-key}" }
    }
  }
}
```

VS Code asks for the key once and stores it securely. Open Copilot Chat in Agent mode;
the three tools appear under the tools icon.

**Claude Code:**

```bash
claude mcp add --transport http vuln-check https://vuln-mcp.example.com/mcp \
  --header "Authorization: Bearer $VULN_MCP_API_KEY"
```

Add `--scope project` to write the entry to `.mcp.json`, so everyone who clones the
repo gets the server.

Leave out the key (`inputs` and `headers` in VS Code, `--header` in Claude Code) if
the deployment does not set `VULN_MCP_API_KEY`. The deployment must list its hostname
in `VULN_MCP_ALLOWED_HOSTS`; otherwise clients get HTTP 421.

### Local (stdio)

Install as in [Run it](#run-it). The repo's [`.vscode/mcp.json`](.vscode/mcp.json)
already starts `vuln-mcp --stdio` and asks for an optional GitHub token. For Claude
Code, run `claude mcp add vuln-check -- vuln-mcp --stdio`.

### Check that it works

Ask the assistant: *"Is requests 2.19.0 vulnerable?"* It should call `check_package`
and report findings with fix versions and a recommended upgrade.

## Design decisions

- **GitHub does the version matching.** `affects=pkg@version` uses GitHub's own range logic
  for each ecosystem, so the server doesn't reimplement semver, Maven or Go version rules.
- **SQL cache with a TTL.** Repeat lookups never reach GitHub, which keeps the server
  inside the rate limit when an agent checks a whole lockfile.
- **Fix-version selection.** An advisory can list several vulnerable ranges (for example a
  3.2 branch and a 4.2 branch). For pip, the server works out which range the version is in
  and reports that branch's fix.
- **Safety.** Every tool is annotated read-only, inputs are validated against strict patterns,
  every call is written to `tool_calls`, and the HTTP endpoint supports an API key.

Useful SQL against the cache:

```sql
-- Which checked versions have critical or high findings?
SELECT lr.package, lr.version, a.ghsa_id, a.severity, ap.first_patched
FROM lookup_results lr
JOIN advisories a ON a.ghsa_id = lr.ghsa_id
JOIN affected_packages ap ON ap.ghsa_id = a.ghsa_id AND ap.package = lr.package
WHERE a.severity IN ('critical', 'high') AND a.withdrawn_at IS NULL;

-- Cache hit rate of agent calls
SELECT tool, AVG(cache_hit) AS hit_rate, COUNT(*) AS calls FROM tool_calls GROUP BY tool;
```

## Tests

`pytest` runs 20 tests offline against a fake GitHub API. They cover findings and fix
versions, withdrawn advisories, cache hits, multi-range selection, input validation,
rate limits, the audit log, API-key auth, host checking, and a full MCP JSON-RPC round
trip over HTTP. CI runs ruff, pytest on Python 3.11 to 3.13, `pip-audit`, and a Docker smoke test.

## Known limits

- `recommended_version` covers pip only. Other ecosystems report `fixed_in` per advisory.
- Only reviewed advisories are checked (the API default). Malware advisories need `type=malware`.
- SQLite fits one instance. For a shared deployment, swap in Postgres; the SQL is portable.
