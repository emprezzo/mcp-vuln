---
name: mcp-tool-increment
description: Add or change an MCP tool, REST route, ecosystem behavior, or advisory data source in this repository as one tested increment. Use for new tools, new output fields, fix-version logic, cache changes, or a scope item from PROJECT.md.
---

# MCP tool increment

1. From the repository root, read [project scope](../../../PROJECT.md), the
   [checkpoint](../../../STATE.md) and the [architecture](../../../docs/development.md#architecture).
   Check the current branch, revision, working tree and open PRs before choosing a slice.
2. Pick one independently testable slice. Write a short plan: the tool or route,
   its input and output schema, expected behavior for a vulnerable version, a clean
   version and a bad input, and the focused test that proves it.
3. Confirm the slice stays inside the contracts in PROJECT.md: read-only tools,
   validated input, no change to existing tool names or output fields without the
   user's approval. A write action (opening PRs, editing files) needs the user's
   approval first.
4. Implement in layers: `models.py` schema, `service.py` behavior, then the tool in
   `build_mcp` and the matching REST route in `server.py`. Keep SQL in `db.py`.
5. Add a realistic advisory fixture to [`tests/conftest.py`](../../../tests/conftest.py),
   then tests in `tests/test_service.py` and an MCP-over-HTTP case in
   `tests/test_server.py`.
6. Run `ruff check .`, `ruff format --check .` and `pytest -q`. If network access
   allows, run one live lookup and record it. Then commit, push and open a PR, and
   record the revision, results and next action with the
   [checkpoint-handoff skill](../checkpoint-handoff/SKILL.md).
