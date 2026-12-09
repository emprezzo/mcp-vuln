-- Normalized cache of GitHub Advisory Database results, plus an audit log.
-- Plain SQL: ports to Postgres or Snowflake with only type changes.

PRAGMA foreign_keys = ON;

-- One row per advisory (GHSA). Withdrawn advisories are kept but filtered out of results.
CREATE TABLE IF NOT EXISTS advisories (
    ghsa_id       TEXT PRIMARY KEY,
    cve_id        TEXT,
    summary       TEXT NOT NULL,
    severity      TEXT NOT NULL,          -- critical | high | medium | low | unknown
    cvss_score    REAL,
    html_url      TEXT,
    published_at  TEXT,
    updated_at    TEXT,
    withdrawn_at  TEXT,
    cached_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_advisories_cve ON advisories (cve_id);

-- An advisory can affect several packages, and one package can have several vulnerable ranges.
CREATE TABLE IF NOT EXISTS affected_packages (
    ghsa_id           TEXT NOT NULL REFERENCES advisories (ghsa_id) ON DELETE CASCADE,
    ecosystem         TEXT NOT NULL,
    package           TEXT NOT NULL,      -- normalized name
    vulnerable_range  TEXT NOT NULL DEFAULT '',
    first_patched     TEXT,               -- NULL means no fix released yet
    PRIMARY KEY (ghsa_id, ecosystem, package, vulnerable_range)
);
CREATE INDEX IF NOT EXISTS idx_affected_pkg ON affected_packages (ecosystem, package);

-- Cache key: which (ecosystem, package, version) was checked and when.
CREATE TABLE IF NOT EXISTS lookups (
    ecosystem   TEXT NOT NULL,
    package     TEXT NOT NULL,
    version     TEXT NOT NULL,
    fetched_at  TEXT NOT NULL,
    PRIMARY KEY (ecosystem, package, version)
);

-- Which advisories GitHub said apply to that exact version.
CREATE TABLE IF NOT EXISTS lookup_results (
    ecosystem  TEXT NOT NULL,
    package    TEXT NOT NULL,
    version    TEXT NOT NULL,
    ghsa_id    TEXT NOT NULL REFERENCES advisories (ghsa_id),
    PRIMARY KEY (ecosystem, package, version, ghsa_id),
    FOREIGN KEY (ecosystem, package, version)
        REFERENCES lookups (ecosystem, package, version) ON DELETE CASCADE
);

-- Audit trail: every tool call an agent or user made, and whether it hit the cache.
CREATE TABLE IF NOT EXISTS tool_calls (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    called_at     TEXT NOT NULL,
    tool          TEXT NOT NULL,
    arguments     TEXT NOT NULL,          -- JSON
    result_count  INTEGER NOT NULL,
    cache_hit     INTEGER NOT NULL        -- 0 or 1
);
