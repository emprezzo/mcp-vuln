"""SQLite repository: all SQL lives here."""

import json
import re
import sqlite3
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from typing import Any

SEVERITY_ORDER_SQL = """
    CASE a.severity
        WHEN 'critical' THEN 0 WHEN 'high' THEN 1
        WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4
    END
"""


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def normalize_package(ecosystem: str, name: str) -> str:
    """pip names are case-insensitive and treat -, _ and . as equal (PEP 503)."""
    if ecosystem == "pip":
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem in ("npm", "composer", "rubygems", "rust"):
        return name.lower()
    return name


def _cvss_score(advisory: dict[str, Any]) -> float | None:
    # Newer responses use cvss_severities (v3/v4); older ones use cvss.
    sev = advisory.get("cvss_severities") or {}
    for key in ("cvss_v4", "cvss_v3"):
        score = (sev.get(key) or {}).get("score")
        if score:
            return float(score)
    score = (advisory.get("cvss") or {}).get("score")
    return float(score) if score else None


def _patched(vuln: dict[str, Any]) -> str | None:
    patched = vuln.get("first_patched_version")
    if isinstance(patched, dict):  # repository-advisory shape
        return patched.get("identifier")
    return patched


class Repository:
    def __init__(self, path: str):
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(files("vuln_mcp").joinpath("schema.sql").read_text())

    def close(self) -> None:
        self.conn.close()

    # ---- writes ---------------------------------------------------------------

    def upsert_advisory(self, adv: dict[str, Any]) -> None:
        self.conn.execute(
            """
            INSERT INTO advisories (ghsa_id, cve_id, summary, severity, cvss_score, html_url,
                                    published_at, updated_at, withdrawn_at, cached_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (ghsa_id) DO UPDATE SET
                cve_id = excluded.cve_id, summary = excluded.summary,
                severity = excluded.severity, cvss_score = excluded.cvss_score,
                html_url = excluded.html_url, updated_at = excluded.updated_at,
                withdrawn_at = excluded.withdrawn_at, cached_at = excluded.cached_at
            """,
            (
                adv["ghsa_id"],
                adv.get("cve_id"),
                adv.get("summary") or "",
                adv.get("severity") or "unknown",
                _cvss_score(adv),
                adv.get("html_url"),
                adv.get("published_at"),
                adv.get("updated_at"),
                adv.get("withdrawn_at"),
                now_iso(),
            ),
        )
        self.conn.execute("DELETE FROM affected_packages WHERE ghsa_id = ?", (adv["ghsa_id"],))
        for vuln in adv.get("vulnerabilities") or []:
            pkg = vuln.get("package") or {}
            if not pkg.get("name"):
                continue
            ecosystem = pkg.get("ecosystem", "")
            self.conn.execute(
                """
                INSERT OR IGNORE INTO affected_packages
                    (ghsa_id, ecosystem, package, vulnerable_range, first_patched)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    adv["ghsa_id"],
                    ecosystem,
                    normalize_package(ecosystem, pkg["name"]),
                    vuln.get("vulnerable_version_range") or "",
                    _patched(vuln),
                ),
            )

    def save_lookup(
        self, ecosystem: str, package: str, version: str, advisories: list[dict[str, Any]]
    ) -> None:
        with self.conn:  # one transaction: the cache is never half-written
            for adv in advisories:
                self.upsert_advisory(adv)
            self.conn.execute(
                """
                INSERT INTO lookups (ecosystem, package, version, fetched_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT (ecosystem, package, version) DO UPDATE SET
                    fetched_at = excluded.fetched_at
                """,
                (ecosystem, package, version, now_iso()),
            )
            self.conn.execute(
                "DELETE FROM lookup_results WHERE ecosystem = ? AND package = ? AND version = ?",
                (ecosystem, package, version),
            )
            self.conn.executemany(
                "INSERT OR IGNORE INTO lookup_results VALUES (?, ?, ?, ?)",
                [(ecosystem, package, version, a["ghsa_id"]) for a in advisories],
            )

    def save_advisory(self, adv: dict[str, Any]) -> None:
        with self.conn:
            self.upsert_advisory(adv)

    def log_call(self, tool: str, arguments: dict[str, Any], result_count: int, cache_hit: bool):
        with self.conn:
            self.conn.execute(
                "INSERT INTO tool_calls (called_at, tool, arguments, result_count, cache_hit) "
                "VALUES (?, ?, ?, ?, ?)",
                (now_iso(), tool, json.dumps(arguments), result_count, int(cache_hit)),
            )

    # ---- reads ----------------------------------------------------------------

    def is_fresh(self, ecosystem: str, package: str, version: str, ttl_hours: float) -> bool:
        cutoff = (datetime.now(UTC) - timedelta(hours=ttl_hours)).isoformat(timespec="seconds")
        row = self.conn.execute(
            "SELECT 1 FROM lookups WHERE ecosystem = ? AND package = ? AND version = ? "
            "AND fetched_at >= ?",
            (ecosystem, package, version, cutoff),
        ).fetchone()
        return row is not None

    def findings(self, ecosystem: str, package: str, version: str) -> list[sqlite3.Row]:
        """One row per (advisory, vulnerable range) that GitHub matched to this version."""
        return self.conn.execute(
            f"""
            SELECT a.ghsa_id, a.cve_id, a.summary, a.severity, a.cvss_score, a.html_url,
                   ap.vulnerable_range, ap.first_patched
            FROM lookup_results lr
            JOIN advisories a
              ON a.ghsa_id = lr.ghsa_id
            LEFT JOIN affected_packages ap
              ON ap.ghsa_id = lr.ghsa_id
             AND ap.ecosystem = lr.ecosystem
             AND ap.package = lr.package
            WHERE lr.ecosystem = ? AND lr.package = ? AND lr.version = ?
              AND a.withdrawn_at IS NULL
            ORDER BY {SEVERITY_ORDER_SQL}, a.cvss_score DESC, a.ghsa_id
            """,
            (ecosystem, package, version),
        ).fetchall()

    def advisory(self, advisory_id: str) -> tuple[sqlite3.Row | None, list[sqlite3.Row]]:
        row = self.conn.execute(
            "SELECT * FROM advisories WHERE ghsa_id = ? OR cve_id = ? LIMIT 1",
            (advisory_id, advisory_id),
        ).fetchone()
        if row is None:
            return None, []
        affected = self.conn.execute(
            "SELECT ecosystem, package, vulnerable_range, first_patched "
            "FROM affected_packages WHERE ghsa_id = ? ORDER BY ecosystem, package",
            (row["ghsa_id"],),
        ).fetchall()
        return row, affected

    def severity_report(self) -> list[dict[str, Any]]:
        """How many checked package versions have findings at each severity."""
        rows = self.conn.execute(
            f"""
            SELECT a.severity,
                   COUNT(DISTINCT lr.ghsa_id) AS advisories,
                   COUNT(DISTINCT lr.ecosystem || ':' || lr.package || '@' || lr.version)
                       AS affected_versions
            FROM lookup_results lr
            JOIN advisories a ON a.ghsa_id = lr.ghsa_id
            WHERE a.withdrawn_at IS NULL
            GROUP BY a.severity
            ORDER BY MIN({SEVERITY_ORDER_SQL})
            """
        ).fetchall()
        return [dict(r) for r in rows]
