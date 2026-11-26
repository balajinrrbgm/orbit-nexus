"""GitLab Orbit REST API and Local DuckDB client for Orbit Nexus."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

from .models import (
    BlastRadiusResult,
    CouplingHotspot,
    Expert,
    ExpertFinderResult,
    OrbitDefinition,
    OrbitFile,
    OrbitImportedSymbol,
    OrbitMergeRequest,
    OrbitNexusConfig,
    OrbitPipeline,
    OrbitProject,
    OrbitUser,
    OrbitVulnerability,
    PipelineHealthResult,
    VulnerabilityResult,
    VulnerabilitySeverity,
    VulnerabilityState,
)

logger = logging.getLogger(__name__)


class OrbitRemoteClient:
    """
    Client for the GitLab Orbit Remote REST API.

    Orbit Remote runs as a service alongside GitLab.com and provides a graph
    query API backed by ClickHouse. Queries are expressed as JSON documents
    supporting traversal, aggregation, neighbors, and pathfinding patterns.

    Docs: https://docs.gitlab.com/orbit/remote/getting-started/
    """

    def __init__(self, config: OrbitNexusConfig) -> None:
        self.config = config
        self._client = httpx.AsyncClient(
            base_url=config.orbit_base_url,
            headers={
                "Authorization": f"Bearer {config.gitlab_token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            timeout=config.request_timeout,
        )

    async def __aenter__(self) -> "OrbitRemoteClient":
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self._client.aclose()

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    async def query(self, group_path: str, query_body: dict[str, Any]) -> dict[str, Any]:
        """
        Execute a query against the Orbit Remote REST API.

        POST /api/v4/groups/<group_path>/orbit/query
        Body: Orbit Query DSL (JSON)
        """
        encoded_group = group_path.replace("/", "%2F")
        url = f"/api/v4/groups/{encoded_group}/orbit/query"
        logger.debug("Orbit query: POST %s body=%s", url, json.dumps(query_body)[:200])

        response = await self._client.post(url, json=query_body)
        response.raise_for_status()
        return response.json()  # type: ignore[no-any-return]

    async def schema(self, group_path: str) -> dict[str, Any]:
        """Retrieve the Orbit schema for a group."""
        encoded_group = group_path.replace("/", "%2F")
        url = f"/api/v4/groups/{encoded_group}/orbit/schema"
        response = await self._client.get(url)
        response.raise_for_status()
        return response.json()  # type: ignore[no-any-return]

    # ─── Blast Radius ────────────────────────────────────────────────────────

    async def find_importers(
        self, group_path: str, file_paths: list[str], limit: int = 200
    ) -> list[OrbitImportedSymbol]:
        """Find all files that import symbols from the given file paths."""
        results: list[OrbitImportedSymbol] = []
        for file_path in file_paths:
            module_fragment = _path_to_module_fragment(file_path)
            query = {
                "query_type": "traversal",
                "node": {
                    "id": "sym",
                    "entity": "ImportedSymbol",
                    "columns": ["file_path", "import_path", "identifier_name"],
                    "filters": {
                        "import_path": {"op": "contains", "value": module_fragment}
                    },
                },
                "limit": limit,
            }
            data = await self.query(group_path, query)
            for row in data.get("data", []):
                results.append(
                    OrbitImportedSymbol(
                        file_path=row.get("file_path", ""),
                        import_path=row.get("import_path", ""),
                        identifier_name=row.get("identifier_name"),
                    )
                )
        return results

    async def find_affected_projects(
        self, group_path: str, file_paths: list[str], limit: int = 100
    ) -> list[OrbitProject]:
        """Find all projects affected by changes to the given file paths."""
        affected: dict[str, OrbitProject] = {}
        for file_path in file_paths:
            query = {
                "query_type": "traversal",
                "nodes": [
                    {
                        "id": "f",
                        "entity": "File",
                        "filters": {"path": {"op": "contains", "value": file_path}},
                    },
                    {"id": "b", "entity": "Branch", "columns": ["name", "is_default"]},
                    {"id": "p", "entity": "Project", "columns": ["name", "full_path"]},
                ],
                "relationships": [
                    {"type": "ON_BRANCH", "from": "f", "to": "b"},
                    {"type": "CONTAINS", "from": "p", "to": "b"},
                ],
                "limit": limit,
            }
            data = await self.query(group_path, query)
            for row in data.get("data", []):
                fp = row.get("full_path", "")
                if fp and fp not in affected:
                    affected[fp] = OrbitProject(
                        name=row.get("name", fp.split("/")[-1]),
                        full_path=fp,
                    )
        return list(affected.values())

    async def find_definitions(
        self, group_path: str, file_paths: list[str], limit: int = 100
    ) -> list[OrbitDefinition]:
        """Find all definitions (functions/classes) in the given files."""
        definitions: list[OrbitDefinition] = []
        for file_path in file_paths:
            query = {
                "query_type": "traversal",
                "nodes": [
                    {
                        "id": "def",
                        "entity": "Definition",
                        "columns": ["name", "fqn", "file_path", "kind"],
                        "filters": {
                            "file_path": {"op": "contains", "value": file_path}
                        },
                    }
                ],
                "limit": limit,
            }
            data = await self.query(group_path, query)
            for row in data.get("data", []):
                definitions.append(
                    OrbitDefinition(
                        name=row.get("name", ""),
                        fqn=row.get("fqn"),
                        file_path=row.get("file_path", file_path),
                        kind=row.get("kind"),
                    )
                )
        return definitions

    # ─── Expert Finder ───────────────────────────────────────────────────────

    async def find_top_contributors(
        self, group_path: str, project_path: str, limit: int = 10
    ) -> list[dict[str, Any]]:
        """Find the most active contributors to a project."""
        query = {
            "query_type": "aggregation",
            "nodes": [
                {"id": "u", "entity": "User", "columns": ["username", "name", "public_email"]},
                {"id": "mr", "entity": "MergeRequest", "filters": {"state": "merged"}},
                {"id": "p", "entity": "Project", "filters": {"full_path": project_path}},
            ],
            "relationships": [
                {"type": "AUTHORED", "from": "u", "to": "mr"},
                {"type": "IN_PROJECT", "from": "mr", "to": "p"},
            ],
            "group_by": [{"kind": "node", "node": "u"}],
            "aggregations": [
                {"function": "count", "target": "mr", "alias": "merged_mrs"},
                {
                    "function": "max",
                    "target": "mr",
                    "property": "merged_at",
                    "alias": "last_contribution",
                },
            ],
            "aggregation_sort": {"column": "merged_mrs", "direction": "DESC"},
            "limit": limit,
        }
        data = await self.query(group_path, query)
        return data.get("data", [])  # type: ignore[no-any-return]

    async def find_top_reviewers(
        self, group_path: str, project_path: str, limit: int = 10
    ) -> list[dict[str, Any]]:
        """Find the most active reviewers in a project."""
        query = {
            "query_type": "aggregation",
            "nodes": [
                {"id": "u", "entity": "User", "columns": ["username", "name"]},
                {
                    "id": "mr",
                    "entity": "MergeRequest",
                    "filters": {"state": "merged"},
                    "columns": ["title"],
                },
                {"id": "p", "entity": "Project", "filters": {"full_path": project_path}},
            ],
            "relationships": [
                {"type": "REVIEWED", "from": "u", "to": "mr"},
                {"type": "IN_PROJECT", "from": "mr", "to": "p"},
            ],
            "group_by": [{"kind": "node", "node": "u"}],
            "aggregations": [
                {"function": "count", "target": "mr", "alias": "reviews_given"}
            ],
            "aggregation_sort": {"column": "reviews_given", "direction": "DESC"},
            "limit": limit,
        }
        data = await self.query(group_path, query)
        return data.get("data", [])  # type: ignore[no-any-return]

    # ─── Vulnerabilities ─────────────────────────────────────────────────────

    async def find_vulnerabilities(
        self,
        group_path: str,
        project_path: str | None = None,
        severities: list[str] | None = None,
        limit: int = 100,
    ) -> list[OrbitVulnerability]:
        """Find vulnerabilities in a group or project."""
        if severities is None:
            severities = ["critical", "high"]

        nodes: list[dict[str, Any]] = [
            {
                "id": "v",
                "entity": "Vulnerability",
                "columns": ["title", "severity", "state", "report_type", "description"],
                "filters": {
                    "severity": {"op": "in", "value": severities},
                    "state": {"op": "in", "value": ["detected", "confirmed"]},
                },
            },
            {"id": "p", "entity": "Project", "columns": ["name", "full_path"]},
        ]

        if project_path:
            nodes[1]["filters"] = {"full_path": project_path}  # type: ignore[index]

        query: dict[str, Any] = {
            "query_type": "traversal",
            "nodes": nodes,
            "relationships": [{"type": "IN_PROJECT", "from": "v", "to": "p"}],
            "order_by": {"node": "v", "property": "severity", "direction": "DESC"},
            "limit": limit,
        }
        data = await self.query(group_path, query)
        vulns: list[OrbitVulnerability] = []
        for row in data.get("data", []):
            try:
                vulns.append(
                    OrbitVulnerability(
                        title=row.get("title", "Unknown"),
                        severity=VulnerabilitySeverity(
                            row.get("severity", "unknown").lower()
                        ),
                        state=VulnerabilityState(row.get("state", "detected").lower()),
                        report_type=row.get("report_type"),
                        description=row.get("description"),
                        project_path=row.get("full_path"),
                    )
                )
            except (ValueError, KeyError) as e:
                logger.warning("Failed to parse vulnerability: %s", e)
        return vulns

    # ─── Architecture / Coupling ─────────────────────────────────────────────

    async def find_coupling_hotspots(
        self,
        group_path: str,
        limit: int = 20,
        threshold: int = 10,
    ) -> list[CouplingHotspot]:
        """Find definitions with the most importers (coupling hotspots)."""
        query = {
            "query_type": "aggregation",
            "nodes": [
                {"id": "sym", "entity": "ImportedSymbol", "columns": ["import_path"]},
                {
                    "id": "def",
                    "entity": "Definition",
                    "columns": ["name", "fqn", "file_path", "kind"],
                },
            ],
            "relationships": [{"type": "IMPORTS", "from": "sym", "to": "def"}],
            "group_by": [{"kind": "node", "node": "def"}],
            "aggregations": [
                {"function": "count", "target": "sym", "alias": "coupling_score"}
            ],
            "aggregation_sort": {"column": "coupling_score", "direction": "DESC"},
            "limit": limit,
        }
        data = await self.query(group_path, query)
        hotspots: list[CouplingHotspot] = []
        for row in data.get("data", []):
            coupling = row.get("coupling_score", 0)
            hotspots.append(
                CouplingHotspot(
                    definition_name=row.get("name", ""),
                    file_path=row.get("file_path", ""),
                    kind=row.get("kind"),
                    coupling_score=coupling,
                    is_threshold_exceeded=coupling > threshold,
                )
            )
        return hotspots

    # ─── Pipeline Health ─────────────────────────────────────────────────────

    async def get_pipeline_stats(
        self, group_path: str, project_path: str, limit: int = 100
    ) -> dict[str, int]:
        """Get pipeline status counts for a project."""
        query = {
            "query_type": "aggregation",
            "nodes": [
                {"id": "pl", "entity": "Pipeline", "columns": ["status"]},
                {"id": "p", "entity": "Project", "filters": {"full_path": project_path}},
            ],
            "relationships": [{"type": "IN_PROJECT", "from": "pl", "to": "p"}],
            "group_by": [
                {"kind": "property", "node": "pl", "property": "status", "alias": "status"}
            ],
            "aggregations": [{"function": "count", "target": "pl", "alias": "count"}],
            "limit": 10,
        }
        data = await self.query(group_path, query)
        stats: dict[str, int] = {}
        for row in data.get("data", []):
            stats[row.get("status", "unknown")] = row.get("count", 0)
        return stats

    async def count_recent_reverts(
        self, group_path: str, project_path: str
    ) -> int:
        """Count MRs with 'Revert' in title (instability signal)."""
        query = {
            "query_type": "traversal",
            "nodes": [
                {
                    "id": "mr",
                    "entity": "MergeRequest",
                    "columns": ["title"],
                    "filters": {"title": {"op": "contains", "value": "Revert"}},
                },
                {"id": "p", "entity": "Project", "filters": {"full_path": project_path}},
            ],
            "relationships": [{"type": "IN_PROJECT", "from": "mr", "to": "p"}],
            "limit": 50,
        }
        data = await self.query(group_path, query)
        return len(data.get("data", []))

    async def count_open_mrs(self, group_path: str, project_path: str) -> int:
        """Count currently open MRs in a project."""
        query = {
            "query_type": "traversal",
            "nodes": [
                {
                    "id": "mr",
                    "entity": "MergeRequest",
                    "columns": ["title"],
                    "filters": {"state": "opened"},
                },
                {"id": "p", "entity": "Project", "filters": {"full_path": project_path}},
            ],
            "relationships": [{"type": "IN_PROJECT", "from": "mr", "to": "p"}],
            "limit": 100,
        }
        data = await self.query(group_path, query)
        return len(data.get("data", []))


class OrbitLocalClient:
    """
    Client for Orbit Local — queries a DuckDB file produced by `orbit index .`.

    Orbit Local runs entirely on your machine and indexes code structure.
    No GitLab account or Orbit Remote required.

    Docs: https://docs.gitlab.com/orbit/local/getting-started/
    """

    def __init__(self, config: OrbitNexusConfig) -> None:
        self.config = config
        db_path = Path(config.local_db_path).expanduser()
        try:
            import duckdb

            self._db = duckdb.connect(str(db_path), read_only=True)
        except ImportError as exc:
            raise ImportError("Install duckdb: pip install duckdb") from exc
        except Exception as exc:
            raise RuntimeError(
                f"Cannot open Orbit local database at {db_path}. "
                "Run 'orbit index .' first."
            ) from exc

    def query(self, sql: str, params: list[Any] | None = None) -> list[dict[str, Any]]:
        """Execute a SQL query against the Orbit Local DuckDB database."""
        cursor = self._db.execute(sql, params or [])
        columns = [desc[0] for desc in cursor.description]
        return [dict(zip(columns, row)) for row in cursor.fetchall()]

    def find_importers(self, file_path: str) -> list[OrbitImportedSymbol]:
        """Find all files that import from the given file path."""
        sql = """
            SELECT DISTINCT
                f.path AS file_path,
                i.import_path,
                i.identifier_name
            FROM gl_imported_symbol i
            JOIN gl_file f ON i.file_id = f.id
            WHERE i.import_path LIKE ?
            ORDER BY f.path
        """
        module_fragment = _path_to_module_fragment(file_path)
        rows = self.query(sql, [f"%{module_fragment}%"])
        return [
            OrbitImportedSymbol(
                file_path=r["file_path"],
                import_path=r["import_path"],
                identifier_name=r.get("identifier_name"),
            )
            for r in rows
        ]

    def find_coupling_hotspots(self, limit: int = 20) -> list[CouplingHotspot]:
        """Find high-coupling definitions via DuckDB SQL."""
        sql = """
            SELECT
                d.name,
                d.file_path,
                d.kind,
                COUNT(DISTINCT i.file_id) AS coupling_score
            FROM gl_definition d
            JOIN gl_imported_symbol i ON i.import_path LIKE '%' || REPLACE(d.file_path, '\\\\', '/') || '%'
            GROUP BY d.name, d.file_path, d.kind
            ORDER BY coupling_score DESC
            LIMIT ?
        """
        rows = self.query(sql, [limit])
        threshold = self.config.coupling_threshold
        return [
            CouplingHotspot(
                definition_name=r["name"],
                file_path=r["file_path"],
                kind=r.get("kind"),
                coupling_score=r["coupling_score"],
                is_threshold_exceeded=r["coupling_score"] > threshold,
            )
            for r in rows
        ]

    def close(self) -> None:
        """Close the DuckDB connection."""
        self._db.close()


# ─── Demo / Fixture Client ────────────────────────────────────────────────────


class OrbitDemoClient:
    """
    Demo client that returns realistic fixture data for demonstrations.
    Used when Orbit Remote is not available or in CI dry-run mode.
    """

    def __init__(self, config: OrbitNexusConfig) -> None:
        self.config = config

    async def find_importers(
        self, group_path: str, file_paths: list[str], limit: int = 200
    ) -> list[OrbitImportedSymbol]:
        return [
            OrbitImportedSymbol(
                file_path=f"services/api-gateway/src/middleware/auth.py",
                import_path=f"payments.checkout",
                identifier_name="Token",
            ),
            OrbitImportedSymbol(
                file_path="services/fraud-detection/src/validators/cart.py",
                import_path="payments.checkout",
                identifier_name="validate_cart",
            ),
            OrbitImportedSymbol(
                file_path="apps/mobile-backend/src/api/checkout.py",
                import_path="payments.checkout",
                identifier_name="CartResponse",
            ),
        ]

    async def find_affected_projects(
        self, group_path: str, file_paths: list[str], limit: int = 100
    ) -> list[OrbitProject]:
        return [
            OrbitProject(name="payments-service", full_path="acme/payments-service"),
            OrbitProject(name="api-gateway", full_path="acme/api-gateway"),
            OrbitProject(name="fraud-detection", full_path="acme/fraud-detection"),
            OrbitProject(name="mobile-backend", full_path="acme/mobile-backend"),
        ]

    async def find_top_contributors(
        self, group_path: str, project_path: str, limit: int = 10
    ) -> list[dict[str, Any]]:
        return [
            {
                "username": "alice-dev",
                "name": "Alice Chen",
                "merged_mrs": 47,
                "last_contribution": "2026-06-10T14:00:00Z",
            },
            {
                "username": "bob-architect",
                "name": "Bob Smith",
                "merged_mrs": 31,
                "last_contribution": "2026-05-28T09:00:00Z",
            },
            {
                "username": "carol-security",
                "name": "Carol Martinez",
                "merged_mrs": 8,
                "last_contribution": "2026-06-15T11:00:00Z",
            },
        ]

    async def find_vulnerabilities(
        self,
        group_path: str,
        project_path: str | None = None,
        severities: list[str] | None = None,
        limit: int = 100,
    ) -> list[OrbitVulnerability]:
        return [
            OrbitVulnerability(
                title="SQL Injection in token validation",
                severity=VulnerabilitySeverity.HIGH,
                state=VulnerabilityState.DETECTED,
                report_type="SAST",
                project_path="acme/payments-service",
            ),
            OrbitVulnerability(
                title="Insecure deserialization in cart parser",
                severity=VulnerabilitySeverity.MEDIUM,
                state=VulnerabilityState.DETECTED,
                report_type="SAST",
                project_path="acme/api-gateway",
            ),
        ]

    async def find_coupling_hotspots(
        self, group_path: str, limit: int = 20, threshold: int = 10
    ) -> list[CouplingHotspot]:
        return [
            CouplingHotspot(
                definition_name="Token",
                file_path="src/auth/token.py",
                kind="class",
                coupling_score=47,
                is_threshold_exceeded=True,
            ),
            CouplingHotspot(
                definition_name="validate_cart",
                file_path="src/payments/checkout.py",
                kind="function",
                coupling_score=23,
                is_threshold_exceeded=True,
            ),
        ]

    async def get_pipeline_stats(
        self, group_path: str, project_path: str, limit: int = 100
    ) -> dict[str, int]:
        return {"success": 87, "failed": 13, "canceled": 5}

    async def count_recent_reverts(
        self, group_path: str, project_path: str
    ) -> int:
        return 2

    async def count_open_mrs(self, group_path: str, project_path: str) -> int:
        return 7


# ─── Helpers ──────────────────────────────────────────────────────────────────


def _path_to_module_fragment(file_path: str) -> str:
    """Convert a file path to a module fragment for import matching."""
    # Remove leading ./ and trailing extensions
    fragment = file_path.lstrip("./")
    for ext in (".py", ".ts", ".js", ".go", ".rb", ".java", ".rs"):
        if fragment.endswith(ext):
            fragment = fragment[: -len(ext)]
            break
    # Normalize path separators
    return fragment.replace("\\", "/")
