"""Example: Orbit Remote REST API queries.

Run these with the Orbit Nexus client directly, or with the glab CLI:
  echo '<json>' | glab orbit remote query -

Requires:
  - ORBIT_NEXUS_GITLAB_TOKEN set
  - ORBIT_NEXUS_ORBIT_GROUP set to a group with Orbit Remote enabled
"""

import asyncio
import json
import os

import httpx


GITLAB_TOKEN = os.getenv("ORBIT_NEXUS_GITLAB_TOKEN", "your-token")
ORBIT_GROUP = os.getenv("ORBIT_NEXUS_ORBIT_GROUP", "your-group")
BASE_URL = os.getenv("ORBIT_NEXUS_ORBIT_BASE_URL", "https://gitlab.com")
ORBIT_URL = f"{BASE_URL}/api/v4/groups/{ORBIT_GROUP}/orbit/query"

HEADERS = {"PRIVATE-TOKEN": GITLAB_TOKEN, "Content-Type": "application/json"}


async def query(payload: dict) -> dict:
    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.post(ORBIT_URL, headers=HEADERS, json=payload)
        r.raise_for_status()
        return r.json()


# ── Example 1: Find direct importers of a file ────────────────────────────────

async def find_importers(file_path: str, project: str) -> None:
    """Find all files that import a specific file."""
    module_fragment = file_path.replace("/", ".").replace(".py", "")
    payload = {
        "query_type": "traversal",
        "node": {"id": "start", "entity": "ImportedSymbol"},
        "filters": [
            {"field": "module", "operator": "contains", "value": module_fragment}
        ],
        "traverse": [
            {"edge": "imported_by", "direction": "outbound", "target_entity": "File"}
        ],
        "fields": ["path", "project"],
        "limit": 50,
    }
    result = await query(payload)
    print(f"\nImporters of {file_path}:")
    for node in result.get("nodes", []):
        print(f"  {node.get('project', '')}/{node.get('path', '')}")


# ── Example 2: Find top contributors to a project ─────────────────────────────

async def find_contributors(project: str, days: int = 90) -> None:
    """Find top code contributors in the last N days."""
    payload = {
        "query_type": "aggregation",
        "node": {"id": "u", "entity": "User"},
        "aggregate": [
            {
                "edge": "authored",
                "direction": "outbound",
                "target_entity": "MergeRequest",
                "field": "merged_at",
                "operator": "gte",
                "value": f"now-{days}d",
                "count_as": "mr_count",
            }
        ],
        "filters": [
            {"field": "project_path", "operator": "eq", "value": project}
        ],
        "sort": [{"field": "mr_count", "direction": "desc"}],
        "fields": ["username", "name", "mr_count"],
        "limit": 10,
    }
    result = await query(payload)
    print(f"\nTop contributors to {project} (last {days}d):")
    for node in result.get("nodes", []):
        print(f"  @{node.get('username')} — {node.get('mr_count', 0)} MRs")


# ── Example 3: Find critical vulnerabilities in the blast radius ───────────────

async def find_vulnerabilities(project: str, file_path: str) -> None:
    """Find vulnerabilities in files connected to the given file."""
    payload = {
        "query_type": "traversal",
        "node": {"id": "v", "entity": "Vulnerability"},
        "filters": [
            {"field": "severity", "operator": "in", "value": ["critical", "high"]},
            {"field": "state", "operator": "eq", "value": "detected"},
        ],
        "traverse": [
            {"edge": "affects", "direction": "outbound", "target_entity": "File"},
            {"edge": "part_of", "direction": "outbound", "target_entity": "Project"},
        ],
        "fields": ["title", "severity", "cve", "file_path"],
        "limit": 20,
    }
    result = await query(payload)
    print(f"\nVulnerabilities near {file_path}:")
    for node in result.get("nodes", []):
        sev = node.get("severity", "?").upper()
        print(f"  [{sev}] {node.get('title', 'unknown')} — {node.get('cve', '')}")


# ── Example 4: Detect coupling hotspots ───────────────────────────────────────

async def find_coupling_hotspots(project: str, threshold: int = 20) -> None:
    """Find files with high fan-in (many files depend on them)."""
    payload = {
        "query_type": "aggregation",
        "node": {"id": "f", "entity": "File"},
        "aggregate": [
            {
                "edge": "imported_by",
                "direction": "inbound",
                "target_entity": "File",
                "count_as": "import_count",
            }
        ],
        "filters": [
            {"field": "project_path", "operator": "eq", "value": project},
            {"field": "import_count", "operator": "gte", "value": threshold},
        ],
        "sort": [{"field": "import_count", "direction": "desc"}],
        "fields": ["path", "import_count"],
        "limit": 10,
    }
    result = await query(payload)
    print(f"\nCoupling hotspots in {project} (threshold={threshold}):")
    for node in result.get("nodes", []):
        print(f"  {node.get('path', '?')} — {node.get('import_count', 0)} importers")


# ── Example 5: Find affected projects across group ────────────────────────────

async def find_affected_projects(file_path: str) -> None:
    """Find all projects that transitively depend on a file."""
    module_fragment = file_path.replace("/", ".").replace(".py", "")
    payload = {
        "query_type": "traversal",
        "node": {"id": "start", "entity": "File"},
        "filters": [
            {"field": "path", "operator": "eq", "value": file_path}
        ],
        "traverse": [
            {"edge": "imported_by", "direction": "inbound", "target_entity": "File"},
            {"edge": "part_of", "direction": "outbound", "target_entity": "Project"},
        ],
        "fields": ["path", "namespace"],
        "limit": 50,
        "distinct": True,
    }
    result = await query(payload)
    print(f"\nProjects affected by changes to {file_path}:")
    for node in result.get("nodes", []):
        print(f"  {node.get('namespace', '')}/{node.get('path', '')}")


if __name__ == "__main__":
    project = f"{ORBIT_GROUP}/example-service"
    file = "src/payments/auth.py"

    asyncio.run(find_importers(file, project))
    asyncio.run(find_contributors(project))
    asyncio.run(find_vulnerabilities(project, file))
    asyncio.run(find_coupling_hotspots(project))
    asyncio.run(find_affected_projects(file))
