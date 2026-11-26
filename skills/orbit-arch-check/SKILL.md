---
name: orbit-arch-check
description: >
  Detect architecture drift, coupling violations, and structural technical debt using
  GitLab Orbit's knowledge graph. Use when asked about "architecture health",
  "coupling between services", "technical debt hotspots", "architectural drift",
  "circular dependencies", "which modules are most dangerous to change",
  or "where should we refactor first". Combines code graph metrics with SDLC trends.
metadata:
  slash-command: enabled
---

# Orbit Architecture Checker & Drift Detector

Analyze your codebase's structural health and detect architectural drift using
GitLab Orbit's full knowledge graph.

## What This Skill Does

Architecture erosion is silent and cumulative. Individual MRs look fine; the system
slowly becomes unmaintainable. Orbit Architecture Checker detects:

1. **High coupling modules**: Files/projects with too many importers (blast radius > threshold)
2. **Circular dependencies**: A depends on B depends on A (detected via path traversal)
3. **Knowledge silos**: Modules with only one contributor (bus factor = 1)
4. **Dead code accumulation**: Definitions with no importers and no recent contributors
5. **Cross-boundary violations**: A service importing from another service's internals
6. **Coupling trend**: Has this module's coupling increased significantly over time?

## Usage

```
/orbit-arch-check group=acme
/orbit-arch-check project=acme/payments-service
/orbit-arch-check module=src/payments/ project=acme/backend
/orbit-arch-check --detect-circular project=acme/backend
/orbit-arch-check --hotspots group=acme --top=10
```

## Orbit Remote Queries

### Find modules with highest coupling (most importers)

```json
{
  "query_type": "aggregation",
  "nodes": [
    {"id": "sym", "entity": "ImportedSymbol", "columns": ["import_path"]},
    {"id": "def", "entity": "Definition", "columns": ["name", "fqn", "file_path", "kind"]}
  ],
  "relationships": [
    {"type": "IMPORTS", "from": "sym", "to": "def"}
  ],
  "group_by": [{"kind": "node", "node": "def"}],
  "aggregations": [
    {"function": "count", "target": "sym", "alias": "coupling_score"}
  ],
  "aggregation_sort": {"column": "coupling_score", "direction": "DESC"},
  "limit": 20
}
```

### Find files with no importers (potential dead code)

```json
{
  "query_type": "traversal",
  "nodes": [
    {
      "id": "f",
      "entity": "File",
      "columns": ["path"],
      "filters": {
        "path": {"op": "starts_with", "value": "<PROJECT_SRC_PATH>"}
      }
    },
    {"id": "b", "entity": "Branch", "filters": {"is_default": true}},
    {"id": "p", "entity": "Project", "filters": {"full_path": "<PROJECT_PATH>"}}
  ],
  "relationships": [
    {"type": "ON_BRANCH", "from": "f", "to": "b"},
    {"type": "CONTAINS", "from": "p", "to": "b"}
  ],
  "limit": 200
}
```

### Find cross-project dependencies (architecture map)

```json
{
  "query_type": "traversal",
  "nodes": [
    {
      "id": "sym",
      "entity": "ImportedSymbol",
      "columns": ["import_path", "file_path"]
    },
    {"id": "def", "entity": "Definition", "columns": ["name", "fqn", "file_path"]},
    {"id": "f_def", "entity": "File", "columns": ["path"]},
    {"id": "b_def", "entity": "Branch", "filters": {"is_default": true}},
    {"id": "p_def", "entity": "Project", "columns": ["name", "full_path"]}
  ],
  "relationships": [
    {"type": "IMPORTS", "from": "sym", "to": "def"},
    {"type": "DEFINED_IN", "from": "def", "to": "f_def"},
    {"type": "ON_BRANCH", "from": "f_def", "to": "b_def"},
    {"type": "CONTAINS", "from": "p_def", "to": "b_def"}
  ],
  "limit": 100
}
```

### Find projects with accelerating MR volume (activity hotspots)

```json
{
  "query_type": "aggregation",
  "nodes": [
    {
      "id": "mr",
      "entity": "MergeRequest",
      "filters": {"state": "merged"},
      "columns": ["merged_at"]
    },
    {
      "id": "p",
      "entity": "Project",
      "columns": ["name", "full_path"],
      "filters": {
        "full_path": {"op": "starts_with", "value": "<GROUP_PATH>"}
      }
    }
  ],
  "relationships": [
    {"type": "IN_PROJECT", "from": "mr", "to": "p"}
  ],
  "group_by": [{"kind": "node", "node": "p"}],
  "aggregations": [
    {"function": "count", "target": "mr", "alias": "total_mrs"},
    {"function": "max", "target": "mr", "property": "merged_at", "alias": "last_mr"}
  ],
  "aggregation_sort": {"column": "total_mrs", "direction": "DESC"},
  "limit": 20
}
```

### Find single-contributor modules (bus factor risk)

```json
{
  "query_type": "aggregation",
  "nodes": [
    {"id": "u", "entity": "User", "columns": ["username", "name"]},
    {"id": "mr", "entity": "MergeRequest", "filters": {"state": "merged"}},
    {
      "id": "p",
      "entity": "Project",
      "columns": ["name", "full_path"],
      "filters": {
        "full_path": {"op": "starts_with", "value": "<GROUP_PATH>"}
      }
    }
  ],
  "relationships": [
    {"type": "AUTHORED", "from": "u", "to": "mr"},
    {"type": "IN_PROJECT", "from": "mr", "to": "p"}
  ],
  "group_by": [{"kind": "node", "node": "p"}],
  "aggregations": [
    {"function": "count_distinct", "target": "u", "alias": "unique_contributors"}
  ],
  "aggregation_sort": {"column": "unique_contributors", "direction": "ASC"},
  "limit": 10
}
```

## Orbit Local Queries (DuckDB SQL)

```sql
-- Find high-coupling definitions (most imported)
SELECT
  d.fqn,
  d.file_path,
  d.kind,
  COUNT(DISTINCT i.file_id) AS importer_count
FROM gl_definition d
JOIN gl_imported_symbol i ON i.fqn = d.fqn
GROUP BY d.fqn, d.file_path, d.kind
HAVING importer_count > 5
ORDER BY importer_count DESC
LIMIT 20;

-- Find files with no inbound imports (potential dead code)
SELECT f.path
FROM gl_file f
LEFT JOIN gl_imported_symbol i ON i.import_path LIKE '%' || f.path || '%'
WHERE i.id IS NULL
  AND f.path NOT LIKE '%test%'
  AND f.path NOT LIKE '%__init__%'
ORDER BY f.path;

-- Find circular dependency candidates (A imports B, B imports A)
WITH deps AS (
  SELECT DISTINCT
    f1.path AS source_file,
    f2.path AS target_file
  FROM gl_imported_symbol i
  JOIN gl_file f1 ON i.file_id = f1.id
  JOIN gl_definition d ON i.fqn = d.fqn
  JOIN gl_file f2 ON d.file_id = f2.id
  WHERE f1.path != f2.path
)
SELECT a.source_file, a.target_file
FROM deps a
JOIN deps b ON a.source_file = b.target_file
         AND a.target_file = b.source_file
ORDER BY a.source_file;
```

## Architecture Health Score

Orbit Arch Check computes a score from 0-100 (higher = healthier):

```
ArchHealth = 100 - (
  weight_coupling    × NormalizedCouplingViolations  +
  weight_bus_factor  × PercentModulesWithBusFactor1  +
  weight_dead_code   × DeadCodeRatio                 +
  weight_drift       × CouplingIncreaseRate
)
```

| Metric | Weight | Green | Yellow | Red |
|---|---|---|---|---|
| High-coupling modules | 30% | <5% of modules | 5-15% | >15% |
| Bus factor = 1 modules | 25% | <10% | 10-25% | >25% |
| Dead code ratio | 15% | <5% | 5-15% | >15% |
| Coupling drift (30-day) | 30% | <5% increase | 5-20% | >20% |

## Running via glab CLI

```bash
# Get top coupling hotspots
echo '{
  "query_type": "aggregation",
  "nodes": [
    {"id": "sym", "entity": "ImportedSymbol", "columns": ["import_path"]},
    {"id": "def", "entity": "Definition", "columns": ["name", "file_path"]}
  ],
  "relationships": [{"type": "IMPORTS", "from": "sym", "to": "def"}],
  "group_by": [{"kind": "node", "node": "def"}],
  "aggregations": [{"function": "count", "target": "sym", "alias": "coupling"}],
  "aggregation_sort": {"column": "coupling", "direction": "DESC"},
  "limit": 10
}' | glab orbit remote query -

# Or use orbit-nexus CLI
orbit-nexus arch-check --group acme --format html --output arch-report.html
```

## Response Template

```
## Architecture Health Report

**Group**: [group path]
**Health Score**: XX/100 [🟢/🟡/🟠/🔴]
**Generated**: [timestamp]

### Coupling Hotspots (Top 5)
| Module | Coupling Score | Risk | Action |
|---|---|---|---|
| `src/auth/token.py` | 47 | 🔴 CRITICAL | Introduce interface layer |
| `src/shared/utils.py` | 31 | 🟠 HIGH | Split into domain-specific modules |

### Bus Factor Risks
- `src/payments/processor.py` — only @alice-dev has contributed (last: 45 days ago)

### Architecture Drift (30-day trend)
- `api-gateway → payments-service` coupling: +12 new edges (+34% increase) ⚠

### Recommended Refactoring Priorities
1. **[HIGH]** Extract auth token interface to reduce 47-importer coupling score
2. **[MEDIUM]** Document and cross-train on payments processor (bus factor risk)
3. **[LOW]** Remove dead code in `src/legacy/` (23 files with 0 importers)
```
