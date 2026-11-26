---
name: orbit-blast-radius
description: >
  Trace the full blast radius of a code change using GitLab Orbit's knowledge graph.
  Use this skill when asked about impact analysis, "what breaks if I change X",
  downstream consumers, call-chain traversal, or cross-repository dependencies.
  Requires GitLab Orbit to be enabled on your group (Remote) or orbit CLI installed (Local).
metadata:
  slash-command: enabled
---

# Orbit Blast Radius Analyzer

Analyze the full downstream impact of a code change using GitLab Orbit's knowledge graph traversal.

## What This Skill Does

Given a file path, function name, or set of changed files (e.g., from an MR diff), this skill:

1. Queries Orbit to find all `ImportedSymbol` nodes that reference the changed symbols
2. Expands the traversal to find which `Definition` nodes are affected
3. Maps impact to `File` and `Project` nodes to show cross-repository scope
4. Ranks results by impact severity (direct importers > transitive > architectural)

## Usage

```
/orbit-blast-radius file=src/payments/auth.py
/orbit-blast-radius function=validate_cart project=acme/payments-service
/orbit-blast-radius mr=42 project=acme/payments-service
```

## Orbit Remote Query (REST API)

To find all files that import a specific module:

```json
{
  "query_type": "traversal",
  "node": {
    "id": "sym",
    "entity": "ImportedSymbol",
    "columns": ["file_path", "import_path", "identifier_name"],
    "filters": {
      "import_path": {"op": "contains", "value": "<MODULE_PATH>"}
    }
  },
  "limit": 200
}
```

To find all projects depending on a changed file:

```json
{
  "query_type": "traversal",
  "nodes": [
    {
      "id": "f",
      "entity": "File",
      "filters": {"path": {"op": "contains", "value": "<FILE_PATH>"}}
    },
    {"id": "b", "entity": "Branch", "columns": ["name", "is_default"]},
    {"id": "p", "entity": "Project", "columns": ["name", "full_path", "description"]}
  ],
  "relationships": [
    {"type": "ON_BRANCH", "from": "f", "to": "b"},
    {"type": "CONTAINS", "from": "p", "to": "b"}
  ],
  "limit": 100
}
```

To map imported definitions (which specific functions/classes are imported):

```json
{
  "query_type": "aggregation",
  "nodes": [
    {
      "id": "sym",
      "entity": "ImportedSymbol",
      "columns": ["import_path"],
      "filters": {
        "import_path": {"op": "contains", "value": "<MODULE_PATH>"}
      }
    },
    {"id": "def", "entity": "Definition", "columns": ["name", "fqn", "file_path", "kind"]}
  ],
  "relationships": [
    {"type": "IMPORTS", "from": "sym", "to": "def"}
  ],
  "group_by": [{"kind": "node", "node": "def"}],
  "aggregations": [
    {"function": "count", "target": "sym", "alias": "import_count"}
  ],
  "aggregation_sort": {"column": "import_count", "direction": "DESC"},
  "limit": 50
}
```

## Orbit Local Query (DuckDB SQL)

```sql
-- Find all files importing a specific module
SELECT DISTINCT
  f.path AS importing_file,
  i.import_path,
  i.identifier_name
FROM gl_imported_symbol i
JOIN gl_file f ON i.file_id = f.id
WHERE i.import_path LIKE '%<MODULE_PATH>%'
ORDER BY f.path;

-- Count importers per module
SELECT
  i.import_path,
  COUNT(DISTINCT i.file_id) AS importer_count
FROM gl_imported_symbol i
GROUP BY i.import_path
ORDER BY importer_count DESC
LIMIT 20;
```

## Running via glab CLI

```bash
# Blast radius for a specific module
echo '{
  "query_type": "traversal",
  "node": {
    "id": "sym",
    "entity": "ImportedSymbol",
    "columns": ["file_path", "import_path"],
    "filters": {
      "import_path": {"op": "contains", "value": "payments"}
    }
  },
  "limit": 100
}' | glab orbit remote query -

# Or use the orbit-nexus CLI
orbit-nexus blast-radius --file src/payments/auth.py --group acme
```

## Interpreting Results

When analyzing blast radius results:

- **Direct importers** (import_path matches exactly): Highest risk — they use your code directly
- **Transitive importers** (import_path matches partially): Medium risk — they use something that uses your code
- **Cross-project dependencies**: Highest coordination overhead — other teams are affected

### Risk Levels

| Affected files | Affected projects | Risk Level |
|---|---|---|
| 0-5 | 1 | 🟢 LOW |
| 6-15 | 1-2 | 🟡 MEDIUM |
| 16-30 | 2-4 | 🟠 HIGH |
| 30+ | 4+ | 🔴 CRITICAL |

## Best Practices

1. Always run blast radius before marking an MR as ready for review
2. If blast radius > HIGH, tag impacted project owners in the MR
3. For CRITICAL blast radius, consider feature flags or staged rollouts
4. Check if impacted code has test coverage before merging
