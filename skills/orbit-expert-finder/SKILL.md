---
name: orbit-expert-finder
description: >
  Find the best reviewers and domain experts for any code area using GitLab Orbit's
  SDLC and contributor graph. Use this skill when asked about "who should review this",
  "who knows this code", "find an expert for X", or reviewer recommendations.
  Combines code authorship, MR history, and review engagement metrics.
metadata:
  slash-command: enabled
---

# Orbit Expert Finder

Identify the best-qualified reviewers and knowledge owners for any code area using
GitLab Orbit's combined view of code ownership and SDLC activity.

## What This Skill Does

Traditional reviewer assignment is based on code ownership files (CODEOWNERS) — static
snapshots that go stale. Orbit Expert Finder uses live SDLC data to rank reviewers by:

1. **Code authorship**: Who has committed to these files most recently?
2. **Review engagement**: Who has reviewed and approved MRs in this code area?
3. **Subject matter depth**: Who has the most merged MRs in adjacent modules?
4. **Availability signal**: Who is actively contributing right now vs. inactive?

## Usage

```
/orbit-expert-finder path=src/payments/
/orbit-expert-finder file=src/auth/token.py project=acme/backend
/orbit-expert-finder function=validate_checkout project=acme/payments-service
```

## Orbit Remote Queries

### Find most active contributors to a project

```json
{
  "query_type": "aggregation",
  "nodes": [
    {"id": "u", "entity": "User", "columns": ["username", "name", "public_email"]},
    {"id": "mr", "entity": "MergeRequest", "filters": {"state": "merged"}},
    {
      "id": "p",
      "entity": "Project",
      "filters": {"full_path": {"op": "starts_with", "value": "<PROJECT_PATH>"}}
    }
  ],
  "relationships": [
    {"type": "AUTHORED", "from": "u", "to": "mr"},
    {"type": "IN_PROJECT", "from": "mr", "to": "p"}
  ],
  "group_by": [{"kind": "node", "node": "u"}],
  "aggregations": [
    {"function": "count", "target": "mr", "alias": "merged_mrs"},
    {"function": "max", "target": "mr", "property": "merged_at", "alias": "last_contribution"}
  ],
  "aggregation_sort": {"column": "merged_mrs", "direction": "DESC"},
  "limit": 10
}
```

### Find who has reviewed code in a specific file's project most

```json
{
  "query_type": "aggregation",
  "nodes": [
    {"id": "u", "entity": "User", "columns": ["username", "name"]},
    {
      "id": "mr",
      "entity": "MergeRequest",
      "filters": {"state": "merged"},
      "columns": ["title", "merged_at"]
    },
    {
      "id": "p",
      "entity": "Project",
      "filters": {"full_path": "<PROJECT_PATH>"}
    }
  ],
  "relationships": [
    {"type": "REVIEWED", "from": "u", "to": "mr"},
    {"type": "IN_PROJECT", "from": "mr", "to": "p"}
  ],
  "group_by": [{"kind": "node", "node": "u"}],
  "aggregations": [
    {"function": "count", "target": "mr", "alias": "reviews_given"}
  ],
  "aggregation_sort": {"column": "reviews_given", "direction": "DESC"},
  "limit": 10
}
```

### Find definitions owned by specific contributors (code ownership heatmap)

```json
{
  "query_type": "aggregation",
  "nodes": [
    {
      "id": "def",
      "entity": "Definition",
      "columns": ["name", "file_path", "kind"],
      "filters": {
        "file_path": {"op": "starts_with", "value": "<DIRECTORY_PATH>"}
      }
    },
    {
      "id": "f",
      "entity": "File",
      "columns": ["path"]
    }
  ],
  "relationships": [
    {"type": "DEFINED_IN", "from": "def", "to": "f"}
  ],
  "group_by": [{"kind": "property", "node": "f", "property": "path", "alias": "file_path"}],
  "aggregations": [
    {"function": "count", "target": "def", "alias": "definition_count"}
  ],
  "aggregation_sort": {"column": "definition_count", "direction": "DESC"},
  "limit": 20
}
```

### Find neighbors of a user (who they collaborate with most)

```json
{
  "query_type": "neighbors",
  "node": {
    "id": "u",
    "entity": "User",
    "filters": {"username": "<USERNAME>"}
  },
  "relationship_types": ["REVIEWED", "AUTHORED", "ASSIGNED"],
  "limit": 20
}
```

## Orbit Local Query (DuckDB SQL)

```sql
-- Find all contributors to files matching a path pattern
SELECT
  c.author_name,
  c.author_email,
  COUNT(*) AS commit_count,
  MAX(c.authored_date) AS last_commit
FROM gl_commit c
JOIN gl_file f ON c.file_id = f.id
WHERE f.path LIKE '%<PATH_PATTERN>%'
GROUP BY c.author_name, c.author_email
ORDER BY commit_count DESC, last_commit DESC
LIMIT 10;

-- Find definitions and their callers
SELECT DISTINCT
  d.name AS definition_name,
  d.file_path AS defined_in,
  d.kind AS symbol_type
FROM gl_definition d
WHERE d.file_path LIKE '%<PATH_PATTERN>%'
ORDER BY d.file_path;
```

## Running via glab CLI

```bash
# Find experts for a code area
echo '{
  "query_type": "aggregation",
  "nodes": [
    {"id": "u", "entity": "User", "columns": ["username", "name"]},
    {"id": "mr", "entity": "MergeRequest", "filters": {"state": "merged"}},
    {"id": "p", "entity": "Project", "filters": {"full_path": "your-group/your-project"}}
  ],
  "relationships": [
    {"type": "AUTHORED", "from": "u", "to": "mr"},
    {"type": "IN_PROJECT", "from": "mr", "to": "p"}
  ],
  "group_by": [{"kind": "node", "node": "u"}],
  "aggregations": [{"function": "count", "target": "mr", "alias": "merged_mrs"}],
  "aggregation_sort": {"column": "merged_mrs", "direction": "DESC"},
  "limit": 5
}' | glab orbit remote query -
```

## Expert Ranking Algorithm

Orbit Expert Finder computes a composite score for each candidate:

```
ExpertScore = (
  0.40 × code_authorship_score +   # Who owns this code
  0.30 × review_engagement_score + # Who reviews similar code
  0.20 × recency_score +           # How recently were they active
  0.10 × availability_score        # Are they currently engaged/not overwhelmed
)
```

Where:
- `code_authorship_score` = (commits to affected files / total commits to affected files)
- `review_engagement_score` = (reviews on MRs in this project / max reviews by any reviewer)
- `recency_score` = exp(-days_since_last_contribution / 90)  [decays over 3 months]
- `availability_score` = 1 - (open_assigned_mrs / 10) [penalizes overloaded reviewers]

## Interpreting Results

When presenting expert recommendations, always include:

1. **Primary expert**: Highest overall score — should be mandatory reviewer
2. **Secondary expert**: Second highest — backup or additional context
3. **Security expert**: Anyone who has fixed vulnerabilities in the blast radius
4. **New contributor**: Someone who is NOT yet an expert but is growing into this area (knowledge transfer)

## Warning Signs

- If top expert has `last_contribution > 180 days`: warn that they may have stale context
- If fewer than 2 experts are available: flag as "knowledge silo risk"
- If all experts are from the same team: flag as "team bus factor risk"
