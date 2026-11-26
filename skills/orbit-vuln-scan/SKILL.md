---
name: orbit-vuln-scan
description: >
  Trace security vulnerabilities through the GitLab Orbit knowledge graph to understand
  their full impact across your codebase. Use when asked about "security risks",
  "CVE impact", "vulnerability propagation", "which projects are affected by CVE-XXXX",
  or "security posture of this MR". Goes beyond listing CVEs — maps them through the
  code graph to find all transitive exposures.
metadata:
  slash-command: enabled
---

# Orbit Vulnerability Scanner & Propagation Tracer

Map security vulnerabilities through GitLab Orbit's knowledge graph to understand
their real blast radius — not just where they exist, but where they propagate.

## What This Skill Does

Standard vulnerability scanners tell you "this project has CVE-XXXX". Orbit Vuln Scan
goes further by traversing the knowledge graph to answer:

1. **Which projects are directly affected?** (have the vulnerable package)
2. **Which code paths reach the vulnerable function?** (call graph traversal)
3. **Which services are transitively exposed?** (import graph traversal)
4. **Who should fix it?** (expert routing for the affected code paths)
5. **What is the combined blast radius of all unresolved critical vulns?**

## Usage

```
/orbit-vuln-scan project=acme/payments-service
/orbit-vuln-scan group=acme severity=critical,high
/orbit-vuln-scan mr=42 project=acme/payments-service
/orbit-vuln-scan cve=CVE-2024-1234 group=acme
```

## Orbit Remote Queries

### Find all critical/high vulnerabilities in a group

```json
{
  "query_type": "traversal",
  "nodes": [
    {
      "id": "v",
      "entity": "Vulnerability",
      "columns": ["title", "severity", "state", "report_type", "description"],
      "filters": {
        "severity": {"op": "in", "value": ["critical", "high"]},
        "state": {"op": "in", "value": ["detected", "confirmed"]}
      }
    },
    {"id": "p", "entity": "Project", "columns": ["name", "full_path"]}
  ],
  "relationships": [
    {"type": "IN_PROJECT", "from": "v", "to": "p"}
  ],
  "order_by": {"node": "v", "property": "severity", "direction": "DESC"},
  "limit": 100
}
```

### Count vulnerabilities by project (security leaderboard)

```json
{
  "query_type": "aggregation",
  "nodes": [
    {
      "id": "v",
      "entity": "Vulnerability",
      "filters": {
        "state": {"op": "in", "value": ["detected", "confirmed"]}
      }
    },
    {"id": "p", "entity": "Project", "columns": ["name", "full_path"]}
  ],
  "relationships": [
    {"type": "IN_PROJECT", "from": "v", "to": "p"}
  ],
  "group_by": [{"kind": "node", "node": "p"}],
  "aggregations": [
    {"function": "count", "target": "v", "alias": "vuln_count"}
  ],
  "aggregation_sort": {"column": "vuln_count", "direction": "DESC"},
  "limit": 20
}
```

### Count vulnerabilities by severity (risk profile)

```json
{
  "query_type": "aggregation",
  "nodes": [
    {
      "id": "v",
      "entity": "Vulnerability",
      "filters": {"state": "detected"}
    }
  ],
  "group_by": [
    {"kind": "property", "node": "v", "property": "severity", "alias": "severity"}
  ],
  "aggregations": [
    {"function": "count", "target": "v", "alias": "count"}
  ],
  "aggregation_sort": {"column": "count", "direction": "DESC"},
  "limit": 10
}
```

### Find files in a project near vulnerable code

```json
{
  "query_type": "traversal",
  "nodes": [
    {
      "id": "v",
      "entity": "Vulnerability",
      "columns": ["title", "severity"],
      "filters": {
        "severity": {"op": "in", "value": ["critical", "high"]},
        "state": "detected"
      }
    },
    {
      "id": "p",
      "entity": "Project",
      "filters": {"full_path": "<PROJECT_PATH>"},
      "columns": ["full_path"]
    },
    {
      "id": "b",
      "entity": "Branch",
      "filters": {"is_default": true}
    },
    {
      "id": "f",
      "entity": "File",
      "columns": ["path"]
    }
  ],
  "relationships": [
    {"type": "IN_PROJECT", "from": "v", "to": "p"},
    {"type": "CONTAINS", "from": "p", "to": "b"},
    {"type": "ON_BRANCH", "from": "f", "to": "b"}
  ],
  "limit": 50
}
```

### Find MRs that introduced vulnerabilities

```json
{
  "query_type": "traversal",
  "nodes": [
    {
      "id": "v",
      "entity": "Vulnerability",
      "columns": ["title", "severity", "state"],
      "filters": {
        "severity": {"op": "in", "value": ["critical", "high"]},
        "state": "detected"
      }
    },
    {
      "id": "p",
      "entity": "Project",
      "filters": {"full_path": {"op": "starts_with", "value": "<GROUP_PATH>"}},
      "columns": ["full_path"]
    },
    {
      "id": "mr",
      "entity": "MergeRequest",
      "columns": ["title", "web_url", "merged_at", "state"],
      "filters": {"state": "merged"}
    },
    {
      "id": "u",
      "entity": "User",
      "columns": ["username", "name"]
    }
  ],
  "relationships": [
    {"type": "IN_PROJECT", "from": "v", "to": "p"},
    {"type": "IN_PROJECT", "from": "mr", "to": "p"},
    {"type": "AUTHORED", "from": "u", "to": "mr"}
  ],
  "limit": 20
}
```

## Running via glab CLI

```bash
# Get vulnerability summary for a group
echo '{
  "query_type": "aggregation",
  "nodes": [
    {
      "id": "v",
      "entity": "Vulnerability",
      "filters": {"state": "detected"}
    },
    {"id": "p", "entity": "Project", "columns": ["name", "full_path"]}
  ],
  "relationships": [{"type": "IN_PROJECT", "from": "v", "to": "p"}],
  "group_by": [{"kind": "node", "node": "p"}],
  "aggregations": [{"function": "count", "target": "v", "alias": "vuln_count"}],
  "aggregation_sort": {"column": "vuln_count", "direction": "DESC"},
  "limit": 10
}' | glab orbit remote query -

# Or use orbit-nexus CLI
orbit-nexus vuln-scan --group acme --severity critical,high
```

## Vulnerability Risk Matrix

When reporting vulnerabilities, use this risk matrix:

| Severity | State | Blast Radius | Response |
|---|---|---|---|
| Critical | detected | Any | 🚨 Block MR merge immediately |
| High | detected | >5 projects | 🔴 Require security review |
| High | detected | 1-5 projects | 🟠 Tag security team in MR |
| Medium | detected | Any | 🟡 Create tracking issue |
| Low | detected | Any | 🔵 Log for next sprint |

## Vulnerability Propagation Analysis

When a vulnerability is found, determine propagation risk:

1. **Direct exposure**: Vulnerability is in a file that's being directly changed
2. **Blast radius exposure**: Vulnerability is in a file that imports something in the MR
3. **Transitive exposure**: Vulnerability is in a project that depends on an affected project
4. **Adjacent exposure**: Vulnerability is in a different module of the same project

Propagation risk multiplier: Direct (3x) > Blast radius (2x) > Transitive (1.5x) > Adjacent (1x)

## Response Template

When reporting vulnerability scan results:

```
## Vulnerability Scan Results

**Scan scope**: [project/group name]
**Orbit query time**: [timestamp]

### Critical & High Vulnerabilities
| Title | Severity | Project | State | Report Type |
|---|---|---|---|---|
| [vuln title] | CRITICAL | [project] | detected | SAST/DAST/SCA |

### Summary
- Total detected: X critical, Y high, Z medium
- Projects affected: N
- Recommended actions:
  1. [Specific remediation step]
  2. [Assign to: @expert based on orbit-expert-finder]
```
