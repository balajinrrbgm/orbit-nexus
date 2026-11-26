---
name: orbit-risk-score
description: >
  Compute a comprehensive, explainable risk score for a GitLab merge request using
  GitLab Orbit's full knowledge graph. Combines blast radius, vulnerability exposure,
  expert availability, architecture impact, and SDLC history into a single 0-100 score
  with a detailed breakdown. Use when asked "how risky is this MR", "should I merge this",
  "what is the risk level", "risk assessment for MR", or "pre-merge risk check".
metadata:
  slash-command: enabled
---

# Orbit Risk Score — Composite MR Risk Assessment

Compute a multi-dimensional, explainable risk score for any merge request using
GitLab Orbit's knowledge graph. Unlike simple metrics, Orbit Risk Score combines
five independent risk factors into one actionable number.

## What This Skill Does

When an MR is about to merge, this skill:

1. **Fetches the MR details** (changed files, target branch, author)
2. **Runs five risk sub-analyses** against Orbit:
   - 📏 **Blast Radius Score** (how much does this affect?)
   - 🔒 **Vulnerability Exposure Score** (what CVEs are in the impact zone?)
   - 👥 **Expert Coverage Score** (are the right people reviewing this?)
   - 🏗️ **Architecture Impact Score** (does this increase coupling/drift?)
   - 📈 **SDLC Velocity Score** (is this area under heavy concurrent change?)
3. **Combines scores with weights** into a final 0-100 risk score
4. **Generates an explainable report** showing which factors drove the risk
5. **Recommends merge strategy** (merge now / merge with caveats / hold until addressed)

## Usage

```
/orbit-risk-score mr=42 project=acme/payments-service
/orbit-risk-score mr=142 project=acme/backend --format=comment
/orbit-risk-score mr=7 project=acme/frontend --threshold=70
```

## Risk Score Formula

```
RiskScore = min(100, round(
  0.35 × BlastRadiusScore     +   # Scale of impact
  0.25 × VulnerabilityScore   +   # Security exposure
  0.20 × ArchitectureScore    +   # Structural impact
  0.15 × ExpertCoverageScore  +   # Reviewer quality
  0.05 × VelocityScore            # Concurrent change risk
))
```

### Sub-Score Computation

#### Blast Radius Score (0-100)

```
BlastRadiusScore = min(100,
  (direct_importer_count × 5)  +
  (affected_project_count × 15) +
  (cross_team_impact × 20)
)
```

#### Vulnerability Exposure Score (0-100)

```
VulnerabilityScore = min(100,
  (critical_vulns_in_blast_radius × 40) +
  (high_vulns_in_blast_radius × 20)     +
  (medium_vulns_in_blast_radius × 5)
)
```

#### Architecture Impact Score (0-100)

```
ArchitectureScore = min(100,
  (new_coupling_edges × 10)              +
  (coupling_threshold_exceeded × 30)     +
  (circular_dependency_introduced × 50)  +
  (boundary_violation × 25)
)
```

#### Expert Coverage Score (0-100, lower = riskier)

```
ExpertCoverageScore = max(0, 100 - (
  expert_coverage_ratio × 100   # Fraction of blast radius covered by reviewers
))
```

#### SDLC Velocity Score (0-100)

```
VelocityScore = min(100,
  (concurrent_open_mrs_in_area × 5)  +
  (recent_reverts_in_area × 30)      +
  (failed_pipeline_rate × 20)
)
```

## Orbit Queries for Risk Score

### Get concurrent open MRs in the same project

```json
{
  "query_type": "traversal",
  "nodes": [
    {
      "id": "mr",
      "entity": "MergeRequest",
      "columns": ["title", "web_url", "created_at"],
      "filters": {"state": "opened"}
    },
    {
      "id": "p",
      "entity": "Project",
      "filters": {"full_path": "<PROJECT_PATH>"}
    }
  ],
  "relationships": [
    {"type": "IN_PROJECT", "from": "mr", "to": "p"}
  ],
  "limit": 50
}
```

### Get pipeline failure rate for a project

```json
{
  "query_type": "aggregation",
  "nodes": [
    {
      "id": "pl",
      "entity": "Pipeline",
      "columns": ["status"]
    },
    {
      "id": "p",
      "entity": "Project",
      "filters": {"full_path": "<PROJECT_PATH>"}
    }
  ],
  "relationships": [
    {"type": "IN_PROJECT", "from": "pl", "to": "p"}
  ],
  "group_by": [
    {"kind": "property", "node": "pl", "property": "status", "alias": "status"}
  ],
  "aggregations": [
    {"function": "count", "target": "pl", "alias": "count"}
  ],
  "limit": 10
}
```

### Get recently merged MRs that were reverted (instability signal)

```json
{
  "query_type": "traversal",
  "nodes": [
    {
      "id": "mr",
      "entity": "MergeRequest",
      "columns": ["title", "web_url", "merged_at"],
      "filters": {
        "title": {"op": "contains", "value": "Revert"}
      }
    },
    {
      "id": "p",
      "entity": "Project",
      "filters": {"full_path": "<PROJECT_PATH>"}
    }
  ],
  "relationships": [
    {"type": "IN_PROJECT", "from": "mr", "to": "p"}
  ],
  "order_by": {"node": "mr", "property": "merged_at", "direction": "DESC"},
  "limit": 20
}
```

## Running via glab CLI

```bash
# Get open MRs for a project (concurrency risk)
echo '{
  "query_type": "traversal",
  "nodes": [
    {
      "id": "mr",
      "entity": "MergeRequest",
      "columns": ["title", "web_url", "created_at"],
      "filters": {"state": "opened"}
    },
    {"id": "p", "entity": "Project", "filters": {"full_path": "your-group/your-project"}}
  ],
  "relationships": [{"type": "IN_PROJECT", "from": "mr", "to": "p"}],
  "limit": 20
}' | glab orbit remote query -

# Full risk score using orbit-nexus CLI
orbit-nexus risk-score --project acme/payments-service --mr 42
```

## Risk Score Thresholds & Recommendations

| Score | Level | Color | Merge Strategy |
|---|---|---|---|
| 0-25 | MINIMAL | 🟢 | Merge freely — standard review sufficient |
| 26-50 | LOW | 🟡 | Merge after standard review |
| 51-70 | MEDIUM | 🟠 | Require 2 expert approvals, run full test suite |
| 71-85 | HIGH | 🔴 | Require architect sign-off, consider feature flag |
| 86-100 | CRITICAL | 💀 | Block merge — resolve vulnerabilities & reduce blast radius first |

## Response Format

When computing a risk score, always produce this structured output:

```
## MR Risk Assessment: !42 — "feat: redesign checkout flow"

**Overall Risk Score: 78/100** 🔴 HIGH

### Score Breakdown
| Factor | Score | Weight | Contribution |
|---|---|---|---|
| Blast Radius | 85/100 | 35% | +29.75 |
| Vulnerability Exposure | 60/100 | 25% | +15.00 |
| Architecture Impact | 70/100 | 20% | +14.00 |
| Expert Coverage | 90/100 | 15% | +13.50 |
| SDLC Velocity | 55/100 | 5% | +2.75 |
| **TOTAL** | | | **75.00 → 75** |

### Key Risk Factors
1. 🔴 **Blast Radius**: 23 files across 4 projects (5 teams affected)
2. 🟠 **Vulnerability**: 1 critical CVE (CVE-2024-1234) in blast radius
3. 🟡 **Expert Coverage**: Primary expert @alice-dev hasn't reviewed yet

### Recommended Actions (in priority order)
1. ⚠ **Block**: Resolve CVE-2024-1234 in `src/auth/token.py` before merge
2. 📋 **Required**: Get approval from @alice-dev (highest code ownership: 87%)
3. 💡 **Suggested**: Consider feature flag to reduce blast radius during rollout
4. 📝 **Optional**: Add integration test for cross-project payment validation

### Merge Decision: **HOLD** — resolve critical vulnerability first
```

## Integration with MR Workflow

To automatically run risk scoring on every MR, add to your `.gitlab-ci.yml`:

```yaml
orbit-risk-score:
  stage: test
  script:
    - pip install orbit-nexus
    - orbit-nexus risk-score
        --project "$CI_PROJECT_PATH"
        --mr "$CI_MERGE_REQUEST_IID"
        --format comment
        --post-to-mr
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  allow_failure: true
```
