# Orbit Nexus — Architecture Reference

## System Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                     Developer Interfaces                         │
├──────────────┬──────────────────┬──────────────────────────────┤
│  CLI Tool    │  Webhook Server  │  GitLab Duo Skills           │
│ orbit-nexus  │  (FastAPI)       │  (SKILL.md files)            │
│              │  /webhook/gitlab │  /orbit-blast-radius         │
│  analyze     │  /api/analyze    │  /orbit-expert-finder        │
│  blast-radius│  /api/demo       │  /orbit-vuln-scan            │
│  arch-check  │  /api/arch-check │  /orbit-arch-check           │
│  experts     │  /               │  /orbit-risk-score           │
│  dashboard   │  (dashboard)     │                              │
│  serve       │                  │                              │
└──────┬───────┴────────┬─────────┴──────────────────────────────┘
       │                │                    │
       └────────────────┼────────────────────┘
                        │
              ┌─────────▼──────────┐
              │  OrbitNexusEngine  │
              │  (engine.py)       │
              ├────────────────────┤
              │ analyze_mr()       │
              │ ┌────────────────┐ │
              │ │BlastRadius     │ │  ← code graph traversal
              │ │AnalyzerTask    │ │
              │ ├────────────────┤ │
              │ │ExpertFinder    │ │  ← SDLC contributor graph
              │ │Task            │ │
              │ ├────────────────┤ │
              │ │VulnScan        │ │  ← security graph
              │ │Task            │ │
              │ ├────────────────┤ │
              │ │ArchCheck       │ │  ← coupling metrics
              │ │Task            │ │
              │ ├────────────────┤ │
              │ │PipelineHealth  │ │  ← SDLC CI/CD graph
              │ │Task            │ │
              │ └────────────────┘ │
              │                    │
              │ _compute_risk_     │
              │   breakdown()      │
              │ _generate_         │
              │   recommendations()│
              └─────────┬──────────┘
                        │ concurrent via anyio task group
              ┌─────────▼──────────┐
              │   OrbitClient      │
              │   (client.py)      │
              ├────────────────────┤
              │ OrbitRemoteClient  │  ← POST /api/v4/groups/.../orbit/query
              │ OrbitLocalClient   │  ← DuckDB SQL on local graph.duckdb
              │ OrbitDemoClient    │  ← Fixture data (no Orbit needed)
              └─────────┬──────────┘
                        │
              ┌─────────▼──────────┐
              │   GitLab Orbit     │
              ├────────────────────┤
              │ Remote:            │
              │  ClickHouse graph  │
              │  SDLC + code data  │
              │                    │
              │ Local:             │
              │  DuckDB file       │
              │  Code-only graph   │
              └────────────────────┘
```

## Component Details

### OrbitNexusEngine

The central orchestrator. For each MR analysis, it:

1. Creates an `anyio` task group
2. Runs 5 analysis tasks **concurrently** (blast radius, experts, vulns, arch, pipeline)
3. Collects results into sub-score objects
4. Calls `_compute_risk_breakdown()` to weight them into a 0-100 score
5. Calls `_generate_recommendations()` for actionable output
6. Returns a `MergeRequestAnalysis` model

**Concurrency**: All 5 Orbit queries run in parallel using `anyio`. Total latency ≈ slowest single query (~300-500ms on Orbit Remote).

### OrbitClient variants

| Client | When to use | Data source |
|---|---|---|
| `OrbitRemoteClient` | Production — Orbit enabled on group | GitLab Orbit REST API |
| `OrbitLocalClient` | Local dev — `orbit index .` run | DuckDB file `~/.orbit/graph.duckdb` |
| `OrbitDemoClient` | Testing / demos / CI dry-runs | Hardcoded realistic fixture data |

The client is selected by config flags:
- `demo_mode=True` → `OrbitDemoClient`
- `local_mode=True` → `OrbitLocalClient`
- Default → `OrbitRemoteClient`

### Risk Score Formula

```
RiskScore = min(100, round(
  BlastRadiusScore   × 0.35  +
  VulnerabilityScore × 0.25  +
  ArchitectureScore  × 0.20  +
  ExpertCoverageScore× 0.15  +
  VelocityScore      × 0.05
))
```

#### Sub-score computation

| Sub-score | Formula | Rationale |
|---|---|---|
| BlastRadius | `min(100, importers×3 + projects×15 + crossTeam×10)` | Scale of impact |
| Vulnerability | `min(100, critical×40 + high×15)` | Security exposure |
| Architecture | `min(100, hotspots×8 + circular×50 + busRisk×10)` | Structural risk |
| ExpertCoverage | `max(0, 100 - busFactorScore)` | Knowledge risk |
| Velocity | `min(100, failureRate×100 + reverts×25 + openMRs×3)` | Instability signal |

### Skill Architecture

Skills are `SKILL.md` files following the [Agent Skills specification](https://agentskills.io/specification).

Each skill:
1. Has a `name` and `description` in YAML front matter
2. Contains Orbit query recipes (REST API + DuckDB SQL)
3. Includes interpretation guidance for GitLab Duo
4. Has `slash-command: enabled` metadata for `/skill-name` invocation

Skills are loaded by GitLab Duo automatically when the agent encounters a matching task.

## Data Models

### Key models in `models.py`

```python
# Input models (from Orbit graph)
OrbitProject, OrbitFile, OrbitDefinition
OrbitImportedSymbol, OrbitUser, OrbitMergeRequest
OrbitVulnerability, OrbitPipeline

# Analysis result models
BlastRadiusResult     # direct/transitive importers + affected projects
ExpertFinderResult    # ranked Expert list + bus factor
VulnerabilityResult   # vulns with severity/state
ArchitectureResult    # coupling hotspots + health score
PipelineHealthResult  # failure rate + revert count

# Composite models
RiskScoreBreakdown    # per-factor scores + weighted contributions
MergeRequestAnalysis  # full analysis + to_markdown_comment()
```

### to_markdown_comment()

`MergeRequestAnalysis.to_markdown_comment()` produces a GitLab-flavored Markdown comment with:
- Risk score badge
- Score breakdown table
- Blast radius summary
- Vulnerability list
- Expert recommendations
- Action items
- Merge decision

## API Reference

### REST endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/health` | Health check + mode |
| `GET` | `/` | Interactive dashboard |
| `GET` | `/api/demo` | Complete demo analysis |
| `GET` | `/api/arch-check` | Architecture drift analysis |
| `POST` | `/api/analyze` | Trigger MR analysis |
| `POST` | `/webhook/gitlab` | GitLab webhook receiver |
| `GET` | `/api/analysis/{project}/mr/{iid}` | Get cached analysis |
| `GET` | `/docs` | OpenAPI docs |

### CLI commands

```bash
orbit-nexus analyze        # Full MR analysis
orbit-nexus blast-radius   # Standalone blast radius
orbit-nexus arch-check     # Architecture drift detection
orbit-nexus experts        # Expert finder
orbit-nexus dashboard      # Launch web dashboard
orbit-nexus serve          # Start webhook server
```

## Security Considerations

- Webhook signatures are validated using `hmac.compare_digest()` (constant-time comparison)
- GitLab tokens are never logged or included in API responses
- The webhook server runs as a non-root user in the Docker container
- All HTTP requests use HTTPS to GitLab
- Retry logic uses exponential backoff (tenacity) — no tight loops
