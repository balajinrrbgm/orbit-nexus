# Orbit Nexus 🌌

> **Predictive Merge Intelligence & Architecture Drift Detection for GitLab**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://python.org)
[![GitLab Orbit](https://img.shields.io/badge/GitLab-Orbit-orange.svg)](https://gitlab.com/gitlab-org/orbit/knowledge-graph)

**Orbit Nexus** is the first AI platform that uses GitLab Orbit's full knowledge graph — both *code structure* and *SDLC history* — to answer the two questions every engineering team struggles with:

1. **"What will this merge request actually break, and is our team ready to handle it?"**
2. **"Is our architecture getting better or worse, and where should we focus next?"**

---

## The Problem

Every engineering team faces the same invisible risks:

- 🔥 **Silent blast radius**: A change to `payments/auth.py` silently breaks 23 services across 4 repositories — nobody knows until CI fails.
- 🧭 **Architecture drift**: Over 18 months, the monolith slowly becomes a distributed spaghetti system. Nobody noticed because each individual MR seemed fine.
- 🧑‍💻 **Knowledge silos**: The one person who understands the auth flow left 6 months ago. Their knowledge was never captured.
- 📉 **Unpredictable reviews**: Some MRs get 2 revisions, others get 14. The difference is invisible at creation time.

## The Solution

Orbit Nexus uses GitLab Orbit to give you **contextual intelligence** across five dimensions:

| Capability | What it answers | Orbit data used |
|---|---|---|
| **Blast Radius** | What does this change break? | Code graph (ImportedSymbol, Definition) |
| **Architecture Drift** | Is our architecture getting worse? | Code graph over time + SDLC graph |
| **Expert Routing** | Who should review this? | MR authorship, code ownership, review history |
| **Vulnerability Propagation** | Which security issues are in this change's path? | Vulnerability → Project → File traversal |
| **Predictive Risk Score** | How risky is this MR? (composite AI score) | All of the above combined |

---

## Features

### 🎯 Intelligent MR Analysis
When an MR is opened, Orbit Nexus automatically:
- Traverses the knowledge graph to map the full **call-chain blast radius**
- Identifies **vulnerabilities in the impact zone** (not just the changed files)
- Suggests **expert reviewers** ranked by code ownership + recent engagement + review quality
- Computes a **composite risk score** (0-100) with explainable factors
- Posts a **structured analysis comment** directly to the MR

### 🏗️ Architecture Drift Detection
Orbit Nexus takes periodic snapshots of your architecture graph and alerts when:
- A service's **coupling score** exceeds threshold (too many dependencies)
- A module's **blast radius** has grown significantly (becoming a bottleneck)
- **Circular dependencies** have appeared between previously independent modules
- **Dead code** (no importers, no recent contributors) has accumulated

### 🗺️ Interactive Architecture Dashboard
A beautiful web dashboard that renders:
- **Live dependency graph** powered by D3.js force simulation
- **Risk heatmap** showing which modules are most dangerous to change
- **Contributor knowledge map** — visualize team expertise distribution
- **Architecture health score** trends over time

### 💬 GitLab Duo Skills
Five specialized skills you can invoke directly in GitLab Duo Chat:
- `/orbit-blast-radius` — trace the full impact of a file/function change
- `/orbit-expert-finder` — find who knows this code best
- `/orbit-vuln-scan` — trace vulnerabilities through the knowledge graph
- `/orbit-arch-check` — detect architecture drift and coupling violations
- `/orbit-risk-score` — get a comprehensive risk score for an MR

---

## Quick Start

### Prerequisites
- Python 3.11+
- `glab` CLI authenticated (1.94+)
- Orbit enabled on your GitLab group (`knowledge_graph` feature flag)
- GitLab Personal Access Token with `api` scope

### Install

```bash
pip install orbit-nexus
# or from source:
git clone https://gitlab.com/YOUR_USERNAME/orbit-nexus
cd orbit-nexus
pip install -e ".[dev]"
```

### Configure

```bash
export GITLAB_TOKEN="glpat-xxxxxxxxxxxxxxxxxxxx"
export ORBIT_BASE_URL="https://gitlab.com"
export ORBIT_GROUP="your-group"
```

Or create a config file at `~/.orbit-nexus/config.yaml`:

```yaml
gitlab_token: glpat-xxxxxxxxxxxxxxxxxxxx
orbit_base_url: https://gitlab.com
orbit_group: your-group
```

### Run your first analysis

```bash
# Analyze a merge request
orbit-nexus analyze --project your-group/your-project --mr 42

# Check architecture drift
orbit-nexus arch-check --group your-group

# Find experts for a code area
orbit-nexus experts --project your-group/your-project --path "src/auth/"

# Launch the interactive dashboard
orbit-nexus dashboard --port 8080
```

### Use with Orbit Local (no GitLab Premium required!)

```bash
# Install Orbit CLI
curl -fsSL "https://gitlab.com/gitlab-org/orbit/knowledge-graph/-/raw/main/install.sh" | bash

# Index your repository
cd your-project
orbit index .

# Use Orbit Nexus in local mode
orbit-nexus analyze --local --path .
```

---

## Installation as GitLab Duo Skill

Add these skills to your project or user-level skills directory:

```bash
# Clone skills into your project
mkdir -p skills
cp -r /path/to/orbit-nexus/skills/* ./skills/

# Or install globally
cp -r /path/to/orbit-nexus/skills/* ~/.gitlab/duo/skills/
```

Then in GitLab Duo Chat:
```
/orbit-blast-radius file=src/payments/auth.py
/orbit-expert-finder path=src/payments/
/orbit-risk-score mr=42
```

---

## Webhook Integration

Set up automatic MR analysis via GitLab webhooks:

```bash
# Start the webhook server
orbit-nexus serve --port 8000 --secret YOUR_WEBHOOK_SECRET

# Or deploy with Docker
docker run -p 8000:8000 \
  -e GITLAB_TOKEN=your-token \
  -e WEBHOOK_SECRET=your-secret \
  orbit-nexus/server
```

Configure your GitLab project webhook to send **Merge Request events** to:
`https://your-server.example.com/webhook/gitlab`

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        Orbit Nexus                               │
├───────────────┬──────────────────────┬──────────────────────────┤
│   CLI Tool    │   Webhook Server     │   GitLab Duo Skills       │
│  (orbit-nexus)│  (FastAPI)           │  (SKILL.md files)         │
└───────┬───────┴──────────┬───────────┴────────────┬─────────────┘
        │                  │                         │
        └──────────────────┼─────────────────────────┘
                           │
              ┌────────────▼────────────┐
              │    OrbitNexus Engine    │
              ├─────────────────────────┤
              │  BlastRadiusAnalyzer    │
              │  ArchDriftDetector      │
              │  ExpertRoutingEngine    │
              │  VulnerabilityTracer    │
              │  PredictiveRiskScorer   │
              └────────────┬────────────┘
                           │
              ┌────────────▼────────────┐
              │     OrbitClient         │
              ├─────────────────────────┤
              │  Remote (REST API)      │
              │  Local (DuckDB SQL)     │
              └─────────────────────────┘
                           │
              ┌────────────▼────────────┐
              │    GitLab Orbit         │
              │  ClickHouse (Remote)    │
              │  DuckDB (Local)         │
              └─────────────────────────┘
```

---

## Demo

**Scenario**: Developer opens MR #142 that changes `payments/checkout.py`

```
$ orbit-nexus analyze --project acme/payments-service --mr 142

 Orbit Nexus — MR #142 Analysis
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

 Risk Score: 87/100 (HIGH)

 Blast Radius: 23 files across 4 projects
  • payments-service  (12 files) — direct impact
  • api-gateway       (7 files)  — imports payments.checkout.Token
  • fraud-detection   (3 files)  — uses checkout.validate_cart()
  • mobile-backend    (1 file)   — depends on CartResponse model

 Vulnerabilities in blast radius:
  ⚠  CVE-2024-1234 (HIGH) — payments-service: src/auth/token.py
  ⚠  CVE-2024-5678 (MEDIUM) — api-gateway: src/middleware/auth.py

 Suggested Reviewers:
  1. @alice-dev       (87% ownership, 23 merged MRs in this area)
  2. @bob-architect   (61% ownership, designed the checkout flow)
  3. @carol-security  (12% ownership, fixed 3 vulns in blast radius)

 Architecture Impact:
  ✓ No circular dependencies introduced
  ⚠ checkout.py coupling score: 18 → 22 (threshold: 20)
  ✓ No new architecture boundary violations

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 Full report: https://nexus.example.com/report/mr-142
```

---

## Why Orbit Nexus Wins

Unlike other agents that do one thing (blast radius, vulnerabilities, or onboarding), Orbit Nexus:

1. **Combines code + SDLC data** — no other tool leverages both dimensions simultaneously
2. **Is forward-looking** — the risk score predicts problems before they happen
3. **Architecture-aware** — tracks structural health over time, not just point-in-time
4. **Production-ready** — complete with webhook server, tests, CLI, and dashboard
5. **Immediately valuable** — works with both Orbit Local (no setup) and Orbit Remote

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Orbit Nexus is MIT licensed and welcomes contributions.

## License

MIT — see [LICENSE](LICENSE)
