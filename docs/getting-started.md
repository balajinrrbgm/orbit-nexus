# Getting Started with Orbit Nexus

## Prerequisites

| Requirement | Version | Notes |
|---|---|---|
| Python | 3.11+ | Required |
| GitLab token | — | `api` scope, PAT or CI token |
| Orbit enabled | — | `knowledge_graph` feature flag on your group |
| `glab` CLI | 1.94+ | Optional — for Orbit Remote CLI queries |
| `orbit` CLI | 0.14+ | Optional — for Orbit Local (no GitLab needed) |

## Installation

### Option 1: pip (recommended)

```bash
pip install orbit-nexus
orbit-nexus --version
```

### Option 2: From source

```bash
git clone https://gitlab.com/orbit-nexus/orbit-nexus
cd orbit-nexus
pip install -e ".[dev]"
```

### Option 3: Docker

```bash
docker pull registry.gitlab.com/orbit-nexus/orbit-nexus:latest
docker run -p 8000:8000 \
  -e ORBIT_NEXUS_GITLAB_TOKEN=your-token \
  -e ORBIT_NEXUS_ORBIT_GROUP=your-group \
  registry.gitlab.com/orbit-nexus/orbit-nexus:latest
```

## Configuration

### Environment variables

```bash
# Required
export ORBIT_NEXUS_GITLAB_TOKEN="glpat-xxxxxxxxxxxxxxxxxxxx"
export ORBIT_NEXUS_ORBIT_GROUP="your-top-level-group"

# Optional
export ORBIT_NEXUS_ORBIT_BASE_URL="https://gitlab.com"   # default
export ORBIT_NEXUS_COUPLING_THRESHOLD=20                  # max acceptable coupling score
export ORBIT_NEXUS_RISK_SCORE_THRESHOLD=70                # score to block MR merge
```

### .env file

Create a `.env` file in your project root:

```dotenv
ORBIT_NEXUS_GITLAB_TOKEN=glpat-xxxxxxxxxxxxxxxxxxxx
ORBIT_NEXUS_ORBIT_GROUP=acme
ORBIT_NEXUS_ORBIT_BASE_URL=https://gitlab.com
```

### Config file

Or create `~/.orbit-nexus/config.yaml`:

```yaml
gitlab_token: glpat-xxxxxxxxxxxxxxxxxxxx
orbit_group: acme
orbit_base_url: https://gitlab.com
coupling_threshold: 20
risk_score_threshold: 70
```

## Enable Orbit on your group

Orbit Remote requires the `knowledge_graph` feature flag enabled on your top-level GitLab.com group.

> Orbit Remote is currently in **Beta** on GitLab.com. Contact your GitLab CSM or check
> [docs.gitlab.com/orbit](https://docs.gitlab.com/orbit/) for enrollment.

### Verify Orbit is enabled

```bash
# Check schema is available
glab orbit remote schema --group your-group

# Run a test query
echo '{"query_type":"traversal","node":{"id":"p","entity":"Project"},"limit":5}' \
  | glab orbit remote query -
```

## Using Orbit Local (no GitLab Premium required)

Orbit Local works with any Git repository — no GitLab account needed at query time.

```bash
# 1. Install the orbit CLI
curl -fsSL "https://gitlab.com/gitlab-org/orbit/knowledge-graph/-/raw/main/install.sh" | bash

# 2. Index your repository
cd your-project
orbit index .

# 3. Test the local graph
orbit sql 'SELECT count(*) FROM gl_definition'

# 4. Run Orbit Nexus in local mode
orbit-nexus analyze --local --files src/main.py
```

## First analysis

### Demo mode (no Orbit Remote needed)

```bash
# Run a complete demo with realistic sample data
orbit-nexus analyze --project acme/payments --mr 42 --demo
```

Expected output:
```
 Orbit Nexus Analysis — MR !42
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Risk Score: 59/100 (MEDIUM) 🟠
...
```

### Live analysis of a real MR

```bash
export ORBIT_NEXUS_GITLAB_TOKEN="glpat-your-token"
export ORBIT_NEXUS_ORBIT_GROUP="your-group"

orbit-nexus analyze \
  --project your-group/your-project \
  --mr 123
```

## GitLab CI/CD Integration

Add to your `.gitlab-ci.yml`:

```yaml
orbit-nexus:mr-check:
  stage: test
  image: python:3.11-slim
  script:
    - pip install orbit-nexus
    - orbit-nexus analyze
        --project "$CI_PROJECT_PATH"
        --mr "$CI_MERGE_REQUEST_IID"
        --format comment
        --post-to-mr
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  allow_failure: true
  variables:
    ORBIT_NEXUS_GITLAB_TOKEN: $GITLAB_TOKEN
    ORBIT_NEXUS_ORBIT_GROUP: $CI_PROJECT_NAMESPACE
```

## Webhook Setup

For automatic analysis on every MR:

### 1. Start the webhook server

```bash
orbit-nexus serve \
  --host 0.0.0.0 \
  --port 8000 \
  --secret YOUR_WEBHOOK_SECRET
```

### 2. Configure GitLab webhook

1. Go to **Project → Settings → Webhooks**
2. URL: `https://your-server.example.com/webhook/gitlab`
3. Secret Token: `YOUR_WEBHOOK_SECRET`
4. Trigger: ✅ Merge Request events
5. Click **Add webhook**

### 3. Test the webhook

Open any MR in your project. Orbit Nexus will automatically post an analysis comment.

## Install Skills for GitLab Duo

Copy skills to your project or user-level skills directory:

```bash
# Project-level (for a specific project)
mkdir -p skills
cp -r /path/to/orbit-nexus/skills/* ./skills/

# User-level (all projects via GitLab Duo CLI)
mkdir -p ~/.gitlab/duo/skills
cp -r /path/to/orbit-nexus/skills/* ~/.gitlab/duo/skills/
```

Then use in GitLab Duo Chat:

```
/orbit-blast-radius file=src/payments/auth.py
/orbit-expert-finder project=acme/payments-service
/orbit-vuln-scan group=acme severity=critical,high
/orbit-arch-check group=acme
/orbit-risk-score mr=42 project=acme/payments-service
```

## Dashboard

```bash
# Launch with demo data
orbit-nexus dashboard --port 8080

# Open http://localhost:8080 in your browser
```

The dashboard shows:
- **Overview**: Composite risk score, metric cards, action items
- **Blast Radius**: Interactive table of affected files and projects
- **Expert Routing**: Ranked expert list with composite scores
- **Vulnerabilities**: Security findings in the blast radius
- **Architecture**: Coupling hotspots and D3.js force graph

## Troubleshooting

### "Cannot connect to Orbit Remote"

```
Error: 404 Not Found — /api/v4/groups/.../orbit/query
```

→ Orbit Remote is not enabled on your group. Either:
- Request the `knowledge_graph` feature flag via your GitLab CSM
- Use `--demo` mode for testing
- Use `--local` mode with `orbit index .`

### "Cannot open Orbit local database"

```
Error: Cannot open Orbit local database at ~/.orbit/graph.duckdb
```

→ Run `orbit index .` in your project directory first.

### "Missing ORBIT_NEXUS_GITLAB_TOKEN"

→ Set the environment variable or create a `.env` file.

### Debug mode

```bash
orbit-nexus --debug analyze --project acme/test --mr 1 --demo
```
