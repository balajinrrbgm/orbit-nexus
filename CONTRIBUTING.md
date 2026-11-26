# Contributing to Orbit Nexus

Thank you for contributing! Orbit Nexus is an open-source project (MIT License) built for the GitLab Transcend Hackathon.

## Development Setup

```bash
git clone https://gitlab.com/orbit-nexus/orbit-nexus
cd orbit-nexus
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Running Tests

```bash
# All tests
pytest

# Unit tests only
pytest tests/unit/ -v

# Integration tests (no Orbit Remote needed)
pytest tests/integration/ -v -m "not requires_orbit"

# With coverage
pytest --cov=orbit_nexus --cov-report=html
open htmlcov/index.html
```

## Code Style

```bash
# Format
black src/ tests/

# Lint
ruff check src/ tests/

# Type check
mypy src/
```

## Making Changes

1. Create a branch: `git checkout -b feat/my-feature`
2. Make changes and add tests
3. Run the full test suite: `pytest`
4. Submit a merge request

## Project Structure

```
orbit-nexus/
├── src/orbit_nexus/     # Python package
│   ├── __init__.py
│   ├── models.py        # Pydantic data models
│   ├── client.py        # Orbit API clients
│   ├── engine.py        # Analysis orchestrator
│   ├── settings.py      # Configuration
│   ├── cli.py           # Click CLI
│   └── webhook.py       # FastAPI webhook server
├── skills/              # GitLab Duo SKILL.md files
├── dashboard/           # Web dashboard (D3.js)
├── tests/               # Test suite
│   ├── unit/
│   └── integration/
└── docs/                # Documentation
```

## Questions?

Open an issue at https://gitlab.com/orbit-nexus/orbit-nexus/-/issues
