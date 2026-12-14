# Contributing to AgentGuard

Thank you for helping make AI agents safer and more reliable!

## Development Setup

```bash
git clone https://github.com/<your-username>/agentguard.git
cd agentguard
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## Guidelines

- Keep runtime dependencies at **zero** (Python 3.10+ standard library only).
- Every new injection detector or secret redaction pattern must include unit tests covering both true positives and benign false-positive edge cases.
- Use type annotations and docstrings on public classes and functions.
