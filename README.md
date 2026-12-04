# fde-04-3: Cloud IAM, Networking, Secrets & Rollouts

Reference implementation for **FDE Module 04.3 (Cloud IAM, Networking, Secrets & Rollouts)**.

## What This Covers

- **Least-privilege IAM checks:** Flags wildcard actions or resources on mutating rules and over-broad wildcards.
- **Private networking & secret lease hygiene:** Enforces private VPC egress, rejects inline secret values, and checks secret lease expiration and TTL ceilings.
- **Staged canary rollouts & rollback gates:** Validates progressive traffic stages up to `100%` and flags rollbacks when error rate or P95 latency exceeds limits.

## Setup & Running Tests

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
cp .env.example .env
python -m pytest -v
