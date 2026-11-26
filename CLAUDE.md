# CLAUDE.md

Shared hardened CDK constructs (Python only) for Specter099 stacks: `SecureBucket`, `SecureKey`, `SecureFunction`, nag and tag helpers. Library, not an app: no `app.py`.

## Commands

```bash
python -m venv .venv && source .venv/bin/activate && pip install -r requirements-dev.txt
ruff check . && ruff format --check . && pytest
```

## Rules

- Bucket names always come from `purpose`/`project` via the account-regional namespace (`{purpose}-{account-id}-{region}-an`); never accept a caller-supplied name.
- Never commit to `main`; use kebab-case feature branches and PRs.
- Every behavioural default needs a test in `tests/test_constructs.py`, including a cdk-nag check.
- cdk-nag stays `<3` until `NagSuppressions` has a 3.x replacement here.
