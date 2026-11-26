# specter-cdk-common

Hardened CDK (Python) constructs and helpers that every Specter099 stack was re-implementing by hand.

| Piece | What it does |
|-------|--------------|
| `SecureBucket` | SSL only, block public access, encryption, versioning, 30-day noncurrent expiry, RETAIN, and the `{purpose}-{account-id}-{region}-an` name through S3's account-regional namespace |
| `SecureKey` | KMS key with rotation on, `alias/<alias>`, RETAIN |
| `SecureFunction` | Lambda with X-Ray tracing, ARM64, an explicit log group with retention, and the IAM4/IAM5 nag suppressions its defaults need |
| `enable_nag` / `suppress_lambda_basic_execution` | AWS Solutions rule pack and a reasoned IAM4 suppression for other Lambdas |
| `apply_standard_tags` | `Project` plus extra tags on a scope |

## Install

```bash
cd /path/to/your/cdk-app
python -m venv .venv && source .venv/bin/activate
pip install "specter-cdk-common @ git+https://github.com/Specter099/specter-cdk-common@v0.1.0"
```

## Use

```python
from aws_cdk import Duration, aws_lambda as _lambda
from specter_cdk_common import SecureBucket, SecureFunction, SecureKey, enable_nag

key = SecureKey(self, "Key", alias="my-app")
logs = SecureBucket(self, "Logs", purpose="logs", project="my-app", is_log_target=True)
data = SecureBucket(
    self,
    "Data",
    purpose="data",
    project="my-app",
    encryption_key=key,
    access_logs_bucket=logs,
)
fn = SecureFunction(
    self,
    "Handler",
    handler="app.handler",
    code=_lambda.Code.from_asset("lambda"),
    timeout=Duration.seconds(30),
)
enable_nag(self)  # in the App or Stack
```

## Notes

- **Naming is not overridable.** `bucket_name`, `bucket_name_prefix` and `bucket_namespace` raise if passed. Adopting `SecureBucket` for an existing bucket that has a different physical name would replace it, so use it for new stacks first.
- **Log buckets** need `is_log_target=True` (BucketOwnerPreferred), because S3 server access log delivery uses ACLs.
- **cdk-nag** is pinned `<3`: version 3 removed `NagSuppressions`. Moving to 3.x is a follow-up.
- **Default runtime** is Python 3.14, because `AwsSolutions-L1` flags anything older. Pass `runtime=` to choose another.
- **Not yet included:** `SecureDistribution` (CloudFront with ACM and OAC). 12 repos define one; add it after this lands.

## Development

```bash
cd /path/to/specter-cdk-common
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
ruff check . && ruff format --check . && pytest
```
