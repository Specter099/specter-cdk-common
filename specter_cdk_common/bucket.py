"""S3 bucket with the account's baseline controls and naming convention."""

from __future__ import annotations

import re
from collections.abc import Sequence

from aws_cdk import (
    Duration,
    RemovalPolicy,
    aws_kms as kms,
    aws_s3 as s3,
)
from cdk_nag import NagPackSuppression, NagSuppressions
from constructs import Construct

_PREFIX_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")

# 63-char bucket limit minus "-" + 12-digit account + "-" + region (max 14) + "-an".
_MAX_PREFIX_LEN = 63 - (1 + 12 + 1 + 14 + 3)


def bucket_name_prefix(purpose: str, project: str | None = None) -> str:
    """Return the ``bucket_name_prefix`` for an account-regional bucket.

    ``{project}-{purpose}`` with dots turned into hyphens. S3 appends
    ``-{account-id}-{region}-an``, giving ``{purpose}-{account-id}-{region}-an``
    when no project is passed.
    """
    raw = f"{project}-{purpose}" if project else purpose
    prefix = raw.replace(".", "-").lower()
    if not _PREFIX_RE.match(prefix):
        raise ValueError(
            f"bucket prefix {prefix!r} must be lowercase letters, digits and hyphens, "
            "starting and ending with a letter or digit"
        )
    if len(prefix) > _MAX_PREFIX_LEN:
        raise ValueError(
            f"bucket prefix {prefix!r} is {len(prefix)} characters; the limit is "
            f"{_MAX_PREFIX_LEN} so the account and region suffix still fits in 63"
        )
    return prefix


class SecureBucket(s3.Bucket):
    """``s3.Bucket`` with SSL-only, block-public-access, encryption and naming defaults.

    Named ``{[project-]purpose}-{account-id}-{region}-an`` through S3's
    account-regional namespace. Never uses a CDK-generated name.

    Defaults: block all public access, enforce SSL, bucket-owner-enforced ownership,
    versioning on, S3-managed encryption (or the KMS key passed in), and RETAIN on
    delete. AwsSolutions-S1 (no access logs) is suppressed with a reason when no
    ``access_logs_bucket`` is passed. Set ``is_log_target=True`` on a bucket that receives S3 server access logs
    (switches ownership to BucketOwnerPreferred, which log delivery needs). Override ``removal_policy`` with DESTROY (plus ``auto_delete_objects``)
    only for disposable data.
    """

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        purpose: str,
        project: str | None = None,
        encryption_key: kms.IKey | None = None,
        versioned: bool = True,
        lifecycle_rules: Sequence[s3.LifecycleRule] | None = None,
        noncurrent_version_days: int | None = 30,
        access_logs_bucket: s3.IBucket | None = None,
        access_logs_prefix: str | None = None,
        is_log_target: bool = False,
        object_ownership: s3.ObjectOwnership = s3.ObjectOwnership.BUCKET_OWNER_ENFORCED,
        removal_policy: RemovalPolicy = RemovalPolicy.RETAIN,
        auto_delete_objects: bool = False,
        **kwargs: object,
    ) -> None:
        if is_log_target:
            # S3 server access logging still delivers via ACL, which BucketOwnerEnforced forbids.
            object_ownership = s3.ObjectOwnership.BUCKET_OWNER_PREFERRED
        for forbidden in ("bucket_name", "bucket_name_prefix", "bucket_namespace"):
            if forbidden in kwargs:
                raise ValueError(
                    f"{forbidden} is set by SecureBucket from purpose/project; do not pass it"
                )
        if auto_delete_objects and removal_policy != RemovalPolicy.DESTROY:
            raise ValueError("auto_delete_objects requires removal_policy=RemovalPolicy.DESTROY")

        rules = list(lifecycle_rules) if lifecycle_rules is not None else []
        if lifecycle_rules is None:
            rules.append(
                s3.LifecycleRule(
                    abort_incomplete_multipart_upload_after=Duration.days(7),
                    noncurrent_version_expiration=(
                        Duration.days(noncurrent_version_days)
                        if versioned and noncurrent_version_days
                        else None
                    ),
                )
            )

        if encryption_key is not None:
            encryption = s3.BucketEncryption.KMS
            kwargs["encryption_key"] = encryption_key
            kwargs.setdefault("bucket_key_enabled", True)
        else:
            encryption = s3.BucketEncryption.S3_MANAGED

        if access_logs_bucket is not None:
            kwargs["server_access_logs_bucket"] = access_logs_bucket
            kwargs["server_access_logs_prefix"] = access_logs_prefix or f"{purpose}/"

        super().__init__(
            scope,
            construct_id,
            bucket_name_prefix=bucket_name_prefix(purpose, project),
            bucket_namespace=s3.BucketNamespace.ACCOUNT_REGIONAL,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=encryption,
            enforce_ssl=True,
            versioned=versioned,
            object_ownership=object_ownership,
            lifecycle_rules=rules,
            removal_policy=removal_policy,
            auto_delete_objects=auto_delete_objects,
            **kwargs,
        )

        if access_logs_bucket is None:
            reason = (
                "Receives logs, so it does not log to itself"
                if is_log_target
                else "No access_logs_bucket was passed; pass one to enable server access logging"
            )
            NagSuppressions.add_resource_suppressions(
                self,
                [NagPackSuppression(id="AwsSolutions-S1", reason=reason)],
            )
