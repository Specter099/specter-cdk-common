"""KMS key with rotation on and an alias."""

from __future__ import annotations

from aws_cdk import RemovalPolicy, aws_kms as kms
from constructs import Construct


class SecureKey(kms.Key):
    """``kms.Key`` with annual rotation, an optional ``alias/<alias>`` and RETAIN on delete."""

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        alias: str | None = None,
        description: str | None = None,
        removal_policy: RemovalPolicy = RemovalPolicy.RETAIN,
        **kwargs: object,
    ) -> None:
        if "enable_key_rotation" in kwargs:
            raise ValueError("SecureKey always enables rotation; do not pass enable_key_rotation")
        if alias is not None and alias.startswith("alias/"):
            raise ValueError("pass the alias without the 'alias/' prefix")
        super().__init__(
            scope,
            construct_id,
            enable_key_rotation=True,
            alias=f"alias/{alias}" if alias else None,
            description=description,
            removal_policy=removal_policy,
            **kwargs,
        )
