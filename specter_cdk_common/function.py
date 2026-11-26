"""Lambda function with tracing, an explicit log group and ARM by default."""

from __future__ import annotations

from aws_cdk import (
    Duration,
    RemovalPolicy,
    aws_lambda as _lambda,
    aws_logs as logs,
)
from cdk_nag import NagPackSuppression, NagSuppressions
from constructs import Construct


class SecureFunction(_lambda.Function):
    """``lambda.Function`` with X-Ray tracing, a managed log group and ARM64.

    ``timeout`` is required, because Lambda's 3-second default is rarely the right
    choice. Pass ``runtime`` explicitly to move off the default (Python 3.14).
    The IAM4 (basic execution role) and IAM5 (X-Ray wildcard) cdk-nag findings that
    come with those defaults are suppressed on the function's own role. A CloudWatch log group is created with ``log_retention_days`` retention instead
    of the deprecated ``log_retention`` helper (which adds a custom-resource Lambda).
    """

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        handler: str,
        code: _lambda.Code,
        timeout: Duration,
        runtime: _lambda.Runtime = _lambda.Runtime.PYTHON_3_14,
        memory_size: int = 256,
        architecture: _lambda.Architecture = _lambda.Architecture.ARM_64,
        tracing: _lambda.Tracing = _lambda.Tracing.ACTIVE,
        log_retention_days: logs.RetentionDays = logs.RetentionDays.ONE_MONTH,
        log_removal_policy: RemovalPolicy = RemovalPolicy.DESTROY,
        **kwargs: object,
    ) -> None:
        for forbidden in ("log_retention", "log_group"):
            if forbidden in kwargs:
                raise ValueError(
                    f"{forbidden} is managed by SecureFunction; pass log_retention_days"
                )
        log_group = logs.LogGroup(
            scope,
            f"{construct_id}LogGroup",
            retention=log_retention_days,
            removal_policy=log_removal_policy,
        )
        super().__init__(
            scope,
            construct_id,
            runtime=runtime,
            handler=handler,
            code=code,
            timeout=timeout,
            memory_size=memory_size,
            architecture=architecture,
            tracing=tracing,
            log_group=log_group,
            **kwargs,
        )

        # Deviations that come with the construct itself, so callers do not repeat them.
        # The role is created by Function; suppressions are inert unless cdk-nag is enabled.
        NagSuppressions.add_resource_suppressions(
            self.role,
            [
                NagPackSuppression(
                    id="AwsSolutions-IAM4",
                    reason="AWSLambdaBasicExecutionRole is the minimum managed policy for logging",
                    applies_to=[
                        "Policy::arn:<AWS::Partition>:iam::aws:policy/service-role/"
                        "AWSLambdaBasicExecutionRole"
                    ],
                ),
                NagPackSuppression(
                    id="AwsSolutions-IAM5",
                    reason="X-Ray PutTraceSegments and PutTelemetryRecords do not support resource-level permissions",
                    applies_to=["Resource::*"],
                ),
            ],
            apply_to_children=True,
        )
