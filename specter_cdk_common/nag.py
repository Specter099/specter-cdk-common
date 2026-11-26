"""cdk-nag wiring."""

from __future__ import annotations

from aws_cdk import Aspects
from cdk_nag import AwsSolutionsChecks, NagPackSuppression, NagSuppressions
from constructs import IConstruct


def enable_nag(scope: IConstruct, *, verbose: bool = True) -> None:
    """Attach the AWS Solutions rule pack to ``scope`` (an App or a Stack)."""
    Aspects.of(scope).add(AwsSolutionsChecks(verbose=verbose))


def suppress_lambda_basic_execution(scope: IConstruct, reason: str) -> None:
    """Suppress AwsSolutions-IAM4 for the managed Lambda basic-execution policy.

    ``reason`` is required so every suppression says why. Applies to ``scope`` and
    its children.
    """
    if not reason.strip():
        raise ValueError("a suppression reason is required")
    NagSuppressions.add_resource_suppressions(
        scope,
        [
            NagPackSuppression(
                id="AwsSolutions-IAM4",
                reason=reason,
                applies_to=[
                    "Policy::arn:<AWS::Partition>:iam::aws:policy/service-role/"
                    "AWSLambdaBasicExecutionRole"
                ],
            )
        ],
        apply_to_children=True,
    )
