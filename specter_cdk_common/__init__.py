"""Hardened CDK constructs shared across Specter099 stacks."""

from specter_cdk_common.bucket import SecureBucket
from specter_cdk_common.distribution import SecureDistribution, secure_s3_behavior
from specter_cdk_common.function import SecureFunction
from specter_cdk_common.key import SecureKey
from specter_cdk_common.nag import enable_nag, suppress_lambda_basic_execution
from specter_cdk_common.tags import apply_standard_tags

__all__ = [
    "SecureBucket",
    "SecureDistribution",
    "SecureFunction",
    "SecureKey",
    "apply_standard_tags",
    "enable_nag",
    "secure_s3_behavior",
    "suppress_lambda_basic_execution",
]
__version__ = "0.2.0"
