import pytest
from aws_cdk import App, Duration, RemovalPolicy, Stack
from aws_cdk import aws_lambda as _lambda
from aws_cdk import aws_s3 as s3
from aws_cdk.assertions import Annotations, Match, Template

from specter_cdk_common import (
    SecureBucket,
    SecureFunction,
    SecureKey,
    apply_standard_tags,
    enable_nag,
    suppress_lambda_basic_execution,
)
from specter_cdk_common.bucket import bucket_name_prefix


def _stack() -> Stack:
    return Stack(App(), "S", env={"account": "111111111111", "region": "us-east-1"})


def test_bucket_defaults():
    stack = _stack()
    SecureBucket(stack, "Data", purpose="data", project="demo")
    t = Template.from_stack(stack)
    t.has_resource_properties(
        "AWS::S3::Bucket",
        {
            "BucketNamePrefix": "demo-data",
            "BucketNamespace": "account-regional",
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "BlockPublicPolicy": True,
                "IgnorePublicAcls": True,
                "RestrictPublicBuckets": True,
            },
            "VersioningConfiguration": {"Status": "Enabled"},
            "OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]},
            "BucketEncryption": Match.object_like({}),
        },
    )
    t.has_resource("AWS::S3::Bucket", {"DeletionPolicy": "Retain", "UpdateReplacePolicy": "Retain"})
    t.has_resource_properties(
        "AWS::S3::BucketPolicy",
        {
            "PolicyDocument": {
                "Statement": Match.array_with(
                    [
                        Match.object_like(
                            {
                                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                "Effect": "Deny",
                            }
                        )
                    ]
                )
            }
        },
    )


def test_bucket_dots_become_hyphens_and_prefix_is_lowercase():
    assert bucket_name_prefix("Logs.Raw", "My.App") == "my-app-logs-raw"


@pytest.mark.parametrize("bad", ["-x", "x-", "x_y", "x y", ""])
def test_bucket_prefix_validation(bad):
    with pytest.raises(ValueError):
        bucket_name_prefix(bad)


def test_bucket_prefix_too_long():
    with pytest.raises(ValueError, match="limit"):
        bucket_name_prefix("a" * 40)


@pytest.mark.parametrize("arg", ["bucket_name", "bucket_name_prefix", "bucket_namespace"])
def test_bucket_rejects_naming_overrides(arg):
    with pytest.raises(ValueError, match=arg):
        SecureBucket(_stack(), "B", purpose="x", **{arg: "y"})


def test_bucket_auto_delete_requires_destroy():
    with pytest.raises(ValueError, match="DESTROY"):
        SecureBucket(_stack(), "B", purpose="x", auto_delete_objects=True)


def test_bucket_destroy_with_auto_delete_ok():
    stack = _stack()
    SecureBucket(
        stack, "B", purpose="tmp", removal_policy=RemovalPolicy.DESTROY, auto_delete_objects=True
    )
    Template.from_stack(stack).has_resource("AWS::S3::Bucket", {"DeletionPolicy": "Delete"})


def test_bucket_kms_and_access_logs():
    stack = _stack()
    key = SecureKey(stack, "Key", alias="demo")
    logs = SecureBucket(stack, "Logs", purpose="logs", versioned=False, is_log_target=True)
    SecureBucket(stack, "Data", purpose="data", encryption_key=key, access_logs_bucket=logs)
    t = Template.from_stack(stack)
    t.has_resource_properties(
        "AWS::S3::Bucket",
        {
            "BucketNamePrefix": "data",
            "LoggingConfiguration": {
                "DestinationBucketName": Match.any_value(),
                "LogFilePrefix": "data/",
            },
            "BucketEncryption": {
                "ServerSideEncryptionConfiguration": [Match.object_like({"BucketKeyEnabled": True})]
            },
        },
    )


def test_bucket_unversioned_has_no_noncurrent_expiration():
    stack = _stack()
    SecureBucket(stack, "B", purpose="x", versioned=False)
    t = Template.from_stack(stack)
    rules = next(iter(t.find_resources("AWS::S3::Bucket").values()))["Properties"][
        "LifecycleConfiguration"
    ]["Rules"]
    assert all("NoncurrentVersionExpiration" not in r for r in rules)


def test_bucket_custom_lifecycle_replaces_default():
    stack = _stack()
    SecureBucket(
        stack, "B", purpose="x", lifecycle_rules=[s3.LifecycleRule(expiration=Duration.days(90))]
    )
    t = Template.from_stack(stack)
    rules = next(iter(t.find_resources("AWS::S3::Bucket").values()))["Properties"][
        "LifecycleConfiguration"
    ]["Rules"]
    assert [r["ExpirationInDays"] for r in rules] == [90]


def test_key_rotation_alias_and_retain():
    stack = _stack()
    SecureKey(stack, "K", alias="demo")
    t = Template.from_stack(stack)
    t.has_resource_properties("AWS::KMS::Key", {"EnableKeyRotation": True})
    t.has_resource_properties("AWS::KMS::Alias", {"AliasName": "alias/demo"})
    t.has_resource("AWS::KMS::Key", {"DeletionPolicy": "Retain"})


def test_key_rejects_bad_args():
    with pytest.raises(ValueError):
        SecureKey(_stack(), "K", alias="alias/demo")
    with pytest.raises(ValueError):
        SecureKey(_stack(), "K2", enable_key_rotation=False)


def _fn(stack, **kw):
    return SecureFunction(
        stack,
        "Fn",
        handler="index.handler",
        code=_lambda.Code.from_inline("def handler(e, c): return e"),
        timeout=Duration.seconds(30),
        **kw,
    )


def test_function_defaults():
    stack = _stack()
    _fn(stack)
    t = Template.from_stack(stack)
    t.has_resource_properties(
        "AWS::Lambda::Function",
        {
            "Runtime": "python3.14",
            "Architectures": ["arm64"],
            "TracingConfig": {"Mode": "Active"},
            "Timeout": 30,
            "MemorySize": 256,
            "LoggingConfig": Match.object_like({"LogGroup": Match.any_value()}),
        },
    )
    t.has_resource_properties("AWS::Logs::LogGroup", {"RetentionInDays": 30})


def test_function_rejects_deprecated_log_args():
    with pytest.raises(ValueError, match="log_retention"):
        _fn(_stack(), log_retention=None)


def test_function_requires_timeout():
    with pytest.raises(TypeError):
        SecureFunction(_stack(), "Fn", handler="i.h", code=_lambda.Code.from_inline("x"))  # type: ignore[call-arg]


def test_tags_applied():
    stack = _stack()
    SecureBucket(stack, "B", purpose="x")
    apply_standard_tags(stack, project="demo", Owner="brian")
    Template.from_stack(stack).has_resource_properties(
        "AWS::S3::Bucket",
        {
            "Tags": Match.array_with(
                [{"Key": "Owner", "Value": "brian"}, {"Key": "Project", "Value": "demo"}]
            )
        },
    )


def test_suppression_needs_reason():
    with pytest.raises(ValueError):
        suppress_lambda_basic_execution(_stack(), " ")


def test_nag_has_no_errors_for_a_stack_built_from_the_constructs():
    app = App()
    stack = Stack(app, "S", env={"account": "111111111111", "region": "us-east-1"})
    key = SecureKey(stack, "Key", alias="demo")
    logs = SecureBucket(stack, "Logs", purpose="logs", versioned=False, is_log_target=True)
    SecureBucket(stack, "Data", purpose="data", encryption_key=key, access_logs_bucket=logs)
    _fn(stack)
    enable_nag(stack)
    app.synth()
    errors = Annotations.from_stack(stack).find_error(
        "*", Match.string_like_regexp("AwsSolutions-.*")
    )
    assert errors == [], [e.entry.data for e in errors]
