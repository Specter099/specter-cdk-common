import pytest
from aws_cdk import App, Stack
from aws_cdk import aws_certificatemanager as acm
from aws_cdk import aws_cloudfront as cloudfront
from aws_cdk import aws_cloudfront_origins as origins
from aws_cdk.assertions import Annotations, Match, Template

from specter_cdk_common import (
    SecureBucket,
    SecureDistribution,
    enable_nag,
    secure_s3_behavior,
)

CERT = "arn:aws:acm:us-east-1:111111111111:certificate/00000000-0000-0000-0000-000000000000"


def _stack(app=None) -> Stack:
    return Stack(app or App(), "S", env={"account": "111111111111", "region": "us-east-1"})


def _site(stack):
    return SecureBucket(stack, "Site", purpose="site")


def test_defaults_with_certificate():
    stack = _stack()
    cert = acm.Certificate.from_certificate_arn(stack, "Cert", CERT)
    SecureDistribution(
        stack,
        "D",
        default_behavior=secure_s3_behavior(_site(stack)),
        certificate=cert,
        domain_names=["example.com"],
    )
    cfg = next(
        iter(Template.from_stack(stack).find_resources("AWS::CloudFront::Distribution").values())
    )["Properties"]["DistributionConfig"]
    assert cfg["HttpVersion"] == "http2and3"
    assert cfg["IPV6Enabled"] is True
    assert cfg["PriceClass"] == "PriceClass_100"
    assert cfg["DefaultRootObject"] == "index.html"
    assert cfg["ViewerCertificate"]["MinimumProtocolVersion"] == "TLSv1.2_2021"
    assert cfg["DefaultCacheBehavior"]["ViewerProtocolPolicy"] == "redirect-to-https"
    assert cfg["DefaultCacheBehavior"]["Compress"] is True


def test_s3_behavior_uses_origin_access_control():
    stack = _stack()
    SecureDistribution(stack, "D", default_behavior=secure_s3_behavior(_site(stack)))
    t = Template.from_stack(stack)
    t.resource_count_is("AWS::CloudFront::OriginAccessControl", 1)


def test_logging_enabled_with_log_bucket():
    stack = _stack()
    logs = SecureBucket(stack, "Logs", purpose="logs", is_log_target=True)
    SecureDistribution(
        stack, "D", default_behavior=secure_s3_behavior(_site(stack)), log_bucket=logs
    )
    cfg = next(
        iter(Template.from_stack(stack).find_resources("AWS::CloudFront::Distribution").values())
    )["Properties"]["DistributionConfig"]
    assert cfg["Logging"]["Prefix"] == "cloudfront/"


def test_rejects_allow_all_and_unset_viewer_policy():
    stack = _stack()
    bucket = _site(stack)
    for policy in (None, cloudfront.ViewerProtocolPolicy.ALLOW_ALL):
        kw = {} if policy is None else {"viewer_protocol_policy": policy}
        behavior = cloudfront.BehaviorOptions(
            origin=origins.S3BucketOrigin.with_origin_access_control(bucket), **kw
        )
        with pytest.raises(ValueError, match="viewer_protocol_policy"):
            SecureDistribution(stack, f"D{policy}", default_behavior=behavior)


def test_rejects_insecure_additional_behavior():
    stack = _stack()
    bad = cloudfront.BehaviorOptions(origin=origins.HttpOrigin("api.example.com"))
    with pytest.raises(ValueError, match="additional_behaviors"):
        SecureDistribution(
            stack,
            "D",
            default_behavior=secure_s3_behavior(_site(stack)),
            additional_behaviors={"/api/*": bad},
        )


def test_domain_names_need_certificate():
    stack = _stack()
    with pytest.raises(ValueError, match="certificate"):
        SecureDistribution(
            stack,
            "D",
            default_behavior=secure_s3_behavior(_site(stack)),
            domain_names=["example.com"],
        )


def test_nag_clean_with_and_without_options():
    app = App()
    stack = _stack(app)
    logs = SecureBucket(stack, "Logs", purpose="logs", is_log_target=True)
    cert = acm.Certificate.from_certificate_arn(stack, "Cert", CERT)
    SecureDistribution(
        stack,
        "Plain",
        default_behavior=secure_s3_behavior(SecureBucket(stack, "A", purpose="a")),
    )
    SecureDistribution(
        stack,
        "Full",
        default_behavior=secure_s3_behavior(SecureBucket(stack, "B", purpose="b")),
        certificate=cert,
        domain_names=["example.com"],
        log_bucket=logs,
        web_acl_id="arn:aws:wafv2:us-east-1:111111111111:global/webacl/x/00000000-0000-0000-0000-000000000000",
        geo_restriction=cloudfront.GeoRestriction.allowlist("US"),
    )
    enable_nag(stack)
    app.synth()
    errors = Annotations.from_stack(stack).find_error(
        "*", Match.string_like_regexp("AwsSolutions-.*")
    )
    assert errors == [], [e.entry.data[:200] for e in errors]
