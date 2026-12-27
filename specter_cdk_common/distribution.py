"""CloudFront distribution with TLS, HTTPS-only viewers and logging defaults."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from aws_cdk import (
    aws_certificatemanager as acm,
    aws_cloudfront as cloudfront,
    aws_cloudfront_origins as origins,
    aws_s3 as s3,
)
from cdk_nag import NagPackSuppression, NagSuppressions
from constructs import Construct


def secure_s3_behavior(bucket: s3.IBucket, **overrides: object) -> cloudfront.BehaviorOptions:
    """Behavior that serves ``bucket`` through origin access control (no public bucket).

    Defaults: redirect HTTP to HTTPS, compress, CACHING_OPTIMIZED and the managed
    SECURITY_HEADERS response policy. Keyword overrides replace any default.
    """
    opts: dict[str, object] = {
        "origin": origins.S3BucketOrigin.with_origin_access_control(bucket),
        "viewer_protocol_policy": cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
        "compress": True,
        "cache_policy": cloudfront.CachePolicy.CACHING_OPTIMIZED,
        "response_headers_policy": cloudfront.ResponseHeadersPolicy.SECURITY_HEADERS,
    }
    opts.update(overrides)
    return cloudfront.BehaviorOptions(**opts)


def _require_https(name: str, behavior: cloudfront.BehaviorOptions) -> None:
    policy = behavior.viewer_protocol_policy
    if policy is None or policy == cloudfront.ViewerProtocolPolicy.ALLOW_ALL:
        raise ValueError(
            f"{name}: set viewer_protocol_policy to REDIRECT_TO_HTTPS or HTTPS_ONLY "
            "(CloudFront's default allows plain HTTP)"
        )


class SecureDistribution(cloudfront.Distribution):
    """``cloudfront.Distribution`` that refuses plain-HTTP viewers and sets sane defaults.

    Defaults: TLS 1.3 only (2025 policy) when a custom ``certificate`` is attached, HTTP/2 and
    HTTP/3, IPv6, price class 100 and ``index.html`` as the root object. Passing
    ``log_bucket`` turns on standard logging under ``log_file_prefix``.

    Every behavior must set ``viewer_protocol_policy`` explicitly. Build one for an S3
    origin with :func:`secure_s3_behavior`.

    cdk-nag findings that follow from your choices are suppressed with a reason:
    CFR1 (no geo restriction) unless ``geo_restriction`` is passed, CFR2 (no WAF) unless
    ``web_acl_id`` is passed, CFR3 (no logging) unless ``log_bucket`` is passed, and CFR4
    (default certificate) unless a ``certificate`` is passed.
    """

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        default_behavior: cloudfront.BehaviorOptions,
        additional_behaviors: Mapping[str, cloudfront.BehaviorOptions] | None = None,
        certificate: acm.ICertificate | None = None,
        domain_names: Sequence[str] | None = None,
        log_bucket: s3.IBucket | None = None,
        log_file_prefix: str = "cloudfront/",
        default_root_object: str | None = "index.html",
        price_class: cloudfront.PriceClass = cloudfront.PriceClass.PRICE_CLASS_100,
        http_version: cloudfront.HttpVersion = cloudfront.HttpVersion.HTTP2_AND_3,
        web_acl_id: str | None = None,
        geo_restriction: cloudfront.GeoRestriction | None = None,
        **kwargs: object,
    ) -> None:
        if domain_names and certificate is None:
            raise ValueError("domain_names requires a certificate")
        if "enable_logging" in kwargs:
            raise ValueError("pass log_bucket to enable logging; do not pass enable_logging")
        if "minimum_protocol_version" in kwargs and certificate is None:
            raise ValueError("minimum_protocol_version only applies with a custom certificate")

        _require_https("default_behavior", default_behavior)
        for path, behavior in (additional_behaviors or {}).items():
            _require_https(f"additional_behaviors[{path!r}]", behavior)

        if certificate is not None:
            kwargs.setdefault(
                "minimum_protocol_version", cloudfront.SecurityPolicyProtocol.TLS_V1_3_2025
            )
        if log_bucket is not None:
            kwargs["enable_logging"] = True
            kwargs["log_bucket"] = log_bucket
            kwargs["log_file_prefix"] = log_file_prefix

        super().__init__(
            scope,
            construct_id,
            default_behavior=default_behavior,
            additional_behaviors=dict(additional_behaviors) if additional_behaviors else None,
            certificate=certificate,
            domain_names=list(domain_names) if domain_names else None,
            default_root_object=default_root_object,
            price_class=price_class,
            http_version=http_version,
            enable_ipv6=kwargs.pop("enable_ipv6", True),
            web_acl_id=web_acl_id,
            geo_restriction=geo_restriction,
            **kwargs,
        )

        suppressions: list[NagPackSuppression] = []
        if geo_restriction is None:
            suppressions.append(
                NagPackSuppression(
                    id="AwsSolutions-CFR1",
                    reason="Content is served globally; no geo restriction is intended",
                )
            )
        if web_acl_id is None:
            suppressions.append(
                NagPackSuppression(
                    id="AwsSolutions-CFR2",
                    reason="No WAF is attached; pass web_acl_id when the content warrants one",
                )
            )
        if log_bucket is None:
            suppressions.append(
                NagPackSuppression(
                    id="AwsSolutions-CFR3",
                    reason="Access logging is off; pass log_bucket to enable it",
                )
            )
        if certificate is None:
            suppressions.append(
                NagPackSuppression(
                    id="AwsSolutions-CFR4",
                    reason="Uses the default *.cloudfront.net certificate, whose TLS policy is fixed",
                )
            )
        if suppressions:
            NagSuppressions.add_resource_suppressions(self, suppressions, apply_to_children=True)
