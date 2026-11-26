"""Standard tagging."""

from __future__ import annotations

from aws_cdk import Tags
from constructs import IConstruct


def apply_standard_tags(scope: IConstruct, *, project: str, **extra: str) -> None:
    """Tag ``scope`` and everything under it with ``Project`` plus any extra tags."""
    Tags.of(scope).add("Project", project)
    for key, value in extra.items():
        Tags.of(scope).add(key, value)
