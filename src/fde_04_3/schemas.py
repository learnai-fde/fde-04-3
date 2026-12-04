"""Strict Pydantic v2 schemas for IAM, networking, secret leases, and rollouts."""

from __future__ import annotations

import math
from pydantic import BaseModel, ConfigDict, Field, field_validator


def _require_non_blank(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must not be blank")
    return cleaned


def _require_finite_non_negative(value: float, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a finite number, not bool")
    numeric = float(value)
    if not math.isfinite(numeric) or numeric < 0.0:
        raise ValueError(f"{field_name} must be a non-negative finite number")
    return numeric


def _require_positive_int(value: int, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer, not bool")
    if value < 1:
        raise ValueError(f"{field_name} must be at least 1")
    return value


class IamPolicyRule(BaseModel):
    """Single permission rule attached to a service identity."""

    model_config = ConfigDict(extra="forbid", strict=True)

    role_name: str = Field(min_length=1)
    action: str = Field(min_length=1)
    resource: str = Field(min_length=1)
    mutating: bool = False

    @field_validator("role_name", "action", "resource")
    @classmethod
    def _validate_text(cls, value: str, info) -> str:
        return _require_non_blank(value, info.field_name)


class NetworkBoundaryPolicy(BaseModel):
    """Network egress and private connectivity requirements."""

    model_config = ConfigDict(extra="forbid", strict=True)

    vpc_id: str = Field(min_length=1)
    private_egress_only: bool = True
    allowed_private_endpoints: list[str] = Field(min_length=1)

    @field_validator("vpc_id")
    @classmethod
    def _validate_vpc(cls, value: str) -> str:
        return _require_non_blank(value, "vpc_id")

    @field_validator("allowed_private_endpoints")
    @classmethod
    def _validate_endpoints(cls, values: list[str]) -> list[str]:
        return [_require_non_blank(item, "allowed_private_endpoints") for item in values]


class SecretLeaseRecord(BaseModel):
    """Secret reference and lease metadata (never stores raw secret values)."""

    model_config = ConfigDict(extra="forbid", strict=True)

    secret_name: str = Field(min_length=1)
    secret_ref: str = Field(min_length=1)
    lease_ttl_seconds: int
    max_allowed_ttl_seconds: int = Field(default=3600)
    expired: bool = False
    inline_value_present: bool = False

    @field_validator("secret_name", "secret_ref")
    @classmethod
    def _validate_secret_strings(cls, value: str, info) -> str:
        return _require_non_blank(value, info.field_name)

    @field_validator("lease_ttl_seconds", "max_allowed_ttl_seconds")
    @classmethod
    def _validate_ttls(cls, value: int, info) -> int:
        return _require_positive_int(value, info.field_name)


class RolloutStage(BaseModel):
    """Single traffic stage and observed telemetry for a canary rollout."""

    model_config = ConfigDict(extra="forbid", strict=True)

    stage_name: str = Field(min_length=1)
    traffic_percent: int
    observed_error_rate: float
    observed_p95_latency_ms: float
    max_error_rate: float = Field(default=0.02)
    max_p95_latency_ms: float = Field(default=800.0)

    @field_validator("stage_name")
    @classmethod
    def _validate_stage_name(cls, value: str) -> str:
        return _require_non_blank(value, "stage_name")

    @field_validator("traffic_percent")
    @classmethod
    def _validate_traffic_percent(cls, value: int) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("traffic_percent must be an integer, not bool")
        if value < 1 or value > 100:
            raise ValueError("traffic_percent must be between 1 and 100")
        return value

    @field_validator(
        "observed_error_rate",
        "observed_p95_latency_ms",
        "max_error_rate",
        "max_p95_latency_ms",
    )
    @classmethod
    def _validate_metrics(cls, value: float, info) -> float:
        return _require_finite_non_negative(value, info.field_name)


class DeploymentGateResult(BaseModel):
    """Combined outcome across IAM, network/secret, and rollout checks."""

    model_config = ConfigDict(extra="forbid", strict=True)

    approved: bool
    iam_ok: bool
    network_and_secrets_ok: bool
    rollout_ok: bool
    rollback_recommended: bool
    findings: list[str] = Field(default_factory=list)
