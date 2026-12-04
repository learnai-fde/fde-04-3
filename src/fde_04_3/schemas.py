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
    """Private egress policy plus the endpoints this workload actually needs."""

    model_config = ConfigDict(extra="forbid", strict=True)

    vpc_id: str = Field(min_length=1)
    private_egress_only: bool = True
    allowed_private_endpoints: list[str] = Field(min_length=1)
    requested_private_endpoints: list[str] = Field(min_length=1)

    @field_validator("vpc_id")
    @classmethod
    def _validate_vpc(cls, value: str) -> str:
        return _require_non_blank(value, "vpc_id")

    @field_validator("allowed_private_endpoints", "requested_private_endpoints")
    @classmethod
    def _validate_endpoints(cls, values: list[str], info) -> list[str]:
        cleaned = [_require_non_blank(item, info.field_name) for item in values]
        if len(cleaned) != len(set(cleaned)):
            raise ValueError(f"{info.field_name} must not contain duplicates")
        return cleaned


class SecretLeaseRecord(BaseModel):
    """Managed secret reference and lease metadata; never stores raw values."""

    model_config = ConfigDict(extra="forbid", strict=True)

    secret_name: str = Field(min_length=1)
    secret_ref: str = Field(min_length=1)
    lease_ttl_seconds: int
    max_allowed_ttl_seconds: int = Field(default=3600)
    expired: bool = False
    inline_value_present: bool = False

    @field_validator("secret_name")
    @classmethod
    def _validate_secret_name(cls, value: str) -> str:
        return _require_non_blank(value, "secret_name")

    @field_validator("secret_ref")
    @classmethod
    def _validate_secret_ref(cls, value: str) -> str:
        cleaned = _require_non_blank(value, "secret_ref")
        supported_prefixes = ("secretsmanager://", "vault://")
        has_supported_path = any(
            cleaned.startswith(prefix)
            and bool(cleaned[len(prefix):].strip("/"))
            for prefix in supported_prefixes
        )
        if (
            not has_supported_path
            or any(character.isspace() for character in cleaned)
            or "?" in cleaned
            or "#" in cleaned
        ):
            raise ValueError(
                "secret_ref must be a non-blank managed reference using "
                "secretsmanager:// or vault://, without whitespace, query, or fragment"
            )
        return cleaned

    @field_validator("lease_ttl_seconds", "max_allowed_ttl_seconds")
    @classmethod
    def _validate_ttls(cls, value: int, info) -> int:
        ttl = _require_positive_int(value, info.field_name)
        if info.field_name == "max_allowed_ttl_seconds" and ttl > 86400:
            raise ValueError("max_allowed_ttl_seconds must not exceed 86400")
        return ttl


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
        numeric = _require_finite_non_negative(value, info.field_name)
        if info.field_name in {"observed_error_rate", "max_error_rate"} and numeric > 1.0:
            raise ValueError(f"{info.field_name} must be between 0.0 and 1.0")
        return numeric


class DeploymentGateResult(BaseModel):
    """Combined outcome across IAM, network/secret, and rollout checks."""

    model_config = ConfigDict(extra="forbid", strict=True)

    approved: bool
    iam_ok: bool
    network_and_secrets_ok: bool
    rollout_ok: bool
    rollback_recommended: bool
    findings: list[str] = Field(default_factory=list)
