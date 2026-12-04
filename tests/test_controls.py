"""Tests for IAM least privilege, network/secret leases, and canary rollouts."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from fde_04_3.controls import evaluate_deployment_gate
from fde_04_3.schemas import (
    IamPolicyRule,
    NetworkBoundaryPolicy,
    RolloutStage,
    SecretLeaseRecord,
)


def _valid_inputs():
    iam = [
        IamPolicyRule(
            role_name="northwind-triage-role",
            action="shipments:ReadStatus",
            resource="arn:aws:s3:::northwind-manifests/prod/*",
            mutating=False,
        ),
        IamPolicyRule(
            role_name="northwind-triage-role",
            action="claims:CreateDraft",
            resource="arn:aws:sqs:us-east-1:123456789012:claim-drafts",
            mutating=True,
        ),
    ]
    network = NetworkBoundaryPolicy(
        vpc_id="vpc-northwind-prod",
        private_egress_only=True,
        allowed_private_endpoints=["vpce-secretsmanager", "vpce-rds-shipments"],
    )
    secrets = [
        SecretLeaseRecord(
            secret_name="carrier_api_token",
            secret_ref="secretsmanager://northwind/prod/carrier-token",
            lease_ttl_seconds=900,
            max_allowed_ttl_seconds=3600,
            expired=False,
            inline_value_present=False,
        )
    ]
    stages = [
        RolloutStage(
            stage_name="canary-10",
            traffic_percent=10,
            observed_error_rate=0.005,
            observed_p95_latency_ms=320.0,
        ),
        RolloutStage(
            stage_name="full-100",
            traffic_percent=100,
            observed_error_rate=0.008,
            observed_p95_latency_ms=350.0,
        ),
    ]
    return iam, network, secrets, stages


def test_approves_valid_least_privilege_network_secret_and_rollout() -> None:
    iam, network, secrets, stages = _valid_inputs()
    result = evaluate_deployment_gate(iam, network, secrets, stages)
    assert result.approved is True
    assert result.iam_ok is True
    assert result.network_and_secrets_ok is True
    assert result.rollout_ok is True
    assert result.rollback_recommended is False
    assert result.findings == []


def test_flags_mutating_wildcard_and_inline_secret() -&gt; None:
    iam, network, secrets, stages = _valid_inputs()
    iam.append(
        IamPolicyRule(
            role_name="northwind-triage-role",
            action="billing:*",
            resource="*",
            mutating=True,
        )
    )
    secrets[0] = SecretLeaseRecord(
        secret_name="carrier_api_token",
        secret_ref="env://CARRIER_TOKEN",
        lease_ttl_seconds=7200,
        max_allowed_ttl_seconds=3600,
        inline_value_present=True,
    )
    result = evaluate_deployment_gate(iam, network, secrets, stages)
    assert result.approved is False
    assert result.iam_ok is False
    assert result.network_and_secrets_ok is False


def test_recommends_rollback_when_canary_latency_exceeds_threshold() -&gt; None:
    iam, network, secrets, stages = _valid_inputs()
    stages[0] = RolloutStage(
        stage_name="canary-10",
        traffic_percent=10,
        observed_error_rate=0.01,
        observed_p95_latency_ms=1450.0,
        max_p95_latency_ms=800.0,
    )
    result = evaluate_deployment_gate(iam, network, secrets, stages)
    assert result.approved is False
    assert result.rollout_ok is False
    assert result.rollback_recommended is True


def test_rejects_boolean_traffic_percent() -&gt; None:
    with pytest.raises(ValidationError):
        RolloutStage(
            stage_name="bad",
            traffic_percent=True,  # type: ignore[arg-type]
            observed_error_rate=0.0,
            observed_p95_latency_ms=100.0,
        )
