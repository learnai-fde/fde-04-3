"""Tests for IAM least privilege, network allow-lists, secret leases, and canary rollouts."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from fde_04_3.controls import (
    evaluate_deployment_gate,
    evaluate_iam_policy,
    evaluate_network_and_secrets,
    evaluate_rollout_stages,
)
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
            resource="arn:aws:s3:::northwind-manifests/prod/object-1",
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
        requested_private_endpoints=["vpce-secretsmanager", "vpce-rds-shipments"],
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


def test_approves_valid_deployment() -> None:
    iam, network, secrets, stages = _valid_inputs()
    result = evaluate_deployment_gate(iam, network, secrets, stages)
    assert result.approved is True
    assert result.iam_ok is True
    assert result.network_and_secrets_ok is True
    assert result.rollout_ok is True
    assert result.rollback_recommended is False
    assert result.findings == []


def test_rejects_wildcard_read_only_permission() -> None:
    rule = IamPolicyRule(
        role_name="reader",
        action="*",
        resource="arn:example:resource",
        mutating=False,
    )
    ok, findings = evaluate_iam_policy([rule])
    assert ok is False
    assert "wildcard" in findings[0]


def test_rejects_wildcard_mutating_permission() -> None:
    rule = IamPolicyRule(
        role_name="writer",
        action="records:Update",
        resource="*",
        mutating=True,
    )
    ok, findings = evaluate_iam_policy([rule])
    assert ok is False
    assert findings


def test_rejects_requested_endpoint_outside_allow_list() -> None:
    _, network, secrets, _ = _valid_inputs()
    network = network.model_copy(
        update={"requested_private_endpoints": ["vpce-unapproved-public-proxy"]}
    )
    ok, findings = evaluate_network_and_secrets(network, secrets)
    assert ok is False
    assert any("not in the allowed" in item for item in findings)


def test_rejects_public_egress() -> None:
    _, network, secrets, _ = _valid_inputs()
    network = network.model_copy(update={"private_egress_only": False})
    ok, findings = evaluate_network_and_secrets(network, secrets)
    assert ok is False
    assert any("private_egress_only" in item for item in findings)


def test_rejects_empty_secret_list() -> None:
    _, network, _, _ = _valid_inputs()
    ok, findings = evaluate_network_and_secrets(network, [])
    assert ok is False
    assert any("At least one" in item for item in findings)


def test_rejects_expired_secret_and_excessive_ttl() -> None:
    _, network, secrets, _ = _valid_inputs()
    secrets[0] = secrets[0].model_copy(
        update={"expired": True, "lease_ttl_seconds": 7200}
    )
    ok, findings = evaluate_network_and_secrets(network, secrets)
    assert ok is False
    assert any("expired" in item for item in findings)
    assert any("exceeds max allowed" in item for item in findings)


def test_rejects_inline_secret_value() -> None:
    _, network, secrets, _ = _valid_inputs()
    secrets[0] = secrets[0].model_copy(update={"inline_value_present": True})
    ok, findings = evaluate_network_and_secrets(network, secrets)
    assert ok is False
    assert any("inline value" in item for item in findings)


def test_rejects_unmanaged_secret_reference() -> None:
    with pytest.raises(ValidationError):
        SecretLeaseRecord(
            secret_name="token",
            secret_ref="env://TOKEN",
            lease_ttl_seconds=300,
        )


def test_rejects_secret_reference_with_whitespace_or_query() -> None:
    for secret_ref in ("vault://northwind/secret name", "vault://northwind/token?version=latest"):
        with pytest.raises(ValidationError):
            SecretLeaseRecord(
                secret_name="token",
                secret_ref=secret_ref,
                lease_ttl_seconds=300,
            )


def test_rejects_error_rates_above_one() -> None:
    with pytest.raises(ValidationError):
        RolloutStage(
            stage_name="bad-rate",
            traffic_percent=10,
            observed_error_rate=1.1,
            observed_p95_latency_ms=100.0,
        )


def test_rejects_secret_max_ttl_above_one_day() -> None:
    with pytest.raises(ValidationError):
        SecretLeaseRecord(
            secret_name="token",
            secret_ref="vault://northwind/token",
            lease_ttl_seconds=300,
            max_allowed_ttl_seconds=86401,
        )


def test_rejects_single_stage_full_traffic_rollout() -> None:
    _, rollback, findings = evaluate_rollout_stages([
        RolloutStage(
            stage_name="all-at-once",
            traffic_percent=100,
            observed_error_rate=0.0,
            observed_p95_latency_ms=100.0,
        )
    ])
    assert rollback is False
    assert any("at least two stages" in item for item in findings)


def test_rejects_non_monotonic_or_incomplete_rollout() -> None:
    _, rollback, findings = evaluate_rollout_stages([
        RolloutStage(
            stage_name="stage-50",
            traffic_percent=50,
            observed_error_rate=0.0,
            observed_p95_latency_ms=100.0,
        ),
        RolloutStage(
            stage_name="stage-40",
            traffic_percent=40,
            observed_error_rate=0.0,
            observed_p95_latency_ms=100.0,
        ),
    ])
    assert rollback is False
    assert any("not strictly greater" in item for item in findings)
    assert any("must reach 100%" in item for item in findings)


def test_rejects_duplicate_stage_names() -> None:
    _, rollback, findings = evaluate_rollout_stages([
        RolloutStage(
            stage_name="canary",
            traffic_percent=10,
            observed_error_rate=0.0,
            observed_p95_latency_ms=100.0,
        ),
        RolloutStage(
            stage_name="canary",
            traffic_percent=100,
            observed_error_rate=0.0,
            observed_p95_latency_ms=100.0,
        ),
    ])
    assert rollback is False
    assert any("Duplicate rollout stage name" in item for item in findings)


def test_recommends_rollback_when_canary_error_rate_exceeds_threshold() -> None:
    _, rollback, findings = evaluate_rollout_stages([
        RolloutStage(
            stage_name="canary-10",
            traffic_percent=10,
            observed_error_rate=0.05,
            observed_p95_latency_ms=300.0,
        ),
        RolloutStage(
            stage_name="full-100",
            traffic_percent=100,
            observed_error_rate=0.01,
            observed_p95_latency_ms=350.0,
        ),
    ])
    assert rollback is True
    assert any("error rate" in item for item in findings)


def test_recommends_rollback_when_canary_latency_exceeds_threshold() -> None:
    _, rollback, findings = evaluate_rollout_stages([
        RolloutStage(
            stage_name="canary-10",
            traffic_percent=10,
            observed_error_rate=0.01,
            observed_p95_latency_ms=1450.0,
            max_p95_latency_ms=800.0,
        ),
        RolloutStage(
            stage_name="full-100",
            traffic_percent=100,
            observed_error_rate=0.01,
            observed_p95_latency_ms=350.0,
        ),
    ])
    assert rollback is True
    assert any("P95 latency" in item for item in findings)


def test_rejects_boolean_traffic_percent() -> None:
    with pytest.raises(ValidationError):
        RolloutStage(
            stage_name="bad",
            traffic_percent=True,
            observed_error_rate=0.0,
            observed_p95_latency_ms=100.0,
        )
