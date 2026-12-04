"""Policy evaluations for cloud IAM, networking, secret leases, and canary rollouts."""

from __future__ import annotations

from fde_04_3.schemas import (
    DeploymentGateResult,
    IamPolicyRule,
    NetworkBoundaryPolicy,
    RolloutStage,
    SecretLeaseRecord,
)


def evaluate_iam_policy(rules: list[IamPolicyRule]) -> tuple[bool, list[str]]:
    """Verify rules follow least privilege with no wildcards on mutating permissions."""
    if not rules:
        return False, ["IAM policy must define at least one rule"]

    findings: list[str] = []
    for rule in rules:
        if rule.mutating and ("*" in rule.action or "*" in rule.resource):
            findings.append(
                f"Mutating IAM rule '{rule.role_name}' uses wildcard scope "
                f"(action='{rule.action}', resource='{rule.resource}')"
            )
        elif rule.action == "*" and rule.resource == "*":
            findings.append(f"Over-broad wildcard rule on role '{rule.role_name}'")

    return len(findings) == 0, findings


def evaluate_network_and_secrets(
    network: NetworkBoundaryPolicy,
    secrets: list[SecretLeaseRecord],
) -> tuple[bool, list[str]]:
    """Validate private network egress and short-lived secret lease hygiene."""
    findings: list[str] = []

    if not network.private_egress_only:
        findings.append(
            f"VPC '{network.vpc_id}' does not enforce private_egress_only"
        )

    for secret in secrets:
        if secret.inline_value_present:
            findings.append(
                f"Secret '{secret.secret_name}' has an inline value instead of a managed reference"
            )
        if secret.expired:
            findings.append(f"Secret lease for '{secret.secret_name}' is expired")
        if secret.lease_ttl_seconds > secret.max_allowed_ttl_seconds:
            findings.append(
                f"Secret '{secret.secret_name}' TTL ({secret.lease_ttl_seconds}s) exceeds "
                f"max allowed ({secret.max_allowed_ttl_seconds}s)"
            )

    return len(findings) == 0, findings


def evaluate_rollout_stages(stages: list[RolloutStage]) -> tuple[bool, bool, list[str]]:
    """Evaluate staged canary progression and error/latency rollback thresholds."""
    if not stages:
        return False, True, ["Rollout plan must define at least one stage"]

    findings: list[str] = []
    rollback_needed = False
    prev_pct = 0

    for stage in stages:
        if stage.traffic_percent <= prev_pct:
            findings.append(
                f"Stage '{stage.stage_name}' traffic ({stage.traffic_percent}%) is not "
                f"strictly greater than previous stage ({prev_pct}%)"
            )
        prev_pct = stage.traffic_percent

        if stage.observed_error_rate > stage.max_error_rate:
            rollback_needed = True
            findings.append(
                f"Stage '{stage.stage_name}' error rate ({stage.observed_error_rate}) "
                f"exceeded max ({stage.max_error_rate}); trigger rollback"
            )
        if stage.observed_p95_latency_ms > stage.max_p95_latency_ms:
            rollback_needed = True
            findings.append(
                f"Stage '{stage.stage_name}' P95 latency ({stage.observed_p95_latency_ms}ms) "
                f"exceeded max ({stage.max_p95_latency_ms}ms); trigger rollback"
            )

    if stages[-1].traffic_percent != 100:
        findings.append(
            f"Final rollout stage '{stages[-1].stage_name}' must reach 100% traffic "
            f"(got {stages[-1].traffic_percent}%)"
        )

    rollout_ok = len(findings) == 0 and not rollback_needed
    return rollout_ok, rollback_needed, findings


def evaluate_deployment_gate(
    iam_rules: list[IamPolicyRule],
    network: NetworkBoundaryPolicy,
    secrets: list[SecretLeaseRecord],
    rollout_stages: list[RolloutStage],
) -> DeploymentGateResult:
    """Evaluate all deployment guardrails before approving a release."""
    iam_ok, iam_findings = evaluate_iam_policy(iam_rules)
    net_sec_ok, net_sec_findings = evaluate_network_and_secrets(network, secrets)
    rollout_ok, rollback_needed, rollout_findings = evaluate_rollout_stages(rollout_stages)

    all_findings = [*iam_findings, *net_sec_findings, *rollout_findings]
    approved = iam_ok and net_sec_ok and rollout_ok and not rollback_needed

    return DeploymentGateResult(
        approved=approved,
        iam_ok=iam_ok,
        network_and_secrets_ok=net_sec_ok,
        rollout_ok=rollout_ok,
        rollback_recommended=rollback_needed,
        findings=all_findings,
    )
