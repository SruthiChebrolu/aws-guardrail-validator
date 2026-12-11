"""Runs the configured checks against one or more AWS accounts."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Callable

from . import checks
from .models import CheckResult, Status


@dataclass
class Config:
    accounts: list[str] = field(default_factory=list)  # empty = current credentials only
    role_name: str = "GuardrailAuditRole"
    region: str = "us-east-1"
    required_tags: list[str] = field(default_factory=lambda: ["Owner", "CostCenter", "Environment"])
    required_scps: list[str] = field(default_factory=list)
    max_key_age_days: int = 90
    security_hub_severities: list[str] = field(default_factory=lambda: ["CRITICAL", "HIGH"])

    @classmethod
    def from_file(cls, path: str) -> "Config":
        with open(path, encoding="utf-8") as fh:
            return cls(**json.load(fh))


# A client factory returns a boto3-style client for (service, account).
ClientFactory = Callable[[str, str], object]


def run_account(account: str, cfg: Config, client: ClientFactory) -> list[CheckResult]:
    """Run every check for one account. A failing API call becomes an ERROR result
    instead of stopping the whole run."""
    plan = [
        ("iam_mfa", lambda: checks.check_iam_mfa(client("iam", account), account)),
        ("access_key_age", lambda: checks.check_access_key_age(
            client("iam", account), account, cfg.max_key_age_days)),
        ("required_tags", lambda: checks.check_required_tags(
            client("resourcegroupstaggingapi", account), account, cfg.required_tags)),
        ("security_hub", lambda: checks.check_security_hub(
            client("securityhub", account), account, cfg.security_hub_severities)),
    ]
    if cfg.required_scps:
        plan.append(("scps_attached", lambda: checks.check_scps_attached(
            client("organizations", account), account, cfg.required_scps)))

    results = []
    for name, run in plan:
        try:
            results.append(run())
        except Exception as exc:  # noqa: BLE001 - report and keep going
            results.append(CheckResult(name, account, Status.ERROR, message=str(exc)))
    return results


def run_all(cfg: Config, client: ClientFactory, current_account: str) -> list[CheckResult]:
    accounts = cfg.accounts or [current_account]
    results: list[CheckResult] = []
    for account in accounts:
        results.extend(run_account(account, cfg, client))
    return results


def summarize(results: list[CheckResult]) -> dict:
    counts = {s.value: 0 for s in Status}
    for r in results:
        counts[r.status.value] += 1
    return {"total": len(results), **counts}
