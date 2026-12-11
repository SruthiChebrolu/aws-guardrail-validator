"""Guardrail checks.

Every check takes already-built boto3 clients, so the logic can be unit tested
with simple fakes and run against any account the caller has credentials for.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable

from .models import CheckResult, Finding, Status


def _result(check: str, account: str, findings: list[Finding], ok_msg: str) -> CheckResult:
    status = Status.FAIL if findings else Status.PASS
    message = f"{len(findings)} issue(s) found" if findings else ok_msg
    return CheckResult(check, account, status, findings, message)


def check_iam_mfa(iam, account: str) -> CheckResult:
    """Every IAM user with a console password must have an MFA device."""
    findings: list[Finding] = []
    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            name = user["UserName"]
            try:
                iam.get_login_profile(UserName=name)
            except iam.exceptions.NoSuchEntityException:
                continue  # no console access, MFA not required
            devices = iam.list_mfa_devices(UserName=name)["MFADevices"]
            if not devices:
                findings.append(Finding(name, "console user has no MFA device"))
    return _result("iam_mfa", account, findings, "all console users have MFA")


def check_access_key_age(iam, account: str, max_age_days: int = 90,
                         now: datetime | None = None) -> CheckResult:
    """Active access keys must be rotated within max_age_days."""
    now = now or datetime.now(timezone.utc)
    findings: list[Finding] = []
    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            keys = iam.list_access_keys(UserName=user["UserName"])["AccessKeyMetadata"]
            for key in keys:
                if key["Status"] != "Active":
                    continue
                age = (now - key["CreateDate"]).days
                if age > max_age_days:
                    findings.append(Finding(
                        f"{user['UserName']}/{key['AccessKeyId']}",
                        f"active key is {age} days old (limit {max_age_days})",
                    ))
    return _result("access_key_age", account, findings,
                   f"all active keys younger than {max_age_days} days")


def check_required_tags(tagging, account: str, required: Iterable[str],
                        resource_types: list[str] | None = None) -> CheckResult:
    """Every taggable resource must carry the required tag keys (FinOps)."""
    required = set(required)
    findings: list[Finding] = []
    kwargs = {"ResourceTypeFilters": resource_types} if resource_types else {}
    for page in tagging.get_paginator("get_resources").paginate(**kwargs):
        for res in page["ResourceTagMappingList"]:
            keys = {t["Key"] for t in res.get("Tags", [])}
            missing = sorted(required - keys)
            if missing:
                findings.append(Finding(res["ResourceARN"], f"missing tags: {', '.join(missing)}"))
    return _result("required_tags", account, findings, "all resources carry required tags")


def check_scps_attached(org, account: str, required_policies: Iterable[str]) -> CheckResult:
    """Required Service Control Policies must exist and be attached to at least one target."""
    required = set(required_policies)
    found: dict[str, str] = {}
    for page in org.get_paginator("list_policies").paginate(Filter="SERVICE_CONTROL_POLICY"):
        for policy in page["Policies"]:
            if policy["Name"] in required:
                found[policy["Name"]] = policy["Id"]

    findings = [Finding(name, "required SCP does not exist") for name in sorted(required - found.keys())]
    for name, policy_id in sorted(found.items()):
        targets = org.list_targets_for_policy(PolicyId=policy_id)["Targets"]
        if not targets:
            findings.append(Finding(name, "SCP exists but is not attached to any OU or account"))
    return _result("scps_attached", account, findings, "all required SCPs are attached")


def check_security_hub(securityhub, account: str,
                       severities: Iterable[str] = ("CRITICAL", "HIGH")) -> CheckResult:
    """No open Security Hub findings at the given severities."""
    filters = {
        "SeverityLabel": [{"Value": s, "Comparison": "EQUALS"} for s in severities],
        "WorkflowStatus": [{"Value": s, "Comparison": "EQUALS"} for s in ("NEW", "NOTIFIED")],
        "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
    }
    findings: list[Finding] = []
    for page in securityhub.get_paginator("get_findings").paginate(Filters=filters):
        for f in page["Findings"]:
            resource = f["Resources"][0]["Id"] if f.get("Resources") else f["Id"]
            findings.append(Finding(resource, f"{f['Severity']['Label']}: {f['Title']}"))
    return _result("security_hub", account, findings,
                   f"no open {'/'.join(severities)} findings")
