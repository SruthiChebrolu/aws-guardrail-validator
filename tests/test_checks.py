from datetime import datetime, timedelta, timezone

from guardrail_validator import checks
from guardrail_validator.models import Status
from guardrail_validator.runner import Config, run_account, summarize

from fakes import FakeIAM, FakeOrganizations, FakeSecurityHub, FakeTagging

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def test_mfa_flags_console_users_without_device():
    iam = FakeIAM(
        users=["alice", "bob", "ci-bot"],
        console_users=["alice", "bob"],
        mfa={"alice": [{"SerialNumber": "arn:mfa/alice"}]},
    )
    result = checks.check_iam_mfa(iam, "111111111111")
    assert result.status is Status.FAIL
    assert [f.resource for f in result.findings] == ["bob"]


def test_mfa_ignores_users_without_console_access():
    iam = FakeIAM(users=["ci-bot"], console_users=[])
    assert checks.check_iam_mfa(iam, "1").status is Status.PASS


def test_old_active_keys_fail_and_inactive_keys_are_ignored():
    keys = {"alice": [
        {"AccessKeyId": "AKIAOLD", "Status": "Active", "CreateDate": NOW - timedelta(days=120)},
        {"AccessKeyId": "AKIANEW", "Status": "Active", "CreateDate": NOW - timedelta(days=10)},
        {"AccessKeyId": "AKIADEAD", "Status": "Inactive", "CreateDate": NOW - timedelta(days=400)},
    ]}
    iam = FakeIAM(users=["alice"], keys=keys)
    result = checks.check_access_key_age(iam, "1", max_age_days=90, now=NOW)
    assert result.status is Status.FAIL
    assert [f.resource for f in result.findings] == ["alice/AKIAOLD"]


def test_required_tags_reports_missing_keys():
    tagging = FakeTagging([
        {"ResourceARN": "arn:ec2:i-good", "Tags": [{"Key": "Owner"}, {"Key": "CostCenter"}]},
        {"ResourceARN": "arn:s3:bucket-bad", "Tags": [{"Key": "Owner"}]},
        {"ResourceARN": "arn:rds:db-none"},
    ])
    result = checks.check_required_tags(tagging, "1", ["Owner", "CostCenter"])
    assert result.status is Status.FAIL
    assert {f.resource: f.detail for f in result.findings} == {
        "arn:s3:bucket-bad": "missing tags: CostCenter",
        "arn:rds:db-none": "missing tags: CostCenter, Owner",
    }


def test_required_tags_passes_resource_type_filter():
    tagging = FakeTagging([])
    checks.check_required_tags(tagging, "1", ["Owner"], resource_types=["ec2:instance"])
    assert tagging.paginator.kwargs == {"ResourceTypeFilters": ["ec2:instance"]}


def test_scps_missing_and_unattached():
    org = FakeOrganizations(
        policies=[{"Name": "DenyRootUser", "Id": "p-1"}, {"Name": "RequireTags", "Id": "p-2"}],
        targets={"p-1": [{"TargetId": "ou-prod"}]},
    )
    result = checks.check_scps_attached(org, "1", ["DenyRootUser", "RequireTags", "DenyLeaveOrg"])
    details = {f.resource: f.detail for f in result.findings}
    assert result.status is Status.FAIL
    assert details["DenyLeaveOrg"] == "required SCP does not exist"
    assert details["RequireTags"].startswith("SCP exists but is not attached")
    assert "DenyRootUser" not in details


def test_security_hub_builds_filters_and_reports_findings():
    hub = FakeSecurityHub([{
        "Id": "f-1", "Title": "S3 bucket is public",
        "Severity": {"Label": "CRITICAL"}, "Resources": [{"Id": "arn:s3:public"}],
    }])
    result = checks.check_security_hub(hub, "1", severities=["CRITICAL"])
    assert result.status is Status.FAIL
    assert result.findings[0].detail == "CRITICAL: S3 bucket is public"
    filters = hub.paginator.kwargs["Filters"]
    assert filters["SeverityLabel"] == [{"Value": "CRITICAL", "Comparison": "EQUALS"}]
    assert filters["RecordState"] == [{"Value": "ACTIVE", "Comparison": "EQUALS"}]


def test_runner_turns_api_errors_into_error_results():
    class Broken:
        def get_paginator(self, name):
            raise RuntimeError("AccessDenied")

    clients = {
        "iam": FakeIAM(users=[]),
        "resourcegroupstaggingapi": Broken(),
        "securityhub": FakeSecurityHub([]),
    }
    results = run_account("1", Config(), lambda service, account: clients[service])
    by_check = {r.check: r for r in results}
    assert by_check["required_tags"].status is Status.ERROR
    assert "AccessDenied" in by_check["required_tags"].message
    assert by_check["iam_mfa"].status is Status.PASS
    assert summarize(results) == {"total": 4, "PASS": 3, "FAIL": 0, "ERROR": 1}
