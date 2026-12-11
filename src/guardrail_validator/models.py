"""Shared result types for guardrail checks."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum


class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"


@dataclass
class Finding:
    """One problem found by a check, e.g. a user without MFA."""

    resource: str
    detail: str


@dataclass
class CheckResult:
    check: str
    account: str
    status: Status
    findings: list[Finding] = field(default_factory=list)
    message: str = ""

    def to_dict(self) -> dict:
        data = asdict(self)
        data["status"] = self.status.value
        return data
