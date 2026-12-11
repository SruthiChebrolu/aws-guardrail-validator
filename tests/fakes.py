"""Minimal stand-ins for boto3 clients, so checks run in tests without AWS."""


class _Paginator:
    def __init__(self, pages):
        self._pages = pages
        self.kwargs = None

    def paginate(self, **kwargs):
        self.kwargs = kwargs
        return iter(self._pages)


class NoSuchEntityException(Exception):
    pass


class _Exceptions:
    NoSuchEntityException = NoSuchEntityException


class FakeIAM:
    exceptions = _Exceptions

    def __init__(self, users, console_users=(), mfa=None, keys=None):
        self.users = users
        self.console_users = set(console_users)
        self.mfa = mfa or {}
        self.keys = keys or {}

    def get_paginator(self, name):
        assert name == "list_users"
        return _Paginator([{"Users": [{"UserName": u} for u in self.users]}])

    def get_login_profile(self, UserName):
        if UserName not in self.console_users:
            raise NoSuchEntityException(UserName)
        return {"LoginProfile": {"UserName": UserName}}

    def list_mfa_devices(self, UserName):
        return {"MFADevices": self.mfa.get(UserName, [])}

    def list_access_keys(self, UserName):
        return {"AccessKeyMetadata": self.keys.get(UserName, [])}


class FakeTagging:
    def __init__(self, resources):
        self.paginator = _Paginator([{"ResourceTagMappingList": resources}])

    def get_paginator(self, name):
        assert name == "get_resources"
        return self.paginator


class FakeOrganizations:
    def __init__(self, policies, targets):
        self.policies = policies
        self.targets = targets

    def get_paginator(self, name):
        assert name == "list_policies"
        return _Paginator([{"Policies": self.policies}])

    def list_targets_for_policy(self, PolicyId):
        return {"Targets": self.targets.get(PolicyId, [])}


class FakeSecurityHub:
    def __init__(self, findings):
        self.paginator = _Paginator([{"Findings": findings}])

    def get_paginator(self, name):
        assert name == "get_findings"
        return self.paginator
