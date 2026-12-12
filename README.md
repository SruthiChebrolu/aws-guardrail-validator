# AWS Guardrail Validator

![CI](https://github.com/SruthiChebrolu/aws-guardrail-validator/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A Python and boto3 tool that checks whether security and FinOps guardrails actually hold across a multi-account AWS organization. It is built to run before and after changes, so a pipeline can stop a release when a guardrail breaks.

## What it checks

| Check | What fails |
|---|---|
| `iam_mfa` | IAM users with console access but no MFA device |
| `access_key_age` | Active access keys older than the rotation limit (default 90 days) |
| `required_tags` | Resources missing required tag keys such as `Owner`, `CostCenter`, `Environment` |
| `scps_attached` | Required Service Control Policies that are missing or not attached to any OU or account |
| `security_hub` | Open `CRITICAL` or `HIGH` Security Hub findings (status `NEW` or `NOTIFIED`) |

A check that cannot run (for example, `AccessDenied`) is reported as `ERROR` and the run continues with the next check.

## How it works

```
config.json ──> runner ──> for each account: assume GuardrailAuditRole (STS)
                                   │
                                   ├── IAM            → MFA, access key age
                                   ├── Tagging API    → required tags
                                   ├── Organizations  → SCPs attached
                                   └── Security Hub   → open findings
                                   │
                         table + JSON report, exit code 1 on any FAIL/ERROR
```

Each check receives a boto3 client instead of creating one, so the logic is unit tested with small fakes and needs no AWS account to test.

## Quick start

```bash
pip install -e ".[dev]"

# Check the account your current credentials point to
guardrail-validator

# Check several accounts and save a JSON report
guardrail-validator --config examples/config.json --json report.json
```

Example output:

```
[PASS ] 111111111111   iam_mfa          all console users have MFA
[FAIL ] 111111111111   required_tags    2 issue(s) found
           - arn:aws:s3:::analytics-raw: missing tags: CostCenter
           - arn:aws:rds:us-east-1:111111111111:db:orders: missing tags: CostCenter, Owner
[PASS ] 111111111111   security_hub     no open CRITICAL/HIGH findings

Summary: {'total': 5, 'PASS': 4, 'FAIL': 1, 'ERROR': 0}
```

## Configuration

See [`examples/config.json`](examples/config.json). Leave `accounts` empty to check only the current account. For other accounts, the tool assumes `role_name` in each one, so that role needs read-only access to IAM, the Resource Groups Tagging API, Organizations (from the management account) and Security Hub.

## Use in CI/CD

The command exits with code `1` when any check fails or errors, so it can act as a quality gate:

```yaml
- name: Validate guardrails
  run: guardrail-validator --config guardrails.json --json guardrail-report.json
```

## Tests

```bash
pytest -v
```

## Roadmap

- AWS Config rule compliance check
- CloudTrail enabled in every region
- HTML report output

## License

MIT

## Author

Venkata Sai Sruthi Chebrolu · [Portfolio](https://sruthichebrolu.github.io) · [LinkedIn](https://www.linkedin.com/in/venkata10)
