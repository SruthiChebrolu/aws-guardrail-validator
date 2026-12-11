"""Command line entry point: `guardrail-validator --config config.json`."""
from __future__ import annotations

import argparse
import json
import sys

from .models import Status
from .runner import Config, run_all, summarize


def make_client_factory(cfg: Config):
    """Build boto3 clients, assuming cfg.role_name in other accounts."""
    import boto3  # imported here so the checks can be tested without boto3

    base = boto3.session.Session(region_name=cfg.region)
    current = base.client("sts").get_caller_identity()["Account"]
    sessions = {current: base}

    def session_for(account: str):
        if account not in sessions:
            creds = base.client("sts").assume_role(
                RoleArn=f"arn:aws:iam::{account}:role/{cfg.role_name}",
                RoleSessionName="guardrail-validator",
            )["Credentials"]
            sessions[account] = boto3.session.Session(
                aws_access_key_id=creds["AccessKeyId"],
                aws_secret_access_key=creds["SecretAccessKey"],
                aws_session_token=creds["SessionToken"],
                region_name=cfg.region,
            )
        return sessions[account]

    return (lambda service, account: session_for(account).client(service)), current


def print_table(results) -> None:
    icons = {Status.PASS: "PASS ", Status.FAIL: "FAIL ", Status.ERROR: "ERROR"}
    for r in results:
        print(f"[{icons[r.status]}] {r.account:<14} {r.check:<16} {r.message}")
        for f in r.findings[:10]:
            print(f"           - {f.resource}: {f.detail}")
        if len(r.findings) > 10:
            print(f"           ... and {len(r.findings) - 10} more")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate AWS guardrails across accounts.")
    parser.add_argument("--config", help="JSON config file (see examples/config.json)")
    parser.add_argument("--json", dest="json_out", help="also write results to this JSON file")
    args = parser.parse_args(argv)

    cfg = Config.from_file(args.config) if args.config else Config()
    client, current = make_client_factory(cfg)
    results = run_all(cfg, client, current)

    print_table(results)
    summary = summarize(results)
    print(f"\nSummary: {summary}")
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump({"summary": summary, "results": [r.to_dict() for r in results]}, fh, indent=2)

    # Non-zero exit lets CI pipelines block a release on guardrail failures.
    return 0 if summary["FAIL"] == 0 and summary["ERROR"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
