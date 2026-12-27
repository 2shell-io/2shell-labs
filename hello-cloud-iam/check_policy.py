"""Minimal IAM policy guardrail demonstration for CI verification."""

from __future__ import annotations

import sys


def has_wildcard_admin(policy: dict) -> bool:
    """Return True if an Allow statement grants Action:* on Resource:*."""
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    for stmt in statements:
        if stmt.get("Effect") != "Allow":
            continue
        actions = stmt.get("Action", [])
        resources = stmt.get("Resource", [])
        if isinstance(actions, str):
            actions = [actions]
        if isinstance(resources, str):
            resources = [resources]
        if "*" in actions and "*" in resources:
            return True
    return False


def main() -> int:
    vulnerable_policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    }
    hardened_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject"],
                "Resource": ["arn:aws:s3:::example-artifacts-bucket/*"],
            }
        ],
    }

    assert has_wildcard_admin(vulnerable_policy) is True, "Expected wildcard admin to be flagged"
    assert has_wildcard_admin(hardened_policy) is False, "Expected least-privilege policy to pass"
    print("OK: hello-cloud-iam policy assertions passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
