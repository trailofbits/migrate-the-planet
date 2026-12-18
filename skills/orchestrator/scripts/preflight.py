"""Check local access needed by every target before collection starts."""

import json
import os
import shlex
import shutil
import subprocess
from collections import defaultdict
from collections.abc import Mapping
from pathlib import Path

EXIT_STATUS = 4  # Distinct from argparse's 2 and collectors' permanent failure 3.


class PrerequisiteError(Exception):
    """An audit cannot start until the operator fixes local access."""


def token_command(name: str, environment: Mapping[str, str]) -> str:
    if Path(environment.get("SHELL", "")).name == "fish":
        return f"read --silent --export --prompt-str '{name}: ' {name}"
    return f"export {name}='<token>'"


def listing(command: list[str]) -> str | None:
    """Read local CLI configuration without passing diagnostics or credentials to the report."""
    try:
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout if result.returncode == 0 else None


def issue(targets: list[dict], problem: str, *commands: str) -> str:
    names = ", ".join(target["id"] for target in targets)
    lines = [f"- {names}: {problem}"]
    lines.extend(
        f"  {'Run' if index == 0 else 'Or'}: {command}" for index, command in enumerate(commands)
    )
    return "\n".join(lines)


def selected_aws_profiles(
    targets: list[dict], environment: Mapping[str, str]
) -> dict[str, list[dict]]:
    profiles: dict[str, list[dict]] = defaultdict(list)
    for target in targets:
        profile = target["capture"].get("profile") or environment.get("AWS_PROFILE")
        if profile:
            profiles[profile].append(target)
    return profiles


def aws_issues(targets: list[dict], environment: Mapping[str, str]) -> list[str]:
    if not targets:
        return []
    if shutil.which("aws") is None:
        return [
            issue(
                targets,
                "AWS CLI is not installed. Install AWS CLI v2 before live EC2 capture.",
                "aws configure list-profiles",
            )
        ]
    profiles = selected_aws_profiles(targets, environment)
    if not profiles:
        return []
    available = listing(["aws", "configure", "list-profiles"])
    if available is None:
        return [
            issue(targets, "AWS CLI profiles could not be checked.", "aws configure list-profiles")
        ]
    configured = set(available.splitlines())
    problems = []
    for profile, selected in profiles.items():
        if profile in configured:
            continue
        quoted = shlex.quote(profile)
        problems.append(
            issue(
                selected,
                f"AWS CLI profile {profile!r} is not configured.",
                f"aws configure sso --profile {quoted}  # IAM Identity Center",
                f"aws configure --profile {quoted}  # access keys",
            )
        )
    return problems


def gcloud_issues(targets: list[dict]) -> list[str]:
    if not targets:
        return []
    if shutil.which("gcloud") is None:
        return [issue(targets, "Google Cloud CLI is not installed.", "gcloud auth login")]
    raw = listing(["gcloud", "auth", "list", "--format=json"])
    try:
        accounts = json.loads(raw) if raw is not None else None
    except ValueError:
        accounts = None
    if not isinstance(accounts, list):
        return [issue(targets, "gcloud accounts could not be checked.", "gcloud auth list")]
    available = {row.get("account") for row in accounts if isinstance(row, dict)}
    active = any(row.get("status") == "ACTIVE" for row in accounts if isinstance(row, dict))
    problems = []
    for target in targets:
        account = target["capture"].get("account")
        if account and account not in available:
            problems.append(
                issue(
                    [target],
                    f"gcloud account {account!r} is not signed in.",
                    f"gcloud auth login {shlex.quote(account)}",
                )
            )
        elif not account and not active:
            problems.append(
                issue([target], "No active gcloud account is selected.", "gcloud auth login")
            )
    return problems


def check(targets: list[dict], environment: Mapping[str, str] | None = None) -> None:
    """Report every definite local access gap before starting any collector."""
    environment = os.environ if environment is None else environment
    problems = []
    github = [
        target
        for target in targets
        if target["kind"] == "github-organization"
        and target.get("membershipScope", "public") == "token-visible"
    ]
    if github and not environment.get("GH_TOKEN", "").strip():
        problems.append(
            issue(
                github,
                "GH_TOKEN is required for token-visible members.",
                token_command("GH_TOKEN", environment),
            )
        )
    digitalocean = [
        target
        for target in targets
        if target["kind"] == "digitalocean-ssh-inventory" and "capture" in target
    ]
    token = environment.get("DIGITALOCEAN_TOKEN", "").strip()
    if digitalocean and (not token or any(not "!" <= char <= "~" for char in token)):
        problems.append(
            issue(
                digitalocean,
                "DIGITALOCEAN_TOKEN is missing or malformed for live capture.",
                token_command("DIGITALOCEAN_TOKEN", environment),
            )
        )
    problems.extend(
        aws_issues(
            [
                target
                for target in targets
                if target["kind"] == "aws-ssh-inventory" and "capture" in target
            ],
            environment,
        )
    )
    problems.extend(
        gcloud_issues(
            [
                target
                for target in targets
                if target["kind"] == "gcp-os-login-profile" and "capture" in target
            ]
        )
    )
    if problems:
        raise PrerequisiteError(
            "Required setup is missing; no targets were collected.\n"
            + "\n".join(problems)
            + "\nRun the setup commands in the shell that launches mtp, then start the audit again."
        )
