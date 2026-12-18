"""Capture cloud exports and publish a validated offline replay manifest."""

import json
import re
import subprocess
import tempfile
from functools import partial
from pathlib import Path

import digitalocean_live
import progress
from provider_exports import AWS
from sources import SKILL, read, read_export, validate

PROFILE = "gcp-os-login-profile"
MANIFEST_SCHEMA = SKILL.parent / "orchestrator/schemas/manifest.json"


AWS_CLI_HINTS = (
    (
        rb"the config profile \([^\r\n]*\) could not be found",
        "The selected AWS CLI profile could not be found. Run aws configure list-profiles in "
        "the shell that launches mtp. For custom files, check AWS_CONFIG_FILE and "
        "AWS_SHARED_CREDENTIALS_FILE.",
    ),
    (
        rb"the sso session associated with this profile has expired|"
        rb"error loading sso token|error when retrieving token from sso:",
        "AWS IAM Identity Center could not load a valid SSO session. Run aws sso login "
        "--profile PROFILE in the same environment as mtp.",
    ),
    (
        rb"unable to locate credentials",
        "The AWS CLI found no credentials. Sign in or configure a profile in the shell "
        "that launches mtp, then select that profile for capture.",
    ),
    (
        rb"\((?:expiredtoken(?:exception)?|invalidclienttokenid|unrecognizedclientexception|"
        rb"authfailure)\) when calling",
        "AWS rejected the selected credentials as expired or invalid. Refresh the credentials "
        "and verify the profile with aws sts get-caller-identity.",
    ),
    (
        rb"\((?:unauthorizedoperation|accessdenied(?:exception)?)\) when calling the "
        rb"describekeypairs operation",
        "AWS denied ec2:DescribeKeyPairs. Verify the account and role and check that the "
        "role is allowed to list EC2 key pairs in this region.",
    ),
    (
        rb"\((?:unauthorizedoperation|accessdenied(?:exception)?)\) when calling the "
        rb"assumerole(?:withwebidentity)? operation",
        "AWS denied the profile's role assumption. Check the source identity's STS permission "
        "and the target role's trust policy.",
    ),
)

GCLOUD_CLI_HINTS = (
    (
        rb"you do not currently have an active account selected",
        "No active gcloud account is selected. Run gcloud auth list, then select a signed-in "
        "account for capture or sign in with gcloud auth login.",
    ),
    (
        rb"does not have any valid credentials|problem refreshing (?:your current )?auth tokens|"
        rb"\bunauthenticated\b|\bhttp(?:error| error)? 401\b",
        "gcloud could not authenticate the selected account. Run gcloud auth login ACCOUNT "
        "for the account whose OS Login profile you want to capture.",
    ),
    (
        rb"project property must be set to a valid project id|"
        rb"\bproject [^\r\n]+ (?:was )?not found",
        "gcloud could not resolve the project. Check that you entered the Google Cloud project ID.",
    ),
    (
        rb"\bservice_disabled\b|has not been used in project [^\r\n]+ before or it is disabled",
        "Google Cloud reported a disabled API. Verify the project ID and ask a project admin "
        "to check that the OS Login API is enabled.",
    ),
    (
        rb"\baccess_token_scope_insufficient\b|insufficient authentication scopes",
        "The gcloud credentials have insufficient OAuth scopes. Use credentials with an OS Login "
        "API scope such as compute.readonly.",
    ),
    (
        rb"\bpermission_denied\b|\bhttp(?:error| error)? 403\b|permission denied",
        "Google Cloud denied access. Verify the project ID and check that the selected gcloud "
        "account is the profile owner and has access to the project.",
    ),
)


def aws_cli_hint(stderr: bytes, fallback: str) -> str:
    """Classify known errors without printing AWS CLI diagnostic text."""
    message = stderr.lower()
    partial = re.search(
        rb"partial credentials found in [^\r\n]+, missing: "
        rb"(aws_access_key_id|aws_secret_access_key|aws_session_token)\b",
        message,
    )
    if partial:
        field = partial[1].decode("ascii").upper()
        return f"The AWS CLI credential source is missing {field}. Complete or refresh that source."
    return next(
        (hint for pattern, hint in AWS_CLI_HINTS if re.search(pattern, message)),
        fallback,
    )


def cli_output(command: list[str], operation: str, hint: str) -> bytes:
    try:
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=60,
        )
    except FileNotFoundError:
        raise ValueError(f"Install {command[0]} and sign in before capturing live.") from None
    except subprocess.TimeoutExpired:
        raise ValueError(f"The {operation} request timed out.") from None
    if result.returncode:
        if command[0] == "aws":
            hint = aws_cli_hint(result.stderr, hint)
        elif command[0] == "gcloud":
            message = result.stderr.lower()
            hint = next(
                (hint for pattern, hint in GCLOUD_CLI_HINTS if re.search(pattern, message)),
                hint,
            )
        raise ValueError(f"{operation} capture failed (exit {result.returncode}). {hint}")
    return result.stdout


def save_os_login_profile(settings: dict, staging: Path, snapshot: Path) -> list[str]:
    command = [
        "gcloud",
        "compute",
        "os-login",
        "describe-profile",
        f"--project={settings['project']}",
        "--format=json",
        "--quiet",
    ]
    if account := settings.get("account"):
        command.append(f"--account={account}")
    raw = cli_output(
        command,
        "gcloud OS Login profile",
        "Run gcloud compute os-login describe-profile --project=PROJECT --format=json "
        "with the same account to see the provider error.",
    )
    filename = "os-login-profile.json"
    path = staging / filename
    path.write_bytes(raw)
    read_export(path, PROFILE)
    return [str(snapshot / filename)]


def save_ec2_key_pairs(settings: dict, staging: Path, snapshot: Path) -> list[dict]:
    command = [
        "aws",
        "ec2",
        "describe-key-pairs",
        f"--region={settings['region']}",
        "--include-public-key",
        "--output=json",
        "--no-cli-pager",
        "--no-cli-auto-prompt",
    ]
    if profile := settings.get("profile"):
        command.append(f"--profile={profile}")
    raw = cli_output(
        command,
        "AWS EC2 key pair",
        "Check the AWS CLI credentials, region, and ec2:DescribeKeyPairs permission.",
    )
    filename = "ec2-key-pairs.json"
    path = staging / filename
    path.write_bytes(raw)
    read_export(path, AWS)
    return [{"format": AWS, "scope": settings["scope"], "path": str(snapshot / filename)}]


def capture(target: dict, target_schema: dict) -> dict:
    """Publish a complete snapshot and return its offline collection target."""
    settings = target["capture"]
    if target["kind"] == PROFILE:
        save = partial(save_os_login_profile, settings)
        label = "Google Cloud OS Login profile"
    elif target["kind"] == "aws-ssh-inventory":
        save = partial(save_ec2_key_pairs, settings)
        label = "AWS EC2 key pairs"
    else:
        save = partial(digitalocean_live.save_exports, settings["scope"], digitalocean_live.token())
        label = "DigitalOcean SSH keys"

    base = Path(settings["directory"]).resolve()
    base.mkdir(parents=True, exist_ok=True)
    progress.stage(f"Capture {label} for {target['name']}", target=target["id"])

    with tempfile.TemporaryDirectory(dir=base, prefix=".pending-") as temporary_path:
        temporary = Path(temporary_path)
        staging = temporary / "snapshot"
        staging.mkdir(mode=0o700)
        snapshot = base / temporary.name.replace(".pending-", "capture-", 1)
        replay = {field: target[field] for field in ("id", "kind", "name")}
        replay["exports"] = save(staging, snapshot)
        manifest = {"targets": [replay]}
        validate(replay, target_schema, "Cloud SSH replay target")
        validate(manifest, read(MANIFEST_SCHEMA), "Cloud SSH replay manifest")
        (staging / "replay.json").write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
        )
        staging.rename(snapshot)

    progress.step(f"Saved export and replay manifest in `{snapshot}`")
    return replay
