"""Local prerequisite checks never start a collector or contact a provider."""

import json
import sys

import pytest
from conftest import SCRIPTS

sys.path.insert(0, str(SCRIPTS))
import preflight  # noqa: E402


def target(kind: str, **fields: object) -> dict:
    return {"id": kind, "kind": kind, **fields}


def test_required_tokens_show_fish_commands_and_optional_tokens_do_not_block() -> None:
    targets = [
        target("github-organization", membershipScope="token-visible"),
        target("digitalocean-ssh-inventory", capture={"scope": "team", "directory": "evidence"}),
        target("gitlab-group", scope="all-visible"),
    ]
    with pytest.raises(preflight.PrerequisiteError) as caught:
        preflight.check(targets, {"SHELL": "/opt/homebrew/bin/fish"})
    message = str(caught.value)
    assert "no targets were collected" in message
    assert "read --silent --export --prompt-str 'GH_TOKEN: ' GH_TOKEN" in message
    digitalocean_command = (
        "read --silent --export --prompt-str 'DIGITALOCEAN_TOKEN: ' DIGITALOCEAN_TOKEN"
    )
    assert digitalocean_command in message
    assert "GITLAB_TOKEN" not in message


def test_replay_exports_and_public_members_need_no_credentials(monkeypatch) -> None:
    monkeypatch.setattr(preflight.shutil, "which", lambda _: None)
    targets = [
        target("github-organization", membershipScope="public"),
        target("gitlab-group", scope="all-visible"),
        target("digitalocean-ssh-inventory", exports=[{"path": "do.json"}]),
        target("aws-ssh-inventory", exports=[{"path": "aws.json"}]),
        target("gcp-os-login-profile", exports=["gcp.json"]),
    ]
    preflight.check(targets, {})


def test_missing_selected_aws_profile_shows_setup_commands(monkeypatch) -> None:
    monkeypatch.setattr(preflight.shutil, "which", lambda _: "/usr/local/bin/aws")
    calls = []

    def listing(command: list[str]) -> str:
        calls.append(command)
        return "default\nexisting\n"

    monkeypatch.setattr(preflight, "listing", listing)
    targets = [
        target("aws-ssh-inventory", capture={"profile": "sandbox", "region": "us-east-1"}),
        target("aws-ssh-inventory", id="second", capture={"region": "us-east-1"}),
    ]
    with pytest.raises(preflight.PrerequisiteError) as caught:
        preflight.check(targets, {"AWS_PROFILE": "existing"})
    assert calls == [["aws", "configure", "list-profiles"]]
    assert "profile 'sandbox' is not configured" in str(caught.value)
    assert "Run: aws configure sso --profile sandbox" in str(caught.value)
    assert "Or: aws configure --profile sandbox" in str(caught.value)
    assert "second" not in str(caught.value)


def test_missing_gcloud_account_and_active_account_show_login_commands(monkeypatch) -> None:
    monkeypatch.setattr(preflight.shutil, "which", lambda _: "/usr/local/bin/gcloud")
    monkeypatch.setattr(
        preflight,
        "listing",
        lambda _: json.dumps([{"account": "signed-in@example.test", "status": "INACTIVE"}]),
    )
    targets = [
        target("gcp-os-login-profile", capture={"account": "owner@example.test"}),
        target("gcp-os-login-profile", id="default-account", capture={}),
    ]
    with pytest.raises(preflight.PrerequisiteError) as caught:
        preflight.check(targets, {})
    message = str(caught.value)
    assert "gcloud auth login owner@example.test" in message
    assert "No active gcloud account" in message
    assert "Run: gcloud auth login" in message


def test_valid_local_setup_allows_collection(monkeypatch) -> None:
    monkeypatch.setattr(preflight.shutil, "which", lambda name: f"/usr/local/bin/{name}")

    def listing(command: list[str]) -> str:
        if command[0] == "aws":
            return "sandbox\n"
        return json.dumps([{"account": "owner@example.test", "status": "ACTIVE"}])

    monkeypatch.setattr(preflight, "listing", listing)
    targets = [
        target("github-organization", membershipScope="token-visible"),
        target("digitalocean-ssh-inventory", capture={}),
        target("aws-ssh-inventory", capture={"profile": "sandbox"}),
        target("gcp-os-login-profile", capture={"account": "owner@example.test"}),
    ]
    preflight.check(targets, {"GH_TOKEN": "github", "DIGITALOCEAN_TOKEN": "digitalocean"})
