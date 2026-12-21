import json
from pathlib import Path
from urllib.error import URLError

import accounts
import collect
import conftest
import pytest
from conftest import assert_valid, ecdsa, ed25519, rsa

EXAMPLES = Path(__file__).resolve().parents[3] / "docs/examples/pipeline"
GH = accounts.GITHUB_API
GL = accounts.GITLAB_API


def shape(use):
    """The parts of a use that do not depend on the exact key bytes."""
    return {**use, "evidence": [{**e, "excerpt": e["excerpt"].split()[0]} for e in use["evidence"]]}


def test_github_user_reproduces_the_example_user_fixture(http, ssh):
    http[f"{GH}/users/example-user/ssh_signing_keys"] = [[{"id": 1, "key": ecdsa()}]]
    http[f"{GH}/users/example-user/keys"] = [[{"id": 2, "key": ed25519()}]]
    findings = collect.collect(
        {"id": "example-user", "kind": "github-user", "username": "example-user"}
    )
    assert_valid(findings)
    expected = json.loads((EXAMPLES / "findings-github-user.json").read_text())
    assert findings["target"] == expected["target"]
    signing, auth = findings["uses"]
    assert shape(signing) == shape(expected["uses"][0])
    assert auth["evidence"][1] == {
        "id": "p1",
        "location": "github.com:22 server-sig-algs",
        "line": None,
        "excerpt": auth["evidence"][1]["excerpt"],
    }
    assert shape({**auth, "evidence": auth["evidence"][:1]}) == shape(expected["uses"][1])
    assert findings["gaps"] == []


def test_github_organization_with_partial_listing(http, ssh):
    http[f"{GH}/orgs/example-org/public_members"] = [
        [{"login": "example-member-b"}, {"login": "example-member-a"}],
        URLError("timed out"),
    ]
    http[f"{GH}/users/example-member-a/ssh_signing_keys"] = [[]]
    http[f"{GH}/users/example-member-a/keys"] = [[{"key": rsa(4096)}]]
    http[f"{GH}/users/example-member-b/ssh_signing_keys"] = [URLError("rate limited")]
    target = {"id": "org", "kind": "github-organization", "organization": "example-org"}
    findings = collect.collect(target)
    assert_valid(findings)
    assert findings["target"]["name"] == "example-org"
    assert findings["target"]["members"] == ["example-member-a", "example-member-b"]
    [use] = findings["uses"]
    assert use["id"] == "org-example-member-a-auth-1"
    assert use["title"] == "GitHub RSA authentication key"
    assert use["description"] == (
        "The `example-org` member `example-member-a` has registered a 4096-bit RSA key "
        "for SSH authentication."
    )
    assert use["algorithms"][0]["name"] == "RSA-4096"
    assert use["location"] == {"kind": "user", "values": ["example-member-a"]}
    reasons = [gap["reason"] for gap in findings["gaps"]]
    assert reasons[0] == "Only public members are listed."
    assert reasons[1].startswith("The member listing is incomplete")
    assert findings["gaps"][2]["location"] == "example-member-b (example-org)"


def test_token_visible_needs_a_token(http, monkeypatch):
    monkeypatch.delenv("GH_TOKEN", raising=False)
    target = {
        "id": "o",
        "kind": "github-organization",
        "organization": "o",
        "membershipScope": "token-visible",
    }
    with pytest.raises(ValueError, match="GH_TOKEN"):
        collect.collect(target)


def test_single_user_listing_failure_is_an_error(http):
    with pytest.raises(OSError):
        collect.collect({"id": "x", "kind": "github-user", "username": "missing"})


def test_gitlab_user_with_dual_purpose_key(http, ssh):
    http[f"{GL}/users/example-gitlab-user/keys"] = [
        [
            {"id": 7, "key": ed25519(), "usage_type": "auth_and_signing"},
            {"id": 8, "key": rsa(2048), "usage_type": "auth"},
        ]
    ]
    findings = collect.collect(
        {"id": "sid", "kind": "gitlab-user", "username": "example-gitlab-user"}
    )
    assert_valid(findings)
    assert [u["id"] for u in findings["uses"]] == ["sid-signing-1", "sid-auth-1", "sid-auth-2"]
    assert [u["title"] for u in findings["uses"]] == [
        "GitLab Ed25519 signing key",
        "GitLab Ed25519 authentication key",
        "GitLab RSA authentication key",
    ]
    assert findings["uses"][0]["systems"][0] == {
        "kind": "service",
        "name": "GitLab",
        "feature": "git-commit-signing",
        "version": None,
        "supports": None,
    }
    assert findings["uses"][2]["evidence"][1]["location"] == "gitlab.com:22 server-sig-algs"


def test_gitlab_group(http, ssh, monkeypatch):
    monkeypatch.delenv("GITLAB_TOKEN", raising=False)
    http[f"{GL}/groups/gitlab-examples%2Fsub/members/all"] = [
        [{"username": "bob"}, {"username": "alice"}]
    ]
    http[f"{GL}/users/alice/keys"] = [[{"key": ecdsa("nistp384"), "usage_type": "signing"}]]
    http[f"{GL}/users/bob/keys"] = [[]]
    target = {
        "id": "g",
        "kind": "gitlab-group",
        "group": "gitlab-examples/sub",
        "scope": "all-visible",
    }
    findings = collect.collect(target)
    assert_valid(findings)
    assert findings["target"]["members"] == ["alice", "bob"]
    [use] = findings["uses"]
    assert use["description"] == (
        "The `gitlab-examples/sub` member `alice` has configured a P-384 Git commit signing key."
    )
    assert use["location"]["values"] == ["alice"]
    assert "GITLAB_TOKEN" in findings["gaps"][0]["reason"]
    assert not any("ssh" in command[0] for command in ssh["commands"])


def test_invalid_targets_are_rejected():
    for target in [
        {"id": "x", "kind": "github-user"},
        {"id": "x", "kind": "github-endpoint", "endpoint": "gitlab.com:22"},
        {"id": "x", "kind": "gitlab-group", "group": "g", "membershipScope": "direct"},
        {"id": "x", "kind": "ssh-client", "hosts": []},
    ]:
        with pytest.raises(collect.ValidationError):
            collect.collect(target)


def test_gitlab_composite_registration_preserves_roles(http, ssh, monkeypatch):
    name = "ssh-mldsa44-ed25519"
    key = conftest.key_line(name, conftest.ssh_string(bytes(1344)))
    monkeypatch.setattr(conftest, "SERVER_SIGS", [name])
    http[f"{GL}/users/alice/keys"] = [[{"key": key, "usage_type": "auth_and_signing"}]]
    findings = collect.collect({"id": "gl", "kind": "gitlab-user", "username": "alice"})
    assert_valid(findings)
    signing, auth = findings["uses"]
    assert findings["gaps"] == []
    assert signing["systems"][0]["feature"] == "git-commit-signing"
    assert auth["systems"][0]["feature"] == "ssh-authentication"
    assert [item["excerpt"] for item in signing["evidence"]] == [key]
    assert [item["excerpt"] for item in auth["evidence"]] == [key, name]
    for use in (signing, auth):
        assert use["systems"][0]["supports"] is None
        assert use["algorithms"][0]["family"] == "Composite-ML-DSA"
