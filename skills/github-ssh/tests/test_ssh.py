import base64
import hashlib
import json

import collect
import conftest
import pytest
from conftest import assert_valid


def test_endpoint_target(http, ssh):
    findings = collect.collect({"id": "gh", "kind": "github-endpoint", "endpoint": "github.com:22"})
    assert_valid(findings)
    assert findings["target"]["name"] == "github.com:22"
    kex, *host_keys = findings["uses"]
    assert kex["title"] == "github.com:22 key exchange"
    assert [a["name"] for a in kex["algorithms"]] == [
        "mlkem768x25519-sha256",
        "sntrup761x25519-sha512",
        "curve25519-sha256",
        "ecdh-sha2-nistp256",
    ]
    assert kex["description"] == (
        "The SSH endpoint `github.com:22` offers the key exchange methods `mlkem768x25519-sha256`, "
        "`sntrup761x25519-sha512`, `curve25519-sha256`, `ecdh-sha2-nistp256`."
    )
    assert kex["systems"][0]["supports"]["evidence"] == [kex["evidence"][0]["id"]]
    assert kex["evidence"][0]["excerpt"] == ",".join(conftest.SERVER_KEX)
    assert [u["title"] for u in host_keys] == ["github.com:22 host key signature"] * 3
    assert [u["algorithms"][0] for u in host_keys][2] == {
        "name": "RSA-3072",
        "identifier": "rsa-sha2-512",
        "family": "RSASSA-PKCS1",
        "primitive": "signature",
        "operation": "sign",
        "parameters": {"hash": "SHA-512", "keyBits": 3072},
        "condition": None,
    }
    assert host_keys[2]["description"] == (
        "The SSH endpoint `github.com:22` signs the key exchange with its 3072-bit RSA host key "
        "using `rsa-sha2-512`."
    )
    assert host_keys[0]["systems"][0]["supports"]["algorithms"] == [
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "rsa-sha2-512",
    ]
    assert findings["gaps"] == [
        {
            "location": "github.com:22",
            "reason": "Host key ssh-dss not confirmed: no published host key for this offer.",
        }
    ]


def test_gitlab_endpoint_uses_bundled_host_keys(ssh):
    findings = collect.collect({"id": "gl", "kind": "gitlab-endpoint", "endpoint": "gitlab.com:22"})
    assert_valid(findings)
    assert findings["uses"][1]["evidence"][2]["location"].startswith("https://docs.gitlab.com/")
    assert findings["uses"][0]["systems"][0]["name"] == "GitLab"


def test_client_with_observed_supports(http, ssh, tmp_path):
    ssh["config"]["github.com"] = (
        "user git\nhostname github.com\nport 22\n"
        "kexalgorithms curve25519-sha256,ecdh-sha2-nistp256\n"
    )
    ssh["config"]["build"] = (
        "hostname build.example.com\nport 2222\nkexalgorithms curve25519-sha256\n"
    )
    target = {
        "id": "laptop",
        "kind": "ssh-client",
        "hosts": ["github.com", "build"],
        "path": str(tmp_path),
    }
    findings = collect.collect(target)
    assert_valid(findings)
    assert findings["target"]["name"] == f"{tmp_path}/config (github.com, build)"
    github, build = findings["uses"]
    assert github["title"] == "Client key exchange for github.com"
    assert github["description"] == (
        "The OpenSSH client negotiated `curve25519-sha256` with `github.com:22`."
    )
    assert github["algorithms"] == [
        {
            "name": "curve25519-sha256",
            "identifier": "curve25519-sha256",
            "family": "ECDH",
            "primitive": "key-agreement",
            "operation": "configure",
            "parameters": {"curve": "X25519"},
            "condition": None,
        }
    ]
    openssh, service = github["systems"]
    assert openssh == {
        "kind": "product",
        "name": "OpenSSH",
        "feature": "key-agreement",
        "version": "9.6",
        "supports": None,
    }
    assert service["supports"] == {
        "algorithms": [
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512",
            "curve25519-sha256",
            "ecdh-sha2-nistp256",
        ],
        "evidence": ["p2"],
    }
    assert [e["id"] for e in github["evidence"]] == ["p1", "p2"]
    assert github["evidence"][0] == {
        "id": "p1",
        "location": f"ssh -F {tmp_path}/config -G github.com",
        "line": None,
        "excerpt": "kexalgorithms curve25519-sha256,ecdh-sha2-nistp256",
    }
    assert github["location"] == {"kind": "host", "values": ["github.com"]}
    assert build["description"] == (
        "The OpenSSH client configuration for `build` enables the key exchange methods "
        "`curve25519-sha256`."
    )
    assert len(build["systems"]) == 1
    assert build["evidence"][0]["id"] == "p3"
    assert findings["gaps"][0]["location"] == "build"
    json.dumps(findings)


def test_client_handshake_failure_is_a_gap(http, ssh):
    ssh["config"]["github.com"] = (
        "hostname github.com\nport 22\nkexalgorithms diffie-hellman-group1-sha1\n"
    )
    findings = collect.collect({"id": "c", "kind": "ssh-client", "hosts": ["github.com"]})
    assert_valid(findings)
    [use] = findings["uses"]
    assert use["algorithms"][0]["parameters"] == {"keyBits": 1024}
    assert findings["target"]["name"] == "~/.ssh/config (github.com)"
    assert "no matching key exchange" in findings["gaps"][0]["reason"]


def test_main_writes_findings(http, ssh, tmp_path):
    target = tmp_path / "target.json"
    target.write_text(
        json.dumps({"id": "gh", "kind": "github-endpoint", "endpoint": "github.com:22"})
    )
    out = tmp_path / "findings.json"
    assert collect.main(["--target", str(target), "--out", str(out)]) == 0
    assert_valid(json.loads(out.read_text()))
    target.write_text(json.dumps({"id": "gh", "kind": "github-endpoint"}))
    assert collect.main(["--target", str(target), "--out", str(tmp_path / "x.json")]) == 1
    assert not (tmp_path / "x.json").exists()


def test_client_through_port_443_uses_the_service_host_keys(http, ssh):
    ssh["config"]["github.com"] = (
        "hostname ssh.github.com\nport 443\nkexalgorithms mlkem768x25519-sha256\n"
    )
    findings = collect.collect({"id": "c", "kind": "ssh-client", "hosts": ["github.com"]})
    assert_valid(findings)
    [use] = findings["uses"]
    assert use["description"] == (
        "The OpenSSH client negotiated `mlkem768x25519-sha256` with `ssh.github.com:443`."
    )
    assert use["evidence"][1]["location"] == "ssh.github.com:443 KEXINIT"
    assert use["systems"][1]["name"] == "GitHub"
    assert findings["gaps"] == []
    probes = [c for c in ssh["commands"] if "-vvvNT" in c]
    assert all(c[c.index("-p") + 1] == "443" and "HostKeyAlias=github.com" in c for c in probes)


GITLAB = {"id": "gl", "kind": "gitlab-endpoint", "endpoint": "gitlab.com:22"}
COMPOSITE = "ssh-mldsa44-ed25519"


def test_gitlab_pinned_composite_host_key(ssh, monkeypatch):
    monkeypatch.setattr(conftest, "SERVER_HOST_KEYS", ["ssh-ed25519", COMPOSITE])
    findings = collect.collect(GITLAB)
    assert_valid(findings)
    assert findings["gaps"] == []
    _, classical, composite = findings["uses"]
    assert classical["systems"][0]["supports"]["algorithms"] == ["ssh-ed25519", COMPOSITE]
    assert composite["algorithms"][0]["family"] == "Composite-ML-DSA"
    assert composite["evidence"][1]["excerpt"] == f"{COMPOSITE} SHA256:fp-{COMPOSITE}"
    key = composite["evidence"][2]["excerpt"]
    blob = base64.b64decode(key.split()[1], validate=True)
    fingerprint = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    assert fingerprint == "GPQejtZppT30ZIAkUg/zDhPJ8CDF7Zrn7bBE0EJO+co"


@pytest.mark.parametrize("old_client", [True, False])
def test_unconfirmed_composite_offer_is_a_gap(ssh, monkeypatch, old_client):
    monkeypatch.setattr(conftest, "SERVER_HOST_KEYS", ["ssh-ed25519", COMPOSITE])
    if old_client:
        ssh["testable"] = ["ssh-ed25519"]
        reason = "local OpenSSH client cannot test"
    else:
        ssh["failed"] = COMPOSITE
        reason = "Host key verification failed"
    findings = collect.collect(GITLAB)
    assert_valid(findings)
    _, classical = findings["uses"]
    assert classical["systems"][0]["supports"] is None
    assert COMPOSITE in classical["evidence"][0]["excerpt"]
    assert reason in findings["gaps"][0]["reason"]
