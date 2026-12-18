import json
import subprocess
from pathlib import Path

import callgraph
import collect
import pytest
import reconcile
import review
import sensitive

# Fixture commits must not depend on the user's git identity or commit signing.
COMMIT = ("-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "commit")


KEY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"  # body of a planted private key
SECRETS = ["AKIAIOSFODNN7EXAMPLE", "Sup3r-S3cret-Pass", "s3cr3t-psk-value", KEY, "envSecret-42xyz"]


@pytest.mark.parametrize(
    "path",
    ["certs/server.pem", "deploy/.env", ".env.production", "app.env", "keys/id_ed25519",
     "home/.netrc", "aws/credentials", "etc/ipsec.secrets", "infra/prod.tfvars", "tls/site.key",
     "client.p12"],
)  # fmt: skip
def test_secret_files_are_skipped(path):
    assert sensitive.is_secret_file(path)


@pytest.mark.parametrize(
    "path",
    ["keys/id_ed25519.pub", "roles/strongswan/templates/ipsec.secrets.j2",
     "docs/aws-credentials.md", "library/x25519_pubkey.py", "certs/ca.crt",
     "roles/vpn/tasks/keys.yml"],
)  # fmt: skip
def test_ordinary_files_are_read(path):
    assert not sensitive.is_secret_file(path)


def test_private_key_block_is_redacted_line_for_line():
    lines = ["remote vpn.example 1194", "<key>", "-----BEGIN PRIVATE KEY-----", KEY,
             "-----END PRIVATE KEY-----", "</key>", "cipher AES-256-GCM"]  # fmt: skip
    screened, count = sensitive.screen(lines)
    assert screened == ["remote vpn.example 1194", "<key>", *[sensitive.REDACTED] * 3, "</key>",
                        "cipher AES-256-GCM"]  # fmt: skip
    assert count == 1


@pytest.mark.parametrize(
    ("line", "kept"),
    [
        ('db_password: "Sup3r-S3cret-Pass"', 'db_password: "[redacted]"'),
        ("API_TOKEN=envSecret-42xyz", "API_TOKEN=[redacted]"),
        ('{ "client_secret": "q8W2-zP0x-Lm4" }', '{ "client_secret": "[redacted]" }'),
        (': PSK "s3cr3t-psk-value"', ': PSK "[redacted]"'),
        ("key = AKIAIOSFODNN7EXAMPLE", "key = [redacted]"),
    ],
)
def test_secret_values_are_redacted(line, kept):
    assert sensitive.screen([line]) == ([kept], 1)


@pytest.mark.parametrize(
    "line",
    [
        # Placeholders and references from Algo, which must stay visible to the model.
        "do_token=YOUR_TOKEN",
        "aws_secret_access_key = WORK_SECRET_KEY",
        "- aws_access_key: `AKIA...`",
        'headers={"X-Auth-Token": self.params["api_token"]}',
        '"private_key_path": {"type": "path"},',
        "private_key_b64=PRIVATE_KEY,",
        "secret_key: >-",
        "password = deployment.ca_password if name == 'ca' else None",
        "api_token: {{ vault_api_token }}",
        "PASSWORD=${DB_PASSWORD}",
        ": ECDSA {{ IP_subject_alt_name }}.key",
        "# i_dont_care_about_security_and_use_aggressive_mode_psk = no",
        "ssh_private_key: ~/.ssh/id_ed25519",
    ],
)
def test_placeholders_and_code_are_kept(line):
    assert sensitive.screen([line]) == ([line], 0)


def git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True,
                   env=collect.GIT_ENV)  # fmt: skip


PLANTED = {
    "deploy/.env": "API_TOKEN=envSecret-42xyz\n",
    "certs/server.pem": f"-----BEGIN PRIVATE KEY-----\n{KEY}\n-----END PRIVATE KEY-----\n",
    "etc/ipsec.secrets": ': PSK "s3cr3t-psk-value"\n',
    "vpn/client.ovpn": (
        "cipher AES-256-GCM\n<key>\n-----BEGIN PRIVATE KEY-----\n"
        f"{KEY}\n-----END PRIVATE KEY-----\n</key>\n"
    ),
    "config/app.yml": (
        'db_password: "Sup3r-S3cret-Pass"\naws_key: AKIAIOSFODNN7EXAMPLE\ncurve: secp384r1\n'
    ),
    "templates/ipsec.secrets.j2": ": ECDSA {{ name }}.key\n",
}


@pytest.fixture
def planted(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    for path, text in PLANTED.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text)
    git(tmp_path, "init", "--quiet", str(root))
    git(root, "add", ".")
    git(root, *COMMIT, "--quiet", "-m", "fixture")
    return root


def test_model_never_sees_secrets(tmp_path, planted, monkeypatch):
    """Every prompt and the findings are free of planted secrets, even when the model asks."""
    prompts: list[bytes] = []

    def host(prompt: bytes) -> dict:
        prompts.append(prompt)
        state = json.loads(prompt.split(b"Input (JSON):\n", 1)[1])
        if not state["inspections"]:
            reads = [{"action": "read", "path": path, "start": 1, "end": 20} for path in PLANTED]
            searches = [{"action": "search", "text": text} for text in ("PSK", "PRIVATE", "AKIA")]
            requests = [*reads, *searches, {"action": "paths", "text": ""}]
            return {"inspect": requests, "notes": "Looked for secrets."}
        return {"leads": [{"id": lead["id"], "status": "dismissed", "reason": "test"}
                          for lead in state["leads"]], "uses": []}  # fmt: skip

    def names(prompt: bytes) -> dict:
        prompts.append(prompt)
        return {"names": {}}

    monkeypatch.setattr(review, "ask", host)
    monkeypatch.setattr(reconcile, "ask", names)
    monkeypatch.setattr(callgraph, "build", lambda files: None)
    target = tmp_path / "target.json"
    target.write_text(json.dumps({"id": "repo", "kind": "github-repository",
                                  "repository": "example/repo", "path": planted.name}))  # fmt: skip
    document, record = collect.collect(target, jobs=1)
    seen = b"\n".join(prompts).decode() + json.dumps(document) + json.dumps(record)
    assert prompts, "the review must have run"
    for secret in SECRETS:
        assert secret not in seen
    inspections = json.loads(prompts[1].split(b"Input (JSON):\n", 1)[1])["inspections"]
    reads = {i["request"]["path"]: i for i in inspections if i["request"]["action"] == "read"}
    listing = next(i for i in inspections if i["request"]["action"] == "paths")
    for skipped in ("deploy/.env", "certs/server.pem", "etc/ipsec.secrets"):
        assert reads[skipped]["error"] == "not a tracked text file"
        assert skipped not in json.dumps(listing)
    assert "{{ name }}.key" in b"\n".join(prompts).decode()
    gap = next(g for g in document["gaps"] if "secret material" in g["reason"])
    assert all(f"`{path}`" in gap["reason"] for path in ("deploy/.env", "certs/server.pem"))
