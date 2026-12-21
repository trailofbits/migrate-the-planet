"""Replay all seven cloud export formats and inspect the real PDF report."""

import json
import os
import subprocess
from pathlib import Path

from conftest import run

SKILLS = Path(__file__).resolve().parents[2]
DATA = Path(__file__).parent / "data/cloud-ssh"
COLUMNS = ["Username/ID", "Currently used", "Suggested replacement"]
REPLACEMENT = "No documented replacement"
EXPECTED = {
    "gcp-os-login": (
        "Example OS Login profile SSH keys from Google Cloud OS Login",
        [("`100000000000000000001`", "ssh-ed25519")],
    ),
    "gcp-directory": (
        "Example Workspace Directory SSH keys from Google Cloud OS Login",
        [("`alice@example.test`", "ssh-ed25519")],
    ),
    "digitalocean-team": (
        "Example DigitalOcean team SSH keys from DigitalOcean Droplets",
        [("`10001`", "ssh-ed25519")],
    ),
    "aws-ec2": (
        "Example AWS sandbox SSH keys from Amazon EC2",
        [
            ("`key-00000000000000001`", "ssh-ed25519"),
            ("`key-00000000000000002`", "ssh-rsa"),
        ],
    ),
    "azure-ssh": (
        "Example Azure subscription SSH keys from Azure Virtual Machines",
        [("`unknown` (2 keys)", "ssh-ed25519"), ("`azureadmin`", "ssh-ed25519")],
    ),
}
ROLES = {
    "gcp-os-login": ["os-login-authentication"],
    "gcp-directory": ["os-login-authentication"],
    "aws-ec2": ["instance-provisioning", "instance-provisioning"],
    "digitalocean-team": ["registered-ssh-key"],
    "azure-ssh": ["registered-ssh-key", "vm-provisioning", "vm-provisioning"],
}
PROVIDER_COPY = {
    "aws-ec2": (
        "The table lists SSH authentication keys from the supplied AWS EC2 export. "
        "Username/ID shows the EC2 key pair ID."
    ),
    "digitalocean-team": (
        "The table lists SSH authentication keys from the supplied DigitalOcean team SSH key "
        "export. Username/ID shows the key ID from the DigitalOcean team's SSH key registry."
    ),
    "gcp-os-login": (
        "The table lists SSH authentication keys from the supplied Google Cloud OS Login "
        "profile export. Username/ID shows the OS Login profile ID."
    ),
    "gcp-directory": (
        "The table lists SSH authentication keys from the supplied Google Workspace Directory "
        "export. Username/ID shows the user's primary email address."
    ),
    "azure-ssh": (
        "The table lists SSH authentication keys from the supplied Azure Compute exports. "
        "Username/ID shows the configured admin username when the key's path matches that "
        "account's `authorized_keys` file on a VM or scale set. Standalone SSH public-key "
        "resources and entries without a matching account show `unknown`."
    ),
}
COLORS_COPY = (
    'Red in the "Currently used" column marks keys with a suggested replacement. '
    "Yellow marks classical keys stronger than P-256 (128 bits of security) with no identified "
    "post-quantum replacement. Green marks post-quantum keys. Gray marks other keys without a "
    "suggested replacement."
)


def block_live_commands(tmp_path: Path, monkeypatch) -> None:
    for command in ("aws", "gcloud", "claude", "codex"):
        blocked = tmp_path / command
        blocked.write_text("#!/bin/sh\nexit 1\n")
        blocked.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path), prepend=os.pathsep)
    monkeypatch.setenv("MTP_MODEL_HOST", "claude")
    monkeypatch.delenv("DIGITALOCEAN_TOKEN", raising=False)


def squeeze(text: str) -> str:
    return "".join(text.split())


def pdf_pages(path: Path) -> list[str]:
    result = subprocess.run(
        [
            "uv",
            "run",
            "--frozen",
            "--project",
            str(SKILLS / "reporter"),
            "python",
            "-c",
            "import json, sys; from pypdf import PdfReader; "
            "print(json.dumps([page.extract_text() for page in PdfReader(sys.argv[1]).pages]))",
            str(path),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return [squeeze(page) for page in json.loads(result.stdout)]


def test_cloud_ssh_replay_prints_simplified_key_tables(tmp_path: Path, monkeypatch) -> None:
    block_live_commands(tmp_path, monkeypatch)
    out = tmp_path / "assessment"
    result = run(
        "orchestrate.py",
        SKILLS,
        "--manifest",
        DATA / "replay.json",
        "--research",
        DATA / "research.json",
        "--date",
        "2026-12-15",
        "--out",
        out,
        cwd=SKILLS.parent,
    )
    assert result.returncode == 0, result.stderr

    pdf = out / "report.pdf"
    assert list(out.rglob("*.pdf")) == [pdf]
    pages = pdf_pages(pdf)
    headers = squeeze(" ".join(COLUMNS))
    assert {path.stem for path in (out / "findings").glob("*.json")} == EXPECTED.keys()
    assessment = json.loads((out / "assessment.json").read_text())
    assert [target["group"] for target in assessment["targets"]] == ["Cloud SSH key exports"]
    (reviewed,) = [page for page in pages if "ReviewedTargets" in page]
    assert "CloudSSHkeyexports" in reviewed
    assert "GCPSSHkeyexports" not in reviewed
    for name in ("Example OS Login profile", "Example AWS sandbox", "Example DigitalOcean team"):
        assert squeeze(name) in reviewed

    registrations = {u["id"]: u["cbom"] for u in assessment["uses"]}
    by_target = {
        registrations[group["useIds"][0]]["target"]["id"]: group
        for group in assessment["pdfKeyInventories"]
    }
    assert by_target.keys() == EXPECTED.keys()
    appendix = "".join(pages).split("AppendixA:CryptographicBillofMaterials", 1)[1]
    ed = "ssh-ed25519"
    assert appendix.count(ed) == 4
    assert ed + "OSLoginauthentication1,4" in appendix
    assert ed + "Instanceprovisioning3" in appendix
    assert ed + "RegisteredSSHkey2,5" in appendix
    assert ed + "VMprovisioning5" in appendix
    assert "ssh-rsaInstanceprovisioning3" in appendix
    assert "SSHprotocol1,2,3,4,5" in appendix
    bom = json.loads((out / "cbom.cdx.json").read_text())
    for item in bom["components"]:
        expected = sorted(
            (evidence["location"], evidence["excerpt"])
            for registration in registrations.values()
            if item["name"] in ("ssh", registration["algorithms"][0]["name"])
            for evidence in registration["evidence"]
        )
        sites = item["evidence"]["occurrences"]
        assert sorted((site["location"], site["additionalContext"]) for site in sites) == expected
        assert len({site["bom-ref"] for site in sites}) == len(sites)
    for target, (title, keys) in EXPECTED.items():
        findings = json.loads((out / "findings" / f"{target}.json").read_text())
        assert findings["gaps"] == []
        assert [registrations[u["id"]]["role"] for u in findings["uses"]] == ROLES[target]
        assert by_target[target]["useIds"] == [u["id"] for u in findings["uses"]]
        for use in findings["uses"]:
            assert registrations[use["id"]]["evidence"] == use["evidence"]
            assert registrations[use["id"]]["algorithms"] == use["algorithms"]

        (table,) = by_target[target]["tables"]
        assert table["columns"] == COLUMNS
        assert table["rows"] == [
            [
                owner,
                {"text": f"`{key}`", "postQuantum": "No", "action": "no-change"},
                REPLACEMENT,
            ]
            for owner, key in keys
        ]

        (page,) = [page for page in pages if squeeze(title) in page and headers in page]
        description = "\n\n".join((PROVIDER_COPY[target], COLORS_COPY))
        assert by_target[target]["description"] == description
        assert squeeze(description.replace("`", "")) in page
        assert squeeze("A label like (3 keys)") not in page
        if target in {"aws-ec2", "digitalocean-team"}:
            assert "Azure" not in description and "unknown" not in description
        assert "Registryname" not in page
        assert "Fingerprint" not in page
        for owner, key in keys:
            assert squeeze(owner.replace("`", "")) in page
            assert key in page
        assert squeeze(REPLACEMENT) in page
