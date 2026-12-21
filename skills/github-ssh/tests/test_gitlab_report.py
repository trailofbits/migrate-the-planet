"""Replay mixed GitLab inventories through the collector, evaluator and reporter."""

import json
import subprocess
from pathlib import Path

import collect
import conftest
import pytest
from conftest import ed25519, key_line, ssh_string

SKILLS = Path(__file__).resolve().parents[2]
HYBRID = "ssh-mldsa44-ed25519"
DATE = "2026-12-18"


def gitlab_support(feature: str) -> dict:
    return {
        "kind": "service",
        "name": "GitLab",
        "feature": feature,
        "status": "supported",
        "options": [{"algorithm": HYBRID, "identifier": HYBRID, "minVersion": None}],
        "note": None,
        "watch": None,
        "sources": [
            {
                "title": "GitLab.com now supports post-quantum SSH keys",
                "url": "https://about.gitlab.com/blog/gitlabcom-now-supports-post-quantum-ssh/",
                "quote": (
                    "ssh-mldsa44-ed25519 keys for all tiers, on GitLab.com, "
                    "GitLab Self-Managed, and GitLab Dedicated. You can use them to:\n"
                    "Push and pull over SSH.\nSign commits."
                ),
            }
        ],
    }


@pytest.mark.parametrize(
    "target",
    [
        {"id": "gl", "kind": "gitlab-group", "group": "example"},
        {"id": "gl", "kind": "gitlab-project", "project": "example/site"},
        {"id": "gl", "kind": "gitlab-user", "username": "alice"},
    ],
)
def test_gitlab_report(tmp_path: Path, http, ssh, monkeypatch, target) -> None:
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    monkeypatch.setenv("GITLAB_TOKEN", "fixture")
    monkeypatch.setattr(conftest, "SERVER_SIGS", ["ssh-ed25519", HYBRID])
    api = "https://gitlab.com/api/v4"
    http[f"{api}/groups/example/members"] = [[{"username": "alice"}]]
    http[f"{api}/projects/example%2Fsite/members"] = [[{"username": "alice"}]]
    hybrid = key_line(HYBRID, ssh_string(bytes(1344)))
    second = key_line("ssh-ed25519", ssh_string(bytes(reversed(range(32)))))
    url = f"{api}/users/alice/keys"
    http[url] = [
        [{"key": key, "usage_type": "auth_and_signing"} for key in (ed25519(), second, hybrid)]
    ]
    findings = collect.collect(target)
    assert len(findings["uses"]) == 6
    assert findings["gaps"] == []
    (tmp_path / "findings.json").write_text(json.dumps(findings))
    answers = [gitlab_support("ssh-authentication"), gitlab_support("git-commit-signing")]
    research = {"schema": "mtp-research/1", "date": DATE, "answers": answers}
    (tmp_path / "research.json").write_text(json.dumps(research))
    evaluator = SKILLS / "evaluator"
    reporter = SKILLS / "reporter"
    uv = ["uv", "run", "--frozen", "--project"]
    subprocess.run(
        [
            *uv,
            evaluator,
            evaluator / "scripts/evaluate.py",
            "assess",
            "findings.json",
            "--research",
            "research.json",
            "--date",
            DATE,
            "--out",
            "assessment.json",
        ],
        cwd=tmp_path,
        check=True,
    )
    assessment = json.loads((tmp_path / "assessment.json").read_text())
    (inventory,) = assessment["pdfKeyInventories"]
    assert inventory["useIds"] == [u["id"] for u in findings["uses"]]
    roles = {"ssh-authentication": "authentication", "git-commit-signing": "commit-signing"}
    for use, source in zip(assessment["uses"], findings["uses"], strict=True):
        assert use["id"] == source["id"]
        assert use["cbom"]["role"] == roles[source["systems"][0]["feature"]]
        if use["postQuantum"] == "Yes":
            assert use["basis"]["paths"] == []
        assert use["cbom"]["evidence"] == source["evidence"]
        assert use["cbom"]["algorithms"] == source["algorithms"]
    assert (inventory["postQuantum"], inventory["migration"]) == ("No", "Yes")
    assert {t["title"] for t in inventory["tables"]} == {"Authentication keys", "Signing keys"}
    if target["kind"] == "gitlab-user":
        assert inventory["title"] == "SSH keys for GitLab user alice"
        assert inventory["locationLabel"] == "User"
        assert inventory["locations"] == ["alice"]
        assert "3 SSH authentication keys and 3 commit signing keys" in inventory["description"]
        assert "every role" in inventory["recommendation"]
    migration = (
        f"Migrate `ssh-ed25519` keys to `{HYBRID}` for SSH authentication and commit signing."
    )
    assert inventory["recommendation"].count(migration) == 1
    assert "ecdsa-sha2-nistp521" not in inventory["recommendation"]
    classical = {"text": "`ssh-ed25519`", "postQuantum": "No", "action": "replace"}
    composite = {"text": f"`{HYBRID}`", "postQuantum": "Yes", "action": "no-change"}
    for table in inventory["tables"]:
        assert table["rows"] == [
            ["`alice` (2 keys)", classical, f"`{HYBRID}`"],
            ["`alice`", composite, "No change"],
        ]
    subprocess.run(
        [*uv, reporter, reporter / "scripts/report.py", "assessment.json", "--out", "."],
        cwd=tmp_path,
        check=True,
    )
    assert_appendix_roles(tmp_path, reporter)
    bom = json.loads((tmp_path / "cbom.cdx.json").read_text())
    (component,) = [item for item in bom["components"] if item["name"] == HYBRID]
    properties = component["cryptoProperties"]["algorithmProperties"]
    assert properties["parameterSetIdentifier"] == "ML-DSA-44"
    assert properties["ellipticCurve"] == "other/Ed25519"
    assert_occurrences(bom, findings["uses"], url)


def assert_appendix_roles(tmp_path: Path, reporter: Path) -> None:
    script = (
        "from pypdf import PdfReader; "
        "print(' '.join(page.extract_text() for page in PdfReader('report.pdf').pages))"
    )
    result = subprocess.run(
        ["uv", "run", "--frozen", "--project", reporter, "python", "-c", script],
        cwd=tmp_path,
        check=True,
        text=True,
        capture_output=True,
    )
    appendix = "".join(result.stdout.split()).split("AppendixA:CryptographicBillofMaterials")[1]
    for key in ("ssh-ed25519", HYBRID):
        assert appendix.count(key) == 2
        assert key + "Authentication1" in appendix
        assert key + "Commitsigning1" in appendix


def assert_occurrences(bom: dict, uses: list[dict], url: str) -> None:
    refs = {item["bom-ref"] for item in bom["components"]}
    for item in bom["components"]:
        occurrences = item["evidence"]["occurrences"]
        keys = [o for o in occurrences if o["location"] == url]
        expected = [use for use in uses if item["name"] in ("ssh", use["algorithms"][0]["name"])]
        assert len(keys) == len(expected)
        for use in expected:
            (key,) = [o for o in keys if f"/{use['id']}/" in o["bom-ref"]]
            assert key["additionalContext"] == use["evidence"][0]["excerpt"]
        for occurrence in occurrences:
            assert occurrence["bom-ref"] not in refs
            refs.add(occurrence["bom-ref"])
