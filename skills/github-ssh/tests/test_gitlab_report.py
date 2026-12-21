"""Replay a mixed GitLab group through the collector, evaluator and reporter."""

import json
import subprocess
from pathlib import Path

import collect
import conftest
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


def test_gitlab_group_report(tmp_path: Path, http, ssh, monkeypatch) -> None:
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    monkeypatch.setenv("GITLAB_TOKEN", "fixture")
    monkeypatch.setattr(conftest, "SERVER_SIGS", ["ssh-ed25519", HYBRID])
    api = "https://gitlab.com/api/v4"
    http[f"{api}/groups/example/members"] = [[{"username": "alice"}]]
    hybrid = key_line(HYBRID, ssh_string(bytes(1344)))
    http[f"{api}/users/alice/keys"] = [
        [{"key": key, "usage_type": "auth_and_signing"} for key in (ed25519(), hybrid)]
    ]
    findings = collect.collect({"id": "gl", "kind": "gitlab-group", "group": "example"})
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
    (inventory,) = assessment["uses"]
    assert (inventory["postQuantum"], inventory["migration"]) == ("No", "Yes")
    assert {t["title"] for t in inventory["tables"]} == {"Authentication keys", "Signing keys"}
    assert HYBRID in inventory["recommendation"]
    assert "ecdsa-sha2-nistp521" not in inventory["recommendation"]
    classical = {"text": "`ssh-ed25519`", "postQuantum": "No", "action": "replace"}
    composite = {"text": f"`{HYBRID}`", "postQuantum": "Yes", "action": "no-change"}
    for table in inventory["tables"]:
        assert table["rows"] == [
            ["`alice`", classical, f"`{HYBRID}`"],
            ["`alice`", composite, "No change"],
        ]
    subprocess.run(
        [*uv, reporter, reporter / "scripts/report.py", "assessment.json", "--out", "."],
        cwd=tmp_path,
        check=True,
    )
    assert (tmp_path / "report.pdf").read_bytes().startswith(b"%PDF-")
    bom = json.loads((tmp_path / "cbom.cdx.json").read_text())
    (component,) = [item for item in bom["components"] if item["name"] == HYBRID]
    properties = component["cryptoProperties"]["algorithmProperties"]
    assert properties["parameterSetIdentifier"] == "ML-DSA-44"
    assert properties["ellipticCurve"] == "other/Ed25519"
