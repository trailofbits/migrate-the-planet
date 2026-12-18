"""Golden test: the example findings and research give the expected assessment."""

import json

import evaluate
import writer
from conftest import EXAMPLES, FINDINGS, load

PATH_FIELDS = ("primitive", "requiredBits", "selected", "upgrade")


def run(tmp_path, findings, research):
    out = tmp_path / "assessment.json"
    evaluate.main(
        ["assess", *map(str, findings), "--research", str(research), "--date", "2026-12-10"]
        + ["--out", str(out)]
    )
    return load(out)


def test_matches_expected(tmp_path):
    assessment = run(tmp_path, FINDINGS, EXAMPLES / "research.json")
    expected = load(EXAMPLES / "expected.json")
    assert [u["id"] for u in assessment["uses"]] == [u["id"] for u in expected["uses"]]
    for use, want in zip(assessment["uses"], expected["uses"], strict=True):
        assert use["postQuantum"] == want["postQuantum"], want["id"]
        assert use["migration"] == want["migration"], want["id"]
        paths = [{k: p[k] for k in PATH_FIELDS} for p in use["basis"]["paths"]]
        assert paths == want["paths"], want["id"]
        links = evaluate.LINK.findall(use["recommendation"] or "")
        assert [url for _, url in links] == ([want["watch"]] if want["watch"] else []), want["id"]
        for field in ("title", "algorithms", "target", "locationLabel", "locations", "tables"):
            if field in want:
                assert use[field] == want[field], (want["id"], field)
        if "tables" not in want:
            assert use["tables"] == [], want["id"]
    assert assessment["targets"] == expected["targets"]
    assert assessment["dateText"] == "December 10, 2026"
    assert assessment["githubSshKeyExchange"]["checkCommand"] == (
        "ssh -S none -vT git@github.com 2>&1 | grep 'kex: algorithm:'"
    )


def test_github_ssh_guide_depends_on_target_not_key_findings():
    guide = evaluate.github_ssh_key_exchange_guide
    assert guide([{"target": {"kind": "github-user"}, "uses": []}]) is not None
    assert guide([{"target": {"kind": "github-organization"}, "uses": []}]) is not None
    assert guide([{"target": {"kind": "github-endpoint"}}]) is None
    assert guide([{"target": {"kind": "gcp-ssh-directory"}}]) is None


def test_text_facts(tmp_path):
    uses = {u["id"]: u for u in run(tmp_path, FINDINGS, EXAMPLES / "research.json")["uses"]}
    ca = uses["algo-ca-key"]["recommendation"]
    assert "ML-DSA-65" in ca and "6.2.0" in ca
    assert uses["example-user-signing-1"]["description"] == (
        "The GitHub user `example-user` has configured a P-256 Git commit signing key. "
        "This signature "
        "uses ECDSA secp256r1, which needs to be migrated. GitHub does not currently support "
        "post-quantum secure signature algorithms for Git commit signing."
    )
    assert uses["example-user-signing-1"]["recommendation"] == (
        "Stay up to date on [GitHub's documentation on commit signature verification]"
        "(https://docs.github.com/en/authentication/managing-commit-signature-verification/"
        "about-commit-signature-verification) to see if support for post-quantum signatures "
        "becomes available."
    )
    assert uses["algo-wg-key"]["recommendation"] is None
    assert uses["algo-ike-aead"]["recommendation"] is None
    assert "`roles/wireguard/tasks/keys.yml`" in uses["algo-wg-psk"]["recommendation"]
    assert uses["client-kex"]["basis"]["paths"][0]["systems"][1]["source"] == "observed"
    assert "configure `mlkem768` key exchange" in uses["algo-esp"]["recommendation"]
    assert uses["algo-esp"]["cbom"]["algorithms"][0]["primitive"] == "aead"


def test_no_internal_labels_in_report_text(tmp_path, monkeypatch):
    """Neither the written sentences nor the fixed templates print internal labels."""
    for host in (None, lambda prompt, *, web=False: {"sentences": {}}):
        if host:
            monkeypatch.setattr(writer.model_host, "ask", host)
        for use in run(tmp_path, FINDINGS, EXAMPLES / "research.json")["uses"]:
            for text in (use["description"], use["recommendation"] or ""):
                assert writer.leaks(text) == [], (use["id"], text)


def test_organization_is_one_finding(tmp_path):
    uses = {u["id"]: u for u in run(tmp_path, FINDINGS, EXAMPLES / "research.json")["uses"]}
    org = uses["example-org-ssh-keys"]
    assert "tob-example-member-a-auth-1" not in uses
    assert org["description"].startswith("The tables list SSH keys registered")
    assert "\n\nRed in the" in org["description"]
    assert "Yellow in that column" in org["description"]
    assert "`ssh-keygen -t ecdsa -b 521 -f ~/.ssh/github_p521`" in org["recommendation"]
    assert "remove the obsolete key registration from GitHub" in org["recommendation"]
    assert org["cbom"]["algorithms"][0]["identifier"] == "ssh-rsa"


def test_gcp_directory_uses_authentication_table_without_assuming_a_replacement(tmp_path):
    document = load(EXAMPLES / "findings-github-user.json")
    use = next(u for u in document["uses"] if u["algorithms"][0]["identifier"] == "ssh-ed25519")
    use["location"]["values"] = ["alice@example.test"]
    use["keyRegistryName"] = "unknown"
    use["keyFingerprint"] = "SHA256:bbXpuKG6zhzdmnxq256TlqzFBzRl2f6OOg722cYNbU8"
    use["systems"] = [
        {
            "kind": "service",
            "name": "Google Cloud OS Login",
            "feature": "ssh-authentication",
            "version": None,
            "supports": None,
        }
    ]
    document["collector"] = "gcp-ssh"
    document["target"].update(
        kind="gcp-ssh-directory", name="Mock Workspace Directory", members=["alice@example.test"]
    )
    second = {
        **use,
        "id": "directory-second-key",
        "keyFingerprint": "SHA256:F34nin7tcaYH6WR5LSWSfj6weFBPfBpuyUUoPFP9YjA",
    }
    document["uses"] = [use, second]
    source = {
        "url": "https://docs.cloud.google.com/compute/docs/connect/add-ssh-keys",
        "title": "Add SSH keys to VMs",
    }
    research = {
        "schema": "mtp-research/1",
        "date": "2026-12-10",
        "answers": [
            {
                "kind": "service",
                "name": "Google Cloud OS Login",
                "feature": "ssh-authentication",
                "status": "unsupported",
                "note": "The reviewed documentation does not establish post-quantum SSH keys.",
                "watch": source,
                "sources": [],
                "options": [],
            }
        ],
    }
    findings_path, research_path = tmp_path / "findings.json", tmp_path / "research.json"
    findings_path.write_text(json.dumps(document))
    research_path.write_text(json.dumps(research))

    assessment = run(tmp_path, [findings_path], research_path)
    (result,) = assessment["uses"]
    assert result["postQuantum"] == "No"
    assert result["migration"] == "No"
    (table,) = result["tables"]
    assert table["columns"] == ["Username/ID", "Currently used", "Suggested replacement"]
    assert table["rows"] == [
        [
            "`alice@example.test` (2 keys)",
            {"text": "`ssh-ed25519`", "postQuantum": "No", "action": "no-change"},
            "No documented replacement",
        ]
    ]
    assert result["recommendation"] is None
    assert assessment["targets"][0]["group"] == "Cloud SSH key exports"


def test_key_agreement_guidance_only_when_relevant(tmp_path):
    ssh = run(
        tmp_path,
        [EXAMPLES / "findings-organization.json"],
        EXAMPLES / "research.json",
    )
    assert len(ssh["summary"]) == 1
    assert "key agreement" not in str(ssh["summary"])

    algorithm = run(tmp_path, [EXAMPLES / "findings-algo.json"], EXAMPLES / "research.json")
    assert any(
        a["primitive"] == "key-agreement"
        for use in algorithm["uses"]
        for a in use["cbom"]["algorithms"]
    )
    assert len(algorithm["summary"]) == 2
