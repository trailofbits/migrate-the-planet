"""Golden test: the example findings and research give the expected assessment."""

import json

import evaluate
import pytest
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
        assert use["tables"] == [], want["id"]
        assert use["cbom"].get("role") == want.get("role"), want["id"]
    inventories = assessment["pdfKeyInventories"]
    for inventory, want in zip(inventories, expected["pdfKeyInventories"], strict=True):
        assert {k: inventory[k] for k in want} == want, want["id"]
    assert assessment["targets"] == expected["targets"]
    assert assessment["dateText"] == "December 10, 2026"
    assert assessment["githubSshKeyExchange"]["checkCommand"] == (
        "ssh -S none -vT git@github.com 2>&1 | grep 'kex: algorithm:'"
    )


@pytest.mark.parametrize(
    "features",
    [[], ["unknown"], ["ssh-host-key"], ["ssh-authentication", "git-commit-signing"]],
)
def test_inventory_requires_unambiguous_feature(tmp_path, features):
    document = load(EXAMPLES / "findings-github-user.json")
    key = document["uses"][0]
    key["systems"] = [{**key["systems"][0], "feature": feature} for feature in features]
    path = tmp_path / "findings.json"
    path.write_text(json.dumps(document))
    with pytest.raises(SystemExit, match=f"{key['id']}.*feature"):
        run(tmp_path, [path], EXAMPLES / "research.json")
    assert not (tmp_path / "assessment.json").exists()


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
        assessment = run(tmp_path, FINDINGS, EXAMPLES / "research.json")
        for use in assessment["uses"] + assessment["pdfKeyInventories"]:
            for text in (use["description"], use["recommendation"] or ""):
                assert writer.leaks(text) == [], (use["id"], text)


def test_single_account_uses_one_finding_without_a_model(tmp_path, monkeypatch):
    def unexpected_call(*args, **kwargs):
        pytest.fail("SSH inventories do not need per-key model sentences")

    monkeypatch.setattr(writer.model_host, "ask", unexpected_call)
    example = EXAMPLES / "findings-github-user.json"
    assessment = run(tmp_path, [example], EXAMPLES / "research.json")
    (account,) = assessment["pdfKeyInventories"]
    assert account["description"].startswith(
        "This GitHub account has one SSH authentication key and one commit signing key."
    )
    assert "If a key serves both roles, it appears in both tables." in account["description"]
    assert "Yellow" in account["description"]
    assert "interim classical" in account["recommendation"]
    assert "`ssh-keygen -t ecdsa -b 521`" in account["recommendation"]
    assert "unused filename" in account["recommendation"]
    assert "every role" in account["recommendation"]
    assert "basis" not in account and "cbom" not in account
    assert account["useIds"] == ["example-user-signing-1", "example-user-auth-1"]
    for original, use in zip(load(example)["uses"], assessment["uses"], strict=True):
        assert use["id"] == original["id"]
        assert use["cbom"]["algorithms"] == original["algorithms"]
        assert use["cbom"]["evidence"] == original["evidence"]
        (alternative,) = use["basis"]["alternatives"]
        (path,) = use["basis"]["paths"]
        assert alternative["name"] == original["algorithms"][0]["name"]
        assert path["systems"][0]["feature"] == original["systems"][0]["feature"]
    assert "2 uses" in assessment["summary"][0][0]["text"]


@pytest.mark.parametrize(
    ("position", "title", "role", "absent"),
    [
        (0, "Signing keys", "commit signing", "authentication"),
        (1, "Authentication keys", "SSH authentication", "signing"),
    ],
)
def test_account_with_one_role_groups_keys(tmp_path, position, title, role, absent):
    document = load(EXAMPLES / "findings-github-user.json")
    key = document["uses"][position]
    document["uses"] = [key, {**key, "id": "second-key"}]
    path = tmp_path / "findings.json"
    path.write_text(json.dumps(document))
    (account,) = run(tmp_path, [path], EXAMPLES / "research.json")["pdfKeyInventories"]
    (table,) = account["tables"]
    assert table["title"] == title
    (row,) = table["rows"]
    assert row[0] == "`example-user` (2 keys)"
    assert f"2 {role} keys" in account["description"]
    assert "both tables" not in account["description"]
    assert absent not in account["description"] + account["recommendation"]


def test_empty_account_is_reviewed_without_a_finding(tmp_path):
    document = load(EXAMPLES / "findings-github-user.json")
    document["uses"] = []
    path = tmp_path / "findings.json"
    path.write_text(json.dumps(document))
    assessment = run(tmp_path, [path], EXAMPLES / "research.json")
    assert assessment["uses"] == []
    assert assessment["pdfKeyInventories"] == []
    assert assessment["targets"][0]["entries"] == [{"name": "example-user", "revision": None}]
    assert assessment["githubSshKeyExchange"] is not None


def test_organization_is_one_finding(tmp_path):
    assessment = run(tmp_path, FINDINGS, EXAMPLES / "research.json")
    uses = {u["id"]: u for u in assessment["uses"]}
    org = next(i for i in assessment["pdfKeyInventories"] if i["id"] == "example-org-ssh-keys")
    assert org["useIds"] == ["org-example-member-a-auth-1"]
    assert org["description"].startswith("The tables list SSH keys registered")
    assert "\n\nRed in the" in org["description"]
    assert "Yellow marks classical keys stronger than P-256" in org["description"]
    assert "`ssh-keygen -t ecdsa -b 521 -f ~/.ssh/github_p521`" in org["recommendation"]
    assert "remove the obsolete key registration from GitHub" in org["recommendation"]
    assert uses["org-example-member-a-auth-1"]["cbom"]["algorithms"][0]["identifier"] == "ssh-rsa"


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
    (result,) = assessment["pdfKeyInventories"]
    assert result["useIds"] == [use["id"], second["id"]]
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
