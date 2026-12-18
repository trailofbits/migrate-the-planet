import json
from pathlib import Path

import pytest
from collect import collect

DATA = Path(__file__).parent / "data"


def export(fmt, scope, name):
    return {"format": fmt, "scope": scope, "path": str(DATA / name)}


def read(name):
    return json.loads((DATA / name).read_text())


def save(path, data):
    path.write_text(json.dumps(data))
    return str(path)


def inventory(kind, *exports):
    return collect({"id": "ssh", "kind": kind, "name": "Example", "exports": list(exports)})


def test_aws_inventory_keeps_owner_unknown_and_handles_metadata_only_keys():
    result = inventory(
        "aws-ssh-inventory", export("aws-ec2-key-pairs", "sandbox/us-east-1", "aws.json")
    )
    full, metadata = result["uses"]
    assert result["gaps"] == []
    assert full["location"]["values"] == ["unknown"]
    assert full["keyRegistration"]["scope"] == "sandbox/us-east-1"
    assert full["algorithms"][0]["identifier"] == "ssh-ed25519"
    assert full["keyFingerprint"].startswith("SHA256:")
    assert full["evidence"][0]["location"].endswith("aws.json#/KeyPairs/0/PublicKey")
    assert metadata["algorithms"][0]["family"] == "RSA"
    assert metadata["algorithms"][0]["parameters"] == {}
    assert metadata["keyFingerprint"] == "unknown"
    assert (
        metadata["keyRegistration"]["providerFingerprint"]
        == (read("aws.json")["KeyPairs"][1]["KeyFingerprint"])
    )


def test_azure_registry_and_provisioned_accounts_are_distinct():
    result = inventory(
        "azure-ssh-inventory",
        export("azure-ssh-public-keys", "engineering", "azure-keys.json"),
        export("azure-virtual-machines", "engineering", "azure-vms.json"),
        export("azure-vm-scale-sets", "engineering", "azure-scale-sets.json"),
    )
    resource, vm, scale_set = result["uses"]
    assert result["gaps"] == []
    assert resource["location"]["values"] == ["unknown"]
    assert resource["keyRegistration"]["sourceKind"] == "registry"
    assert vm["location"]["values"] == ["azureadmin"]
    assert vm["keyRegistration"]["sourceKind"] == "provisioning"
    assert vm["keyRegistration"]["destination"] == "/home/azureadmin/.ssh/authorized_keys"
    assert scale_set["location"]["values"] == ["unknown"]
    assert scale_set["evidence"][0]["location"].endswith(
        "/virtualMachineProfile/osProfile/linuxConfiguration/ssh/publicKeys/0/keyData"
    )
    assert vm["keyFingerprint"] == resource["keyFingerprint"]


def test_digitalocean_label_is_no_owner_and_team_registrations_remain_distinct():
    result = inventory(
        "digitalocean-ssh-inventory",
        export("digitalocean-ssh-keys", "team-a", "digitalocean.json"),
        export("digitalocean-ssh-keys", "team-b", "digitalocean.json"),
    )
    assert [u["location"]["values"] for u in result["uses"]] == [["unknown"], ["unknown"]]
    assert [u["keyRegistration"]["scope"] for u in result["uses"]] == ["team-a", "team-b"]
    assert result["uses"][0]["keyRegistration"]["name"] == "sam@example.test"


@pytest.mark.parametrize(
    ("kind", "fmt", "filename", "cursor", "pointer"),
    [
        (
            "azure-ssh-inventory",
            "azure-ssh-public-keys",
            "azure-keys.json",
            {"nextLink": "https://example.test/page/2"},
            "nextLink",
        ),
        (
            "digitalocean-ssh-inventory",
            "digitalocean-ssh-keys",
            "digitalocean.json",
            {"links": {"pages": {"next": "https://example.test/page/2"}}},
            "links/pages/next",
        ),
    ],
)
def test_pagination_gap_clears_when_remaining_page_is_supplied(
    tmp_path, kind, fmt, filename, cursor, pointer
):
    data = read(filename)
    first = {"format": fmt, "scope": "one", "path": save(tmp_path / "one.json", {**data, **cursor})}
    second = {"format": fmt, "scope": "one", "path": save(tmp_path / "two.json", data)}
    partial = inventory(kind, first)
    assert partial["target"]["name"].endswith("(incomplete SSH key evidence)")
    assert partial["gaps"][0]["location"].endswith(f"one.json#/{pointer}")
    complete = inventory(kind, first, second)
    assert len(complete["uses"]) == 1
    assert complete["gaps"] == []


def test_missing_and_malformed_keys_are_reported_as_gaps(tmp_path):
    data = read("azure-keys.json")
    data["value"] += [
        {**data["value"][0], "properties": {}},
        {**data["value"][0], "properties": {"publicKey": "ssh-ed25519 !!!"}},
    ]
    record = export("azure-ssh-public-keys", "sandbox", "azure-keys.json")
    record["path"] = save(tmp_path / "keys.json", data)
    result = inventory("azure-ssh-inventory", record)
    assert len(result["uses"]) == 1
    assert [x["location"].split("#", 1)[1] for x in result["gaps"]] == [
        "/value/1/properties/publicKey",
        "/value/2/properties/publicKey",
    ]


def test_provider_format_cannot_be_used_for_another_provider():
    with pytest.raises(ValueError, match="invalid JSON"):
        inventory(
            "azure-ssh-inventory", export("digitalocean-ssh-keys", "team", "digitalocean.json")
        )
