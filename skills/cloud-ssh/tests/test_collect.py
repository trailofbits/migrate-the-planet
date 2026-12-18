import base64
import json
from pathlib import Path

import pytest
from collect import collect, main

DATA = Path(__file__).parent / "data"
PROFILE = "gcp-os-login-profile"
DIRECTORY = "gcp-ssh-directory"


def target(kind, *paths):
    return {
        "id": "example",
        "kind": kind,
        "name": "Example",
        "exports": [str(path) for path in paths],
    }


def save(tmp_path, name, data):
    path = tmp_path / name
    path.write_text(json.dumps(data))
    return path


def directory():
    return json.loads((DATA / "directory.json").read_text())


def test_name_only_profile_is_valid_and_empty():
    result = collect(target(PROFILE, DATA / "os-login-empty.json"))
    assert result["target"]["name"] == "Example (no SSH keys in export)"
    assert result["target"]["members"] is None
    assert result["uses"] == []
    assert result["gaps"] == []


def test_directory_inventory_reports_owner_algorithm_fingerprint_and_evidence():
    path = DATA / "directory.json"
    result = collect(target(DIRECTORY, path))
    assert result["target"]["members"] == ["alice@example.test", "bob@example.test"]
    assert result["gaps"] == []
    (use,) = result["uses"]
    assert use["assetType"] == "related-crypto-material"
    assert use["protocol"] == "ssh"
    assert use["location"] == {"kind": "user", "values": ["alice@example.test"]}
    assert use["systems"][0]["supports"] is None
    assert use["algorithms"] == [
        {
            "name": "Ed25519",
            "identifier": "ssh-ed25519",
            "family": "EdDSA",
            "primitive": "signature",
            "operation": "sign",
            "parameters": {"curve": "Ed25519"},
            "condition": None,
        }
    ]
    row = directory()["users"][0]["sshPublicKeys"][0]
    assert use["keyRegistryName"] == "unknown"
    assert use["keyFingerprint"] == row["fingerprint"]
    assert use["evidence"] == [
        {
            "id": "example-ssh-key-1-public",
            "location": f"{path}#/users/0/sshPublicKeys/0/key",
            "line": None,
            "excerpt": row["key"],
        },
        {
            "id": "example-ssh-key-1-expiration",
            "location": f"{path}#/users/0/sshPublicKeys/0/expirationTimeUsec",
            "line": None,
            "excerpt": row["expirationTimeUsec"],
        },
    ]


def test_profile_key_map_uses_profile_identity_and_escapes_pointer(tmp_path):
    row = directory()["users"][0]["sshPublicKeys"][0]
    row["name"] = f"users/1234/sshPublicKeys/{row['fingerprint']}"
    path = save(tmp_path, "profile.json", {"name": "1234", "sshPublicKeys": {"a/b~c": row}})
    result = collect(target(PROFILE, path))
    (use,) = result["uses"]
    assert use["location"]["values"] == ["1234"]
    assert use["keyRegistryName"] == row["name"]
    assert use["evidence"][0]["location"] == f"{path}#/sshPublicKeys/a~1b~0c/key"
    assert use["evidence"][-1]["location"] == f"{path}#/sshPublicKeys/a~1b~0c/name"
    assert use["evidence"][-1]["excerpt"] == row["name"]
    assert use["algorithms"][0]["identifier"] == "ssh-ed25519"


def test_directory_pagination_and_owner_scoped_deduplication(tmp_path):
    data = directory()
    alice = data["users"][0]
    bob = {"primaryEmail": "bob@example.test", "sshPublicKeys": alice["sshPublicKeys"]}
    first = save(tmp_path, "1.json", {**data, "nextPageToken": "more"})
    second = save(tmp_path, "2.json", {"users": [alice, bob]})
    partial = collect(target(DIRECTORY, first))
    assert len(partial["uses"]) == 1
    assert partial["gaps"][0]["location"] == f"{first}#/nextPageToken"
    result = collect(target(DIRECTORY, first, second))
    assert result["gaps"] == []
    assert [u["location"]["values"] for u in result["uses"]] == [
        ["alice@example.test"],
        ["bob@example.test"],
    ]
    assert result["uses"][1]["evidence"][0]["location"] == f"{second}#/users/1/sshPublicKeys/0/key"


def test_malformed_keys_do_not_make_valid_registrations_disappear(tmp_path):
    data = directory()
    keys = data["users"][0]["sshPublicKeys"]
    keys.extend(
        [
            {"key": keys[0]["key"].replace("ssh-ed25519 ", "ssh-rsa ", 1)},
            {"key": "ssh-ed25519 " + base64.b64encode(b"\0\0\0\x0bssh-ed25519").decode()},
        ]
    )
    path = save(tmp_path, "bad-keys.json", data)
    result = collect(target(DIRECTORY, path))
    assert len(result["uses"]) == 1
    assert [gap["location"] for gap in result["gaps"]] == [
        f"{path}#/users/0/sshPublicKeys/1/key",
        f"{path}#/users/0/sshPublicKeys/2/key",
    ]


@pytest.mark.parametrize(
    "bad_export",
    [
        {"error": {"code": 403}},
        {"users": [{"primaryEmail": "alice@example.test", "sshPublicKeys": {}}]},
        {"users": [{"sshPublicKeys": []}]},
    ],
)
def test_cli_rejects_wrong_export_structure(tmp_path, bad_export):
    export = save(tmp_path, "export.json", bad_export)
    config = save(tmp_path, "target.json", target(DIRECTORY, export))
    output = tmp_path / "findings.json"
    assert main(["--target", str(config), "--out", str(output)]) == 1
    assert not output.exists()


def test_rejects_extra_page_after_directory_result_ended(tmp_path):
    first = save(tmp_path, "1.json", directory())
    second = save(tmp_path, "2.json", directory())
    with pytest.raises(ValueError, match="a final Directory page must be the last export"):
        collect(target(DIRECTORY, first, second))
