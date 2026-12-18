import json
import subprocess
from pathlib import Path

import live_capture
import pytest
from collect import collect, main

DATA = Path(__file__).parent / "data"


def target(directory, **account):
    return {
        "id": "os-login",
        "kind": "gcp-os-login-profile",
        "name": "OS Login sandbox",
        "capture": {"project": "example-sandbox", "directory": str(directory), **account},
    }


@pytest.mark.parametrize("with_key", [True, False])
def test_profile_capture_saves_original_json_and_replays_identically(
    tmp_path, monkeypatch, with_key
):
    if with_key:
        registration = json.loads((DATA / "directory.json").read_text())["users"][0][
            "sshPublicKeys"
        ][0]
        raw = json.dumps({"name": "1234", "sshPublicKeys": {"sample": registration}}).encode()
        account = {"account": "operator@example.test"}
    else:
        raw = (DATA / "os-login-empty.json").read_bytes()
        account = {}
    calls = []

    def gcloud(command, **options):
        calls.append(command)
        assert options["stdin"] == subprocess.DEVNULL
        return subprocess.CompletedProcess(command, 0, raw, b"")

    monkeypatch.setattr(live_capture.subprocess, "run", gcloud)
    live = collect(target(tmp_path, **account))

    (command,) = calls
    assert command == [
        "gcloud",
        "compute",
        "os-login",
        "describe-profile",
        "--project=example-sandbox",
        "--format=json",
        "--quiet",
        *(["--account=operator@example.test"] if with_key else []),
    ]
    (snapshot,) = tmp_path.iterdir()
    assert (snapshot / "os-login-profile.json").read_bytes() == raw
    (replay,) = json.loads((snapshot / "replay.json").read_text())["targets"]
    assert replay["exports"] == [str(snapshot / "os-login-profile.json")]
    assert "capture" not in replay
    assert collect(replay) == live
    assert len(calls) == 1
    assert live["gaps"] == []
    if with_key:
        (use,) = live["uses"]
        assert use["algorithms"][0]["identifier"] == "ssh-ed25519"
        assert use["keyFingerprint"] == registration["fingerprint"]
    else:
        assert live["uses"] == []


@pytest.mark.parametrize(
    ("detail", "hint"),
    [
        (b"", "Run gcloud compute os-login describe-profile --project=PROJECT"),
        (
            b"You do not currently have an active account selected.",
            "Run gcloud auth list",
        ),
        (
            b"Your current active account [dummy-credential-detail] does not have any valid "
            b"credentials",
            "Run gcloud auth login ACCOUNT",
        ),
        (
            b"There was a problem refreshing your current auth tokens:",
            "Run gcloud auth login ACCOUNT",
        ),
        (
            b"The project property must be set to a valid project ID, [dummy-credential-detail]",
            "Check that you entered the Google Cloud project ID",
        ),
        (
            b"HttpError 403: Cloud OS Login API has not been used in project "
            b"dummy-credential-detail before or it is disabled.",
            "check that the OS Login API is enabled",
        ),
        (
            b"PERMISSION_DENIED: Request had insufficient authentication scopes.",
            "Use credentials with an OS Login API scope such as compute.readonly",
        ),
        (
            b"PERMISSION_DENIED: The caller does not have permission",
            "check that the selected gcloud account is the profile owner",
        ),
    ],
)
def test_failed_gcloud_capture_leaves_no_export_or_findings(
    tmp_path, monkeypatch, capsys, detail, hint
):
    def gcloud(command, **options):
        return subprocess.CompletedProcess(command, 1, b"{}", detail + b"\ndummy-credential-detail")

    monkeypatch.setattr(live_capture.subprocess, "run", gcloud)
    export = tmp_path / "exports"
    manifest = tmp_path / "target.json"
    manifest.write_text(json.dumps(target(export)))
    findings = tmp_path / "findings.json"

    assert main(["--target", str(manifest), "--out", str(findings)]) == 1
    assert not findings.exists()
    assert list(export.iterdir()) == []
    stderr = capsys.readouterr().err
    assert "gcloud OS Login profile capture failed" in stderr
    assert hint in stderr
    assert "dummy-credential-detail" not in stderr


def test_gcp_live_target_cannot_also_contain_offline_exports(tmp_path):
    config = target(tmp_path)
    config["exports"] = [str(DATA / "os-login-empty.json")]
    with pytest.raises(ValueError, match="invalid JSON"):
        collect(config)
