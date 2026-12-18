import json
import subprocess
from pathlib import Path

import live_capture
import pytest
from collect import collect, main

DATA = Path(__file__).parent / "data"


def target(directory, **settings):
    return {
        "id": "ec2-ssh",
        "kind": "aws-ssh-inventory",
        "name": "AWS EC2 sandbox",
        "capture": {
            "region": "us-east-1",
            "scope": "Sandbox / us-east-1",
            "directory": str(directory),
            **settings,
        },
    }


@pytest.mark.parametrize("with_keys", [True, False])
def test_ec2_capture_saves_original_json_and_replays_identically(tmp_path, monkeypatch, with_keys):
    raw = (DATA / "aws.json").read_bytes() if with_keys else b'{"KeyPairs": []}\n'
    calls = []

    def aws(command, **options):
        calls.append(command)
        assert options["stdin"] == subprocess.DEVNULL
        return subprocess.CompletedProcess(command, 0, raw, b"")

    monkeypatch.setattr(live_capture.subprocess, "run", aws)
    profile = {"profile": "example-sandbox"} if with_keys else {}
    live = collect(target(tmp_path, **profile))

    assert calls == [
        [
            "aws",
            "ec2",
            "describe-key-pairs",
            "--region=us-east-1",
            "--include-public-key",
            "--output=json",
            "--no-cli-pager",
            "--no-cli-auto-prompt",
            *(["--profile=example-sandbox"] if with_keys else []),
        ]
    ]
    (snapshot,) = tmp_path.iterdir()
    export = snapshot / "ec2-key-pairs.json"
    assert export.read_bytes() == raw
    (replay,) = json.loads((snapshot / "replay.json").read_text())["targets"]
    assert replay["exports"] == [
        {"format": "aws-ec2-key-pairs", "scope": "Sandbox / us-east-1", "path": str(export)}
    ]
    assert "capture" not in replay
    assert collect(replay) == live
    assert len(calls) == 1
    assert live["gaps"] == []
    assert len(live["uses"]) == (2 if with_keys else 0)
    if with_keys:
        use = live["uses"][0]
        assert use["algorithms"][0]["identifier"] == "ssh-ed25519"
        assert use["keyFingerprint"] == "SHA256:bbXpuKG6zhzdmnxq256TlqzFBzRl2f6OOg722cYNbU8"
        assert use["location"]["values"] == ["unknown"]


@pytest.mark.parametrize(
    ("returncode", "raw", "detail", "message"),
    [
        (1, b"{}", b"", "Check the AWS CLI credentials, region"),
        (
            253,
            b"{}",
            b"The config profile (dummy-credential-detail) could not be found",
            "Run aws configure list-profiles",
        ),
        (253, b"{}", b"Unable to locate credentials", "The AWS CLI found no credentials"),
        (
            253,
            b"{}",
            b"Partial credentials found in env, missing: AWS_SECRET_ACCESS_KEY",
            "credential source is missing AWS_SECRET_ACCESS_KEY",
        ),
        (
            255,
            b"{}",
            b"Error when retrieving token from sso: Token has expired and refresh failed",
            "Run aws sso login --profile PROFILE",
        ),
        (
            254,
            b"{}",
            b"An error occurred (ExpiredToken) when calling the DescribeKeyPairs operation:",
            "credentials as expired or invalid",
        ),
        (
            254,
            b"{}",
            b"An error occurred (UnauthorizedOperation) when calling "
            b"the DescribeKeyPairs operation:",
            "AWS denied ec2:DescribeKeyPairs",
        ),
        (
            254,
            b"{}",
            b"An error occurred (AccessDenied) when calling the AssumeRole operation:",
            "AWS denied the profile's role assumption",
        ),
        (0, b'{"wrong": []}', b"", "invalid JSON"),
    ],
)
def test_unsuccessful_ec2_capture_leaves_no_snapshot(
    tmp_path, monkeypatch, capsys, returncode, raw, detail, message
):
    def aws(command, **options):
        return subprocess.CompletedProcess(
            command, returncode, raw, detail + b"\ndummy-credential-detail"
        )

    monkeypatch.setattr(live_capture.subprocess, "run", aws)
    exports = tmp_path / "exports"
    manifest = tmp_path / "target.json"
    manifest.write_text(json.dumps(target(exports)))
    findings = tmp_path / "findings.json"

    assert main(["--target", str(manifest), "--out", str(findings)]) == 1
    assert not findings.exists()
    assert list(exports.iterdir()) == []
    stderr = capsys.readouterr().err
    assert message in stderr
    assert "dummy-credential-detail" not in stderr
