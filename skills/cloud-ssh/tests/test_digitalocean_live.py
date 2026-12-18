import io
import json
from pathlib import Path
from urllib.error import HTTPError

import digitalocean_live
import pytest
from collect import collect, main

FIXTURE = Path(__file__).parent / "data/digitalocean.json"
TOKEN = "example-token-for-tests"
KEYS_URL = "https://api.digitalocean.com/v2/account/keys"
PAGE_2 = f"{KEYS_URL}?page=2"


def live_target(directory):
    return {
        "id": "digitalocean-team",
        "kind": "digitalocean-ssh-inventory",
        "name": "Example team",
        "capture": {"scope": "Example team", "directory": str(directory)},
    }


def key_page(key_id, name, *, next_link=None):
    data = json.loads(FIXTURE.read_text())
    data["ssh_keys"][0].update(id=key_id, name=name)
    if next_link is not None:
        data["links"]["pages"] = {"next": next_link}
    return json.dumps(data).encode() + b"\n"


def stub_api(monkeypatch, pages):
    calls = []

    class FakeOpener:
        def open(self, request, *, timeout):
            calls.append(request.full_url)
            assert request.get_method() == "GET"
            assert request.get_header("Authorization") == f"Bearer {TOKEN}"
            result = pages[request.full_url]
            if isinstance(result, Exception):
                raise result
            return io.BytesIO(result)

    monkeypatch.setenv("DIGITALOCEAN_TOKEN", TOKEN)
    monkeypatch.setattr(digitalocean_live, "build_opener", lambda handler: FakeOpener())
    return calls


def test_live_capture_saves_native_pages_and_replays_identical_findings(tmp_path, monkeypatch):
    first = key_page(1, "deployment-key", next_link="?page=2")
    second = key_page(2, "other-test-key")
    calls = stub_api(monkeypatch, {KEYS_URL: first, PAGE_2: second})
    live = collect(live_target(tmp_path))
    assert calls == [KEYS_URL, PAGE_2]
    (snapshot,) = tmp_path.iterdir()
    assert (snapshot / "ssh-keys-0001.json").read_bytes() == first
    assert (snapshot / "ssh-keys-0002.json").read_bytes() == second

    replay_path = snapshot / "replay.json"
    assert TOKEN not in replay_path.read_text()
    (replay,) = json.loads(replay_path.read_text())["targets"]
    monkeypatch.delenv("DIGITALOCEAN_TOKEN")
    assert collect(replay) == live
    assert calls == [KEYS_URL, PAGE_2]
    assert live["gaps"] == []
    assert [u["keyRegistration"]["name"] for u in live["uses"]] == [
        "deployment-key",
        "other-test-key",
    ]


@pytest.mark.parametrize(
    ("second_response", "message"),
    [
        (HTTPError(PAGE_2, 429, "Too many requests", {}, None), "The API rate limit was reached"),
        (HTTPError(PAGE_2, 503, "Service unavailable", {}, None), "HTTP 503"),
        (b'{"unexpected": "payload"}', "invalid JSON"),
        (key_page(2, "second", next_link=KEYS_URL), "repeated"),
    ],
)
def test_unsuccessful_capture_leaves_previous_snapshot_intact(
    tmp_path, monkeypatch, second_response, message
):
    previous = tmp_path / "capture-previous"
    previous.mkdir()
    (previous / "replay.json").write_text("{}")
    first = key_page(1, "first", next_link=PAGE_2)
    stub_api(monkeypatch, {KEYS_URL: first, PAGE_2: second_response})

    with pytest.raises(ValueError, match=message):
        collect(live_target(tmp_path))

    assert [p.name for p in tmp_path.iterdir()] == ["capture-previous"]
    assert (previous / "replay.json").read_text() == "{}"


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/v2/account/keys?page=2",
        "https://api.digitalocean.com/v2/account?page=2",
        "http://api.digitalocean.com/v2/account/keys?page=2",
        "https://api.digitalocean.com@example.com/v2/account/keys",
    ],
)
def test_continuation_cannot_send_token_outside_keys_endpoint(tmp_path, monkeypatch, url):
    calls = stub_api(monkeypatch, {KEYS_URL: key_page(1, "first", next_link=url)})
    with pytest.raises(ValueError, match="outside the SSH keys endpoint"):
        collect(live_target(tmp_path))
    assert calls == [KEYS_URL]
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    ("status", "hint"),
    [
        (401, "Set DIGITALOCEAN_TOKEN to a valid token for the intended team"),
        (403, "it grants ssh_key:read, and that your team role can read SSH keys"),
    ],
)
def test_token_errors_exit_without_retry_or_findings(tmp_path, monkeypatch, capsys, status, hint):
    error = HTTPError(KEYS_URL, status, TOKEN, {}, io.BytesIO(TOKEN.encode()))
    calls = stub_api(monkeypatch, {KEYS_URL: error})
    target = tmp_path / "target.json"
    target.write_text(json.dumps(live_target(tmp_path / "exports")))
    out = tmp_path / "findings.json"
    assert main(["--target", str(target), "--out", str(out)]) == 3
    assert calls == [KEYS_URL]
    assert not out.exists()
    assert list((tmp_path / "exports").iterdir()) == []
    stderr = capsys.readouterr().err
    assert f"HTTP {status}" in stderr
    assert hint in stderr
    assert TOKEN not in stderr


def test_live_target_without_token_does_not_create_export(tmp_path, monkeypatch):
    monkeypatch.delenv("DIGITALOCEAN_TOKEN", raising=False)
    destination = tmp_path / "exports"
    with pytest.raises(ValueError, match="Set DIGITALOCEAN_TOKEN"):
        collect(live_target(destination))
    assert not destination.exists()


def test_target_cannot_request_both_live_and_offline_exports(tmp_path):
    with pytest.raises(ValueError, match="invalid JSON"):
        collect(
            {
                **live_target(tmp_path),
                "exports": [
                    {
                        "format": "digitalocean-ssh-keys",
                        "scope": "Example team",
                        "path": str(FIXTURE),
                    }
                ],
            }
        )
