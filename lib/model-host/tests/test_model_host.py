import json
import subprocess
from pathlib import Path

import pytest

import model_host


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for name in ("MTP_MODEL_HOST", "MTP_MODEL", "CLAUDECODE"):
        monkeypatch.delenv(name, raising=False)


def installed(monkeypatch, *hosts):
    monkeypatch.setattr(model_host.shutil, "which", lambda name: name if name in hosts else None)


def test_explicit_host_wins(monkeypatch):
    monkeypatch.setenv("MTP_MODEL_HOST", "codex")
    monkeypatch.setenv("CLAUDECODE", "1")
    assert model_host.selected() == "codex"


def test_invalid_host_is_rejected(monkeypatch):
    monkeypatch.setenv("MTP_MODEL_HOST", "gemini")
    with pytest.raises(model_host.HostError, match="must be one of"):
        model_host.selected()


def test_inside_claude_code_defaults_to_claude(monkeypatch):
    monkeypatch.setenv("CLAUDECODE", "1")
    installed(monkeypatch, "claude", "codex")
    assert model_host.selected() == "claude"


@pytest.mark.parametrize(("hosts", "expected"), [(("codex",), "codex"), (("claude",), "claude")])
def test_single_installed_host(monkeypatch, hosts, expected):
    installed(monkeypatch, *hosts)
    assert model_host.selected() == expected


@pytest.mark.parametrize("hosts", [("claude", "codex"), ()])
def test_ambiguous_host_needs_configuration(monkeypatch, hosts):
    installed(monkeypatch, *hosts)
    with pytest.raises(model_host.HostError, match="Set MTP_MODEL_HOST"):
        model_host.selected()


def test_claude_tools_follow_web_flag():
    plain = model_host.claude_command(None, web=False)
    assert plain[plain.index("--tools") + 1] == "" and "--allowedTools" not in plain
    web = model_host.claude_command("claude-opus-5-5", web=True)
    assert web[web.index("--allowedTools") + 1] == "WebSearch,WebFetch"
    assert web[-4:] == ["--effort", "high", "--model", "claude-opus-5-5"]


def test_codex_search_follows_web_flag(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    plain = model_host.codex_command(None, False, tmp_path / "r")
    assert 'web_search="disabled"' in plain and "-m" not in plain
    web = model_host.codex_command("gpt-x", True, tmp_path / "r")
    assert 'web_search="live"' in web and web[-3:] == ["-m", "gpt-x", "-"]


def fake_run(stdout=b"", returncode=0, stderr=b"", write=None, seen=None):
    def run(command, **kwargs):
        if seen is not None:
            seen.append((command, kwargs))
        if write is not None:
            Path(command[command.index("--output-last-message") + 1]).write_text(write)
        return subprocess.CompletedProcess(command, returncode, stdout, stderr)

    return run


def test_claude_reply_is_parsed_without_parent_session(monkeypatch):
    monkeypatch.setenv("MTP_MODEL_HOST", "claude")
    monkeypatch.setenv("CLAUDECODE", "1")
    seen = []
    reply = json.dumps({"is_error": False, "result": '```json\n{"n": 2}\n```'}).encode()
    monkeypatch.setattr(model_host.subprocess, "run", fake_run(stdout=reply, seen=seen))
    assert model_host.ask(b"prompt") == {"n": 2}
    assert "CLAUDECODE" not in seen[0][1]["env"]


def test_codex_reply_is_read_from_last_message(monkeypatch, tmp_path):
    monkeypatch.setenv("MTP_MODEL_HOST", "codex")
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    monkeypatch.setattr(model_host.subprocess, "run", fake_run(write='{"ok": true}'))
    assert model_host.ask(b"prompt", web=True) == {"ok": True}


def test_host_failure_reports_stderr(monkeypatch, tmp_path):
    monkeypatch.setenv("MTP_MODEL_HOST", "codex")
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    failing = fake_run(returncode=1, stderr=b"ERROR: Your workspace is out of credits.")
    monkeypatch.setattr(model_host.subprocess, "run", failing)
    with pytest.raises(model_host.HostError, match="out of credits"):
        model_host.ask(b"prompt")


def test_claude_error_result_is_a_host_error(monkeypatch):
    monkeypatch.setenv("MTP_MODEL_HOST", "claude")
    reply = json.dumps({"is_error": True, "result": "Credit balance is too low"}).encode()
    monkeypatch.setattr(model_host.subprocess, "run", fake_run(stdout=reply))
    with pytest.raises(model_host.HostError, match="Credit balance"):
        model_host.ask(b"prompt")


def test_timeout_is_a_distinct_host_error(monkeypatch, tmp_path):
    monkeypatch.setenv("MTP_MODEL_HOST", "codex")
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))

    def slow(command, **kwargs):
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    monkeypatch.setattr(model_host.subprocess, "run", slow)
    with pytest.raises(model_host.HostTimeout, match="timeout"):
        model_host.ask(b"prompt")


@pytest.mark.parametrize(
    "message",
    ['{"n": 2}', '```json\n{"n": 2}\n```', 'Here is the answer:\n\n```json\n{"n": 2}\n```\nDone.'],
)
def test_reply_json_is_extracted(message):
    assert model_host.parse(message) == {"n": 2}


def test_reply_without_json_is_a_value_error():
    with pytest.raises(ValueError):
        model_host.parse("I could not find any sources.")


def test_claude_failure_shows_only_its_message(monkeypatch):
    monkeypatch.setenv("MTP_MODEL_HOST", "claude")
    reply = json.dumps({"is_error": True, "api_error_status": 429, "usage": {"input_tokens": 0},
                        "result": "You've hit your monthly spend limit"}).encode()  # fmt: skip
    monkeypatch.setattr(model_host.subprocess, "run", fake_run(stdout=reply, returncode=1))
    with pytest.raises(model_host.HostError) as error:
        model_host.ask(b"prompt")
    assert str(error.value).endswith("\nYou've hit your monthly spend limit")
    assert "usage" not in str(error.value)


def test_first_object_is_taken_when_more_follows():
    message = '{"uses": [1]}\n{"uses": [2]}\nThat is all.'
    assert model_host.parse(message) == {"uses": [1]}


def test_restarting_retries_a_failed_task_three_times(capsys):
    calls = []

    def task():
        calls.append(1)
        if len(calls) < 4:
            raise ValueError("wrong answer")
        return "ok"

    assert model_host.restarting(task, "Research") == "ok"
    assert len(calls) == 4
    assert capsys.readouterr() == ("", "")


def test_restarting_gives_up_after_three_retries_and_says_what_failed():
    calls = []

    def task():
        calls.append(1)
        raise model_host.HostTimeout("timed out")

    with pytest.raises(model_host.HostTimeout) as raised:
        model_host.restarting(task, "Research for strongSwan")
    assert str(raised.value) == "Research for strongSwan failed 4 times; the last time: timed out"
    assert len(calls) == 4


def test_restarting_does_not_retry_a_host_failure():
    calls = []

    def task():
        calls.append(1)
        raise model_host.HostError("out of credits")

    with pytest.raises(model_host.HostError, match="out of credits"):
        model_host.restarting(task, "Research")
    assert len(calls) == 1


def test_describe_names_the_model_and_thinking_level(monkeypatch):
    monkeypatch.setenv("MTP_MODEL_HOST", "claude")
    monkeypatch.delenv("MTP_MODEL", raising=False)
    monkeypatch.delenv("MTP_EFFORT", raising=False)
    assert model_host.describe() == "claude-opus-5-5 (thinking: high)"
    monkeypatch.setenv("MTP_MODEL", "claude-sonnet-5")
    monkeypatch.setenv("MTP_EFFORT", "medium")
    assert model_host.describe() == "claude-sonnet-5 (thinking: medium)"
    monkeypatch.setenv("MTP_EFFORT", "minimal")
    with pytest.raises(model_host.HostError, match="MTP_EFFORT"):
        model_host.describe()


def test_codex_reasoning_effort_follows_the_setting(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    command = model_host.codex_command(None, False, tmp_path / "r", "high")
    assert 'model_reasoning_effort="high"' in command
