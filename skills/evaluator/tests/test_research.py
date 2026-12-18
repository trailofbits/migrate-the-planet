import json

import pytest
import research
from conftest import load

KEY = {"kind": "product", "name": "strongSwan", "feature": "ike-key-exchange"}
USES = [{"title": "ESP child SA proposal", "algorithms": ["ECP384"], "operations": ["configure"]}]
QUESTION = {**KEY, "uses": USES}
REPLY = {
    **KEY,
    "status": "supported",
    "options": [{"algorithm": "ML-KEM-768", "identifier": "mlkem768", "minVersion": "6.0.0"}],
    "note": None,
    "watch": None,
    "sources": [{"title": "Release", "url": "https://strongswan.org/", "quote": "ML-KEM"}],
}
UNSUPPORTED = {
    **KEY,
    "status": "unsupported",
    "options": [],
    "note": "strongSwan documents classical key exchange groups for IKEv2.",
    "watch": {"title": "strongSwan's release notes", "url": "https://strongswan.org/news"},
    "sources": [],
}


def fake_host(reply, calls):
    def ask(prompt, *, web=False):
        calls.append((prompt, web))
        return reply

    return ask


def write_questions(tmp_path):
    path = tmp_path / "questions.json"
    path.write_text(json.dumps({"schema": "mtp-questions/1", "questions": [QUESTION]}))
    return path


def test_research_writes_valid_answers(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(research.model_host, "ask", fake_host(REPLY, calls))
    out = tmp_path / "research.json"
    research.main(
        ["--questions", str(write_questions(tmp_path)), "--date", "2026-12-10", "--out", str(out)]
    )
    assert load(out) == {"schema": "mtp-research/1", "date": "2026-12-10", "answers": [REPLY]}
    prompt, web = calls[0]
    assert web
    assert b"ML-DSA-65" in prompt and b"ike-key-exchange" in prompt
    assert b"ESP child SA proposal" in prompt and b"ECP384" in prompt


def research_one(tmp_path, monkeypatch, reply):
    monkeypatch.setattr(research.model_host, "ask", fake_host(reply, []))
    out = tmp_path / "research.json"
    research.main(
        ["--questions", str(write_questions(tmp_path)), "--date", "2026-12-10", "--out", str(out)]
    )
    return load(out)["answers"]


def test_unsupported_answer_names_the_page_to_follow(tmp_path, monkeypatch):
    assert research_one(tmp_path, monkeypatch, UNSUPPORTED) == [UNSUPPORTED]


def test_unsupported_answer_without_watch_is_rejected(tmp_path, monkeypatch):
    with pytest.raises(SystemExit, match="watch"):
        research_one(tmp_path, monkeypatch, {**UNSUPPORTED, "watch": None})


def test_reply_for_another_question_is_rejected_after_three_retries(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(research.model_host, "ask", fake_host({**REPLY, "feature": "x"}, calls))
    out = str(tmp_path / "r.json")
    with pytest.raises(SystemExit, match="did not answer"):
        research.main(
            ["--questions", str(write_questions(tmp_path)), "--date", "2026-12-10", "--out", out]
        )
    assert len(calls) == 1 + research.model_host.RETRIES


def test_research_that_answers_the_wrong_question_is_restarted(tmp_path, monkeypatch):
    replies = iter([{**REPLY, "feature": "x"}, ValueError("not JSON"), REPLY])

    def ask(prompt, *, web=False):
        reply = next(replies)
        if isinstance(reply, Exception):
            raise reply
        return reply

    monkeypatch.setattr(research.model_host, "ask", ask)
    out = tmp_path / "r.json"
    research.main(
        ["--questions", str(write_questions(tmp_path)), "--date", "2026-12-10", "--out", str(out)]
    )
    assert load(out)["answers"] == [REPLY]


def test_research_rejects_unknown_algorithm(tmp_path, monkeypatch):
    reply = {
        **REPLY,
        "options": [{"algorithm": "Kyber768", "identifier": None, "minVersion": None}],
    }
    monkeypatch.setattr(research.model_host, "ask", fake_host(reply, []))
    with pytest.raises(SystemExit, match="Kyber768"):
        research.main(
            [
                "--questions",
                str(write_questions(tmp_path)),
                "--date",
                "2026-12-10",
                "--out",
                str(tmp_path / "r.json"),
            ]
        )


def test_host_failure_stops_research(tmp_path, monkeypatch):
    def failing(prompt, *, web=False):
        raise research.model_host.HostError("codex failed (exit 1); out of credits")

    monkeypatch.setattr(research.model_host, "ask", failing)
    out = str(tmp_path / "r.json")
    with pytest.raises(SystemExit, match="out of credits"):
        research.main(
            ["--questions", str(write_questions(tmp_path)), "--date", "2026-12-10", "--out", out]
        )
