"""The model-written migration sentence: checks, retries with feedback and the fallback."""

import json

import pytest
import writer

BRIEF = {
    "id": "u1",
    "verdict": "No",
    "prompt": {"title": "CA key", "description": "A CA key.", "verdict": "not post-quantum secure"},
    "names": ["ECDSA", "ECDSA secp384r1", "secp384r1"],
    "fallback": "The ECDSA secp384r1 signature is not post-quantum secure and needs migrating.",
}
GOOD = "The CA key that signs the revocation list uses ECDSA, which needs to be migrated."


@pytest.mark.parametrize(
    ("sentence", "verdict", "problem"),
    [
        (GOOD, "No", None),
        ("The CA key uses ECDSA. It needs to be migrated.", "No", "exactly one sentence"),
        ("The CA key uses ECDSA and needs to be migrated", "No", "exactly one sentence"),
        (" ".join(["word"] * 38) + " ECDSA needs migrating.", "No", "at most 40 words"),
        ("The `ike-key-exchange` uses ECDSA and needs to be migrated.", "No", "`ike-key-exchange`"),
        ("The ssh-authentication key uses ECDSA and must be migrated.", "No", "ssh-authentication"),
        ("The key's status is unknown, so ECDSA must be migrated.", "No", "unknown"),
        ("Post-quantum: no, so ECDSA must be migrated.", "No", "verdict field"),
        ("The CA key uses ECDSA, which is already post-quantum secure.", "No", "not post-quantum"),
        ("The CA key uses RSA and needs to be migrated.", "No", "name the vulnerable"),
        ("The CA key uses ECDSA and is fine.", "No", "needs to be migrated"),
        ("It is already post-quantum secure and does not need to be migrated.", "Yes", None),
        ("It is not post-quantum secure.", "Yes", "already post-quantum secure"),
        ("The algorithm could not be determined, so migration may be required.", "Unknown", None),
        ("It is already post-quantum secure.", "Unknown", "could not be determined"),
        (None, "No", "no sentence"),
    ],
)
def test_sentence_checks(sentence, verdict, problem):
    found = writer.problems(sentence, {**BRIEF, "verdict": verdict})
    if problem is None:
        assert found == []
    else:
        assert any(problem in p for p in found), found


def replies(*answers):
    """A fake host that gives each answer in turn and records the prompts."""
    prompts = []

    def ask(prompt, *, web=False):
        prompts.append(prompt.decode())
        answer = answers[len(prompts) - 1]
        if isinstance(answer, Exception):
            raise answer
        return answer

    return ask, prompts


def test_invalid_sentence_is_sent_back_with_feedback(monkeypatch):
    ask, prompts = replies(
        {"sentences": {"u1": "The key is unknown."}}, {"sentences": {"u1": GOOD}}
    )
    monkeypatch.setattr(writer.model_host, "ask", ask)
    assert writer.write([BRIEF]) == {"u1": GOOD}
    assert len(prompts) == 2
    assert "The key is unknown." in prompts[1] and "do not print the internal label" in prompts[1]


def test_falls_back_after_three_retries(monkeypatch, capsys):
    bad = {"sentences": {"u1": "Bad"}}
    ask, prompts = replies(bad, ValueError("no JSON"), bad, bad)
    monkeypatch.setattr(writer.model_host, "ask", ask)
    assert writer.write([BRIEF]) == {"u1": BRIEF["fallback"]}
    assert len(prompts) == 4
    assert "1 of 1 migration sentences use the fixed template" in capsys.readouterr().err


def test_only_failed_uses_are_retried(monkeypatch):
    other = {**BRIEF, "id": "u2"}
    ask, prompts = replies({"sentences": {"u1": GOOD, "u2": "No."}}, {"sentences": {"u2": GOOD}})
    monkeypatch.setattr(writer.model_host, "ask", ask)
    assert writer.write([BRIEF, other]) == {"u1": GOOD, "u2": GOOD}
    retried = json.JSONDecoder().raw_decode(prompts[1].split("Uses (JSON):\n", 1)[1])[0]
    assert list(retried) == ["u2"]


def test_timeout_falls_back(monkeypatch):
    timeout = writer.model_host.HostTimeout("claude exceeded its 10-minute timeout")
    ask, _ = replies(timeout, timeout, timeout, timeout)
    monkeypatch.setattr(writer.model_host, "ask", ask)
    assert writer.write([BRIEF]) == {"u1": BRIEF["fallback"]}


def test_host_failure_stops_the_stage(monkeypatch):
    ask, _ = replies(writer.model_host.HostError("claude failed; out of credits"))
    monkeypatch.setattr(writer.model_host, "ask", ask)
    with pytest.raises(SystemExit, match="out of credits"):
        writer.write([BRIEF])


def test_batches_of_about_twenty(monkeypatch):
    calls = []

    def ask(prompt, *, web=False):
        uses = json.JSONDecoder().raw_decode(prompt.decode().split("Uses (JSON):\n", 1)[1])[0]
        calls.append(len(uses))
        return {"sentences": dict.fromkeys(uses, GOOD)}

    monkeypatch.setattr(writer.model_host, "ask", ask)
    briefs = [{**BRIEF, "id": f"u{i}"} for i in range(45)]
    assert len(writer.write(briefs)) == 45
    assert sorted(calls) == [5, 20, 20]
