import json
from pathlib import Path

import model_host
import pytest

EXAMPLES = Path(__file__).resolve().parents[3] / "docs" / "examples" / "pipeline"
FINDINGS = sorted(EXAMPLES.glob("findings-*.json"))


def load(path: Path) -> dict:
    return json.loads(path.read_text())


def prompted_uses(prompt: bytes) -> dict:
    """The uses a sentence prompt asks about, keyed by id."""
    text = prompt.decode().split("Uses (JSON):\n", 1)[1]
    return json.JSONDecoder().raw_decode(text)[0]


def sentence(use: dict) -> str:
    """A deterministic sentence that agrees with the use's verdict."""
    if use["vulnerable"]:
        first = use["vulnerable"][0]
        return f"This {first['role']} uses {first['name']}, which needs to be migrated."
    if use["verdict"] == "already post-quantum secure":
        return "It is already post-quantum secure and does not need to be migrated."
    return (
        "Its algorithm could not be determined, so it is not clear whether migration is required."
    )


def fake_writer(prompt, *, web=False):
    assert not web
    return {"sentences": {i: sentence(u) for i, u in prompted_uses(prompt).items()}}


@pytest.fixture(autouse=True)
def writer_host(monkeypatch):
    """Every test writes migration sentences with the deterministic fake writer, as if claude
    answered, so progress messages can name the model without a CLI installed."""
    monkeypatch.setattr(model_host, "ask", fake_writer)
    monkeypatch.setenv("MTP_MODEL_HOST", "claude")


@pytest.fixture
def examples(tmp_path):
    """Copies of the example findings and research that a test may edit."""
    paths = []
    for path in [*FINDINGS, EXAMPLES / "research.json"]:
        copy = tmp_path / path.name
        copy.write_text(path.read_text())
        paths.append(copy)
    return paths[:-1], paths[-1]
