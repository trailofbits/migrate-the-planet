import pytest


@pytest.fixture(autouse=True)
def model_host_choice(monkeypatch):
    """Tests use fake hosts; name claude so progress messages can name the model."""
    monkeypatch.setenv("MTP_MODEL_HOST", "claude")
