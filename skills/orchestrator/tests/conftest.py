"""Install the stage doubles in a temporary skills root and run the orchestrator scripts."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

DOUBLES = Path(__file__).parent / "doubles"
SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
IGNORE = shutil.ignore_patterns(".venv", "__pycache__")


@pytest.fixture
def skills(tmp_path: Path) -> Path:
    root = tmp_path / "skills"
    for kind in ("alpha", "beta"):
        skill = root / f"{kind}-collector"
        shutil.copytree(DOUBLES / "collector", skill, ignore=IGNORE)
        descriptor = {
            "id": f"{kind}-collector",
            "kinds": [kind],
            "command": "scripts/collect.py",
            "targetSchema": "schemas/targets.json",
        }
        (skill / "collector.json").write_text(json.dumps(descriptor))
    for name in ("evaluator", "reporter"):
        shutil.copytree(DOUBLES / name, root / name, ignore=IGNORE)
    return root


def write_manifest(path: Path, *targets: dict) -> Path:
    path.write_text(json.dumps({"targets": list(targets)}))
    return path


def run(
    script: str, skills: Path, *args: str | Path, cwd: Path | None = None
) -> subprocess.CompletedProcess:
    command = [sys.executable, str(SCRIPTS / script), *map(str, args), "--skills", str(skills)]
    return subprocess.run(command, cwd=cwd, capture_output=True, text=True, check=False)


def events(skills: Path) -> list[dict]:
    log = skills / "events.jsonl"
    return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
