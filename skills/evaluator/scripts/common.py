"""Shared file, schema and text helpers for the evaluator scripts."""

import json
from pathlib import Path

from jsonschema import Draft202012Validator

ASSETS = Path(__file__).resolve().parents[1] / "assets"
SCHEMAS = Path(__file__).resolve().parents[3] / "schemas"


def fail(message: str):
    raise SystemExit(f"error: {message}")


def load_json(path: Path) -> object:
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError) as error:
        fail(f"cannot read {path}: {error}")


def validate(document: object, schema: Path, label: str) -> None:
    """Exit with every schema violation when the document does not match its schema."""
    validator = Draft202012Validator(json.loads(schema.read_text()))
    errors = sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path))
    if errors:
        details = "; ".join(f"/{'/'.join(map(str, e.absolute_path))}: {e.message}" for e in errors)
        fail(f"{label} does not match {schema.name}: {details}")


def write_json(path: Path, document: object) -> None:
    Path(path).write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n")


def load_text(path: Path = ASSETS / "text.md") -> dict[str, str]:
    """Read `## key` sections; each body, with its lines joined by spaces, is one template."""
    templates, key, lines = {}, None, []
    for line in path.read_text().splitlines() + ["## "]:
        if line.startswith("## "):
            if key:
                templates[key] = " ".join(lines)
            key, lines = line[3:].strip(), []
        elif key and line.strip():
            lines.append(line.strip())
    return templates
