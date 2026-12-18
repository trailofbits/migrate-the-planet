"""Represent registrations, preserve source pointers and validate saved evidence."""

import json
from dataclasses import dataclass, field
from pathlib import Path

from jsonschema import Draft202012Validator

SKILL = Path(__file__).resolve().parents[1]
EXPORT_SCHEMA = SKILL / "schemas/exports.json"


@dataclass(frozen=True)
class Registration:
    owner: str
    key: str | None
    key_location: str
    evidence: tuple[tuple[str, str, str], ...] = ()
    context: dict | None = None
    algorithm: dict | None = None
    registry_name: str = field(kw_only=True)


def read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def validate(data: dict, schema: dict, label: str) -> None:
    error = next(Draft202012Validator(schema).iter_errors(data), None)
    if error is not None:
        raise ValueError(f"{label}: invalid JSON at {error.json_path} ({error.validator})")


def read_export(path: Path, kind: str) -> dict:
    data = read(path)
    schema = read(EXPORT_SCHEMA)
    schema["$ref"] = f"#/$defs/{kind}"
    validate(data, schema, str(path))
    return data


def pointer_token(value: str) -> str:
    return value.replace("~", "~0").replace("/", "~1")
