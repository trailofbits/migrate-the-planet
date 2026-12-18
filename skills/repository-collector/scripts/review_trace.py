"""Record what the model review did: every lead and its decision, each batch's turns and
inspections. The trace sits next to findings.json for measurement; no later stage reads it."""

import json
from pathlib import Path

import sensitive
from jsonschema import Draft202012Validator

SCHEMAS = Path(__file__).resolve().parents[3] / "schemas"
TRACE = Draft202012Validator(json.loads((SCHEMAS / "review-trace.schema.json").read_text()))


def path_for(findings: Path) -> Path:
    """`out/findings/algo.json` traces to `out/findings/algo.trace.json`."""
    return findings.with_name(f"{findings.stem}.trace.json")


def decisions(batch: dict, answer: dict | str) -> dict[str, tuple[str, str]]:
    """The status and reason of each lead in a batch; a failed batch leaves them unreviewed."""
    if isinstance(answer, str):
        return {lead["id"]: ("not-reviewed", answer) for lead in batch["leads"]}
    rows = {row["id"]: row for row in answer["leads"]}
    missing = ("not-reviewed", "no decision returned")
    return {
        lead["id"]: (rows[lead["id"]]["status"], rows[lead["id"]]["reason"])
        if lead["id"] in rows
        else missing
        for lead in batch["leads"]
    }


def batch_row(batch: dict, answer: dict | str, turns: list[dict]) -> dict:
    answered = isinstance(answer, dict)
    return {
        "components": batch["components"],
        "leads": [lead["id"] for lead in batch["leads"]],
        "hints": len(batch["hints"]),
        "outcome": "answered" if answered else "not-reviewed",
        "error": None if answered else answer,
        "uses": len(answer["uses"]) if answered else 0,
        "turns": turns,
    }


def screened(value: object) -> object:
    """Every string through the secret screen: model text and search arguments included."""
    if isinstance(value, str):
        return sensitive.redact_line(value)[0]
    if isinstance(value, list):
        return [screened(item) for item in value]
    if isinstance(value, dict):
        return {key: screened(item) for key, item in value.items()}
    return value


def build(target: dict, revision: str, graphed: bool, libraries: list, leads: list, results: list):
    """The validated trace for one run; results are review.review's (batch, answer, turns)."""
    where: dict[str, tuple[int, tuple[str, str]]] = {}
    for index, (batch, answer, _) in enumerate(results):
        for lead, decision in decisions(batch, answer).items():
            where[lead] = (index, decision)
    rows = []
    for lead in leads:
        index, (status, reason) = where.get(lead["id"], (None, ("hint", None)))
        keep = {key: lead[key] for key in ("id", "path", "line", "reasons", "role")}
        rows.append({**keep, "batch": index, "status": status, "reason": reason})
    document = screened(
        {
            "schema": "mtp-review-trace/1",
            "target": {"id": target["id"], "name": target["repository"], "revision": revision},
            "trailmark": graphed,
            "dependencies": libraries,
            "leads": rows,
            "batches": [batch_row(*result) for result in results],
        }
    )
    TRACE.validate(document)
    return document
