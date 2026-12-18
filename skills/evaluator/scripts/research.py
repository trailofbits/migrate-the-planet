"""Answer the evaluator's product and service questions with sourced web research."""

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import model_host
import progress
from common import ASSETS, SCHEMAS, fail, load_json, validate, write_json
from jsonschema import Draft202012Validator
from jsonschema.exceptions import best_match

PROMPT = ASSETS / "research-prompt.md"
KEY = ("kind", "name", "feature")
ANSWER = Draft202012Validator(
    load_json(SCHEMAS / "research.schema.json")["properties"]["answers"]["items"]
)


def attempt(question: dict, date: str, algorithms: list[str]) -> dict:
    """One research run for the question; ValueError when it does not answer that question."""
    setup = {"question": question, "date": date, "algorithms": algorithms}
    prompt = PROMPT.read_bytes() + b"\n\nQuestion (JSON):\n" + json.dumps(setup).encode()
    reply = model_host.ask(prompt, web=True)
    key = {k: question[k] for k in KEY}
    if not isinstance(reply, dict) or {k: reply.get(k) for k in KEY} != key:
        raise ValueError(f"it did not answer {key}")
    error = best_match(ANSWER.iter_errors(reply))
    if error is not None:
        where = "/".join(map(str, error.absolute_path))
        raise ValueError(f"the answer does not match the schema: /{where}: {error.message}")
    unknown = [o["algorithm"] for o in reply["options"] if o["algorithm"] not in algorithms]
    if unknown:
        raise ValueError(f"the answer names unknown algorithms {unknown}")
    return reply


def answer(question: dict, date: str, algorithms: list[str]) -> dict:
    """Research one question, restarting research that fails; the uses give the concrete need."""
    what = f"Research for {question['name']} `{question['feature']}`"
    try:
        return model_host.restarting(lambda: attempt(question, date, algorithms), what)
    except model_host.HostTimeout as error:
        fail(str(error))
    except model_host.HostError as error:
        fail(f"Research failed: {error}")
    except ValueError as error:
        fail(str(error))


def outcome(reply: dict) -> str:
    if reply["status"] != "supported":
        return "no documented post-quantum support"
    options = ", ".join(o["algorithm"] for o in reply["options"])
    versions = sorted({o["minVersion"] for o in reply["options"] if o["minVersion"]})
    return f"supports {options}" + (f" from {', '.join(versions)}" if versions else "")


def research(questions: list[dict], date: str, jobs: int = 4) -> dict:
    reference = load_json(ASSETS / "reference.json")
    algorithms = sorted(reference["algorithms"])
    try:
        who = model_host.describe()
    except model_host.HostError as error:
        fail(f"Research failed: {error}")
    progress.stage(f"Research {len(questions)} product and service questions with {who}")
    answers: list = [None] * len(questions)
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        pending = {pool.submit(answer, q, date, algorithms): i for i, q in enumerate(questions)}
        for count, future in enumerate(as_completed(pending), 1):
            i = pending[future]
            answers[i] = future.result()
            q = questions[i]
            message = f"{q['name']} `{q['feature']}`: {outcome(answers[i])}"
            progress.item(count, len(questions), message)
    document = {"schema": "mtp-research/1", "date": date, "answers": answers}
    validate(document, SCHEMAS / "research.schema.json", "research")
    return document


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--questions", type=Path, required=True)
    parser.add_argument("--date", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=4, help="questions researched at once")
    args = parser.parse_args(argv)
    questions = load_json(args.questions)
    validate(questions, SCHEMAS / "questions.schema.json", str(args.questions))
    document = research(questions["questions"], args.date, args.jobs)
    write_json(args.out, document)
    statuses = [a["status"] for a in document["answers"]]
    counts = ", ".join(f"{statuses.count(s)} {s}" for s in ("supported", "unsupported"))
    progress.done(f"{counts} in `{args.out}`")


if __name__ == "__main__":
    main(sys.argv[1:])
