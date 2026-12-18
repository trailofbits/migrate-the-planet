"""Have the model write one plain-language migration sentence per use, with checks."""

import json
import re
from concurrent.futures import ThreadPoolExecutor, as_completed

import model_host
import progress
from common import ASSETS, SCHEMAS, fail, load_json

PROMPT = ASSETS / "sentence-prompt.md"
BATCH = 20
RETRIES = model_host.RETRIES
MAX_WORDS = 40
# Findings fields whose vocabulary values must never reach the report.
LABEL_FIELDS = ("feature", "primitive", "operation", "assetType", "protocol")
SENTENCE_END = re.compile(r"[.!?](?:\s|$)")
CODE = re.compile(r"`([^`]*)`")


def labels() -> set[str]:
    """Vocabulary values from the findings schema that the report must not print."""
    found = {"unknown"}

    def walk(node: object, key: str | None = None) -> None:
        if isinstance(node, dict):
            if key in LABEL_FIELDS and "enum" in node:
                found.update(node["enum"])
            for k, v in node.items():
                walk(v, k)
        elif isinstance(node, list):
            for v in node:
                walk(v, key)

    walk(load_json(SCHEMAS / "findings.schema.json"))
    return found


LABELS = labels()


def leaks(text: str) -> list[str]:
    """Internal labels in report text: `unknown`, verdict fields, feature names, code labels."""
    found = []
    if re.search(r"\bunknown\b", text, re.IGNORECASE):
        found.append("unknown")
    if re.search(r"post-?quantum\s*:\s*(no|yes)|\bpostQuantum\b", text, re.IGNORECASE):
        found.append("a verdict field")
    found += [f"`{c}`" for c in CODE.findall(text) if c in LABELS]
    plain = CODE.sub("", text)
    found += [
        label
        for label in sorted(LABELS)
        if "-" in label and re.search(rf"(?<![\w-]){re.escape(label)}(?![\w-])", plain)
    ]
    return found


def problems(sentence: object, brief: dict) -> list[str]:
    """Why a written sentence cannot be printed; empty when it can."""
    if not isinstance(sentence, str) or not sentence.strip():
        return ["no sentence was written"]
    found = []
    if len(SENTENCE_END.findall(sentence.strip())) != 1 or not sentence.strip().endswith("."):
        found.append("write exactly one sentence that ends with a period")
    if len(sentence.split()) > MAX_WORDS:
        found.append(f"use at most {MAX_WORDS} words")
    found += [f"do not print the internal label {label}" for label in leaks(sentence)]
    found += contradictions(sentence, brief)
    return found


def contradictions(sentence: str, brief: dict) -> list[str]:
    """Checks that the sentence agrees with the evaluator's verdict."""
    text = sentence.lower()
    secure = "already post-quantum secure" in text
    must = re.search(r"\band (needs|need|must) (to )?be migrated", text)
    if brief["verdict"] == "No":
        found = []
        if secure or "could not be determined" in text:
            found.append("the use is not post-quantum secure; say so")
        if "migrat" not in text:
            found.append("say that it needs to be migrated")
        if not any(n.lower() in text for n in brief["names"]):
            found.append("name the vulnerable algorithm")
        return found
    if brief["verdict"] == "Yes":
        negated = re.search(r"\bnot (post-)?quantum", text)
        return ["the use is already post-quantum secure; say so"] if negated or must else []
    return ["the post-quantum status could not be determined; say so"] if secure or must else []


def ask(prompt: bytes) -> tuple[object, str | None]:
    """The model's reply, or None and why it is unusable when a retry may help."""
    try:
        return model_host.ask(prompt), None
    except model_host.HostTimeout as error:
        return None, str(error)
    except model_host.HostError as error:
        fail(f"Writing migration sentences failed: {error}")
    except ValueError as error:
        return None, f"the reply was not JSON ({error})"


def request(briefs: list[dict], feedback: dict[str, list[str]] | None, previous: object) -> bytes:
    uses = {b["id"]: b["prompt"] for b in briefs}
    prompt = PROMPT.read_bytes() + b"\n\nUses (JSON):\n" + json.dumps(uses).encode()
    if feedback:
        prompt += b"\n\nYour previous reply:\n" + json.dumps(previous).encode()
        prompt += b"\n\nFix these problems and reply for these uses only:\n"
        prompt += json.dumps(feedback).encode()
    return prompt


def batch(briefs: list[dict]) -> tuple[dict[str, str], int]:
    """Sentences for one batch, and how many fell back to the template."""
    written: dict[str, str] = {}
    pending, feedback, previous = briefs, None, None
    for _ in range(1 + RETRIES):
        reply, error = ask(request(pending, feedback, previous))
        replies = reply.get("sentences") if isinstance(reply, dict) else None
        if not isinstance(replies, dict):
            replies = {}
            error = error or 'the reply must be {"sentences": {use id: sentence}}'
        feedback = {}
        for brief in pending:
            sentence = replies.get(brief["id"])
            found = [error] if error and sentence is None else problems(sentence, brief)
            if found:
                feedback[brief["id"]] = found
            else:
                written[brief["id"]] = sentence.strip()
        pending = [b for b in pending if b["id"] in feedback]
        previous = reply
        if not pending:
            break
    for brief in pending:
        written[brief["id"]] = brief["fallback"]
    return written, len(pending)


def write(briefs: list[dict], jobs: int = 4) -> dict[str, str]:
    """One checked migration sentence per use id, written in batches of about BATCH uses."""
    if not briefs:
        return {}
    batches = [briefs[i : i + BATCH] for i in range(0, len(briefs), BATCH)]
    try:
        who = model_host.describe()
    except model_host.HostError as error:
        fail(f"Writing migration sentences failed: {error}")
    progress.step(f"Writing migration sentences for {len(briefs)} uses with {who}")
    sentences, fallbacks = {}, 0
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        futures = [pool.submit(batch, b) for b in batches]
        for count, future in enumerate(as_completed(futures), 1):
            written, fell_back = future.result()
            sentences |= written
            fallbacks += fell_back
            progress.item(count, len(batches), f"migration sentences for {len(written)} uses")
    if fallbacks:
        progress.warn(f"{fallbacks} of {len(briefs)} migration sentences use the fixed template")
    return sentences
