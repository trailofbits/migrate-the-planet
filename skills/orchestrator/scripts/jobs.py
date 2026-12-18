"""Discover collectors and run the pipeline's jobs: collect, evaluate and report."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

import progress
from jsonschema import exceptions, validators

SCHEMAS = Path(__file__).resolve().parents[1] / "schemas"
SKILLS = Path(__file__).resolve().parents[2]


# A collector exits with this status when retrying cannot help, e.g. its model host is out of
# credits or not logged in.
PERMANENT_FAILURE = 3


class JobError(Exception):
    """A problem the operator must fix before running again."""


@dataclass(frozen=True)
class Collector:
    id: str
    skill: Path
    command: str
    validator: Any


Job = tuple[dict, Collector]


def read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError) as error:
        raise JobError(f"Cannot read {path}: {error}") from error


def schema_validator(path: Path) -> Any:
    schema = read_json(path)
    cls = validators.validator_for(schema)
    try:
        cls.check_schema(schema)
    except exceptions.SchemaError as error:
        raise JobError(f"{path} is not a valid JSON Schema: {error.message}") from error
    return cls(schema)


def check(instance: Any, validator: Any, label: str) -> None:
    error = exceptions.best_match(validator.iter_errors(instance))
    if error is not None:
        raise JobError(f"{label} is invalid at {error.json_path}: {error.message}")


def skill_file(skill: Path, relative: str, descriptor: Path) -> Path:
    path = (skill / relative).resolve()
    if not path.is_relative_to(skill.resolve()) or not path.is_file():
        raise JobError(f"{descriptor} names {relative}, which is not a file inside {skill}")
    return path


def discover(skills: Path) -> dict[str, Collector]:
    """Map each target kind to the collector that declares it in `skills/*/collector.json`."""
    descriptor_schema = schema_validator(SCHEMAS / "collector.json")
    found: dict[str, Collector] = {}
    for path in sorted(skills.glob("*/collector.json")):
        descriptor = read_json(path)
        check(descriptor, descriptor_schema, str(path))
        skill = path.parent
        skill_file(skill, descriptor["command"], path)
        target_schema = skill_file(skill, descriptor["targetSchema"], path)
        collector = Collector(
            descriptor["id"], skill, descriptor["command"], schema_validator(target_schema)
        )
        for kind in descriptor["kinds"]:
            if kind in found:
                raise JobError(f"Kind {kind!r} is declared by {found[kind].id} and {collector.id}")
            found[kind] = collector
    return found


def validate_manifest(manifest: Any, collectors: dict[str, Collector], label: str) -> list[Job]:
    """Pair every target with its collector after checking all of them."""
    check(manifest, schema_validator(SCHEMAS / "manifest.json"), label)
    ids = [target["id"] for target in manifest["targets"]]
    repeated = sorted({value for value in ids if ids.count(value) > 1})
    if repeated:
        raise JobError(f"{label} repeats target IDs: {', '.join(repeated)}")
    jobs = []
    for target in manifest["targets"]:
        collector = collectors.get(target["kind"])
        if collector is None:
            available = ", ".join(sorted(collectors)) or "none"
            raise JobError(
                f"No collector for kind {target['kind']!r} (target {target['id']!r}). "
                f"Available kinds: {available}"
            )
        check(target, collector.validator, f"Target {target['id']!r}")
        jobs.append((target, collector))
    return jobs


def load_manifest(path: Path, collectors: dict[str, Collector]) -> list[Job]:
    jobs = validate_manifest(read_json(path), collectors, str(path))
    return [
        ({**target, "path": str((path.parent / target["path"]).resolve())}, collector)
        if target["kind"] in ("github-repository", "local-repository") and "path" in target
        else (target, collector)
        for target, collector in jobs
    ]


def run_skill(skill: Path, script: str, *args: str | Path) -> int:
    """Run a skill script in its own locked environment; its output goes to stderr."""
    if not (skill / script).is_file():
        raise JobError(f"Missing {skill / script}")
    uv = shutil.which("uv")
    if uv is None:
        raise JobError("uv is not on PATH")
    command = [uv, "run", "--frozen", "--project", str(skill), "python", str(skill / script)]
    # Each skill has its own environment; an inherited VIRTUAL_ENV only makes uv warn.
    env = {k: v for k, v in os.environ.items() if k != "VIRTUAL_ENV"}
    # Keep the team token out of evaluator and reporter subprocesses.
    if skill.name != "cloud-ssh":
        env.pop("DIGITALOCEAN_TOKEN", None)
    result = subprocess.run([*command, *map(str, args)], stdout=sys.stderr, env=env, check=False)
    return result.returncode


def run_stage(skill: Path, script: str, *args: str | Path) -> None:
    status = run_skill(skill, script, *args)
    if status:
        raise JobError(f"{skill.name}/{script} failed with exit status {status}")


def collect(target: dict, collector: Collector, out: Path, retries: int) -> Path:
    """Run one collector, retrying a failed process up to `retries` times."""
    out.parent.mkdir(parents=True, exist_ok=True)
    attempts = retries + 1
    with tempfile.TemporaryDirectory() as temp:
        target_file = Path(temp) / "target.json"
        target_file.write_text(json.dumps(target, indent=2) + "\n")
        for attempt in range(1, attempts + 1):
            out.unlink(missing_ok=True)
            status = run_skill(
                collector.skill, collector.command, "--target", target_file, "--out", out.resolve()
            )
            if status == 0 and out.is_file():
                return out
            if status == PERMANENT_FAILURE:
                raise JobError(
                    f"{collector.id} failed for target {target['id']!r} and reports that "
                    "retrying cannot help (exit status 3); see its error above"
                )
            reason = f"exit status {status}" if status else "no output file"
            progress.warn(
                f"{collector.id} failed for target {target['id']!r} "
                f"({reason}, attempt {attempt}/{attempts})"
            )
    raise JobError(f"{collector.id} failed for target {target['id']!r} after {attempts} attempts")


def collect_all(jobs: list[Job], findings: Path, workers: int, retries: int) -> list[Path]:
    """Collect distinct targets concurrently and stop at the first target that keeps failing."""
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(collect, target, collector, findings / f"{target['id']}.json", retries)
            for target, collector in jobs
        ]
        try:
            return [future.result() for future in futures]
        except JobError:
            for future in futures:
                future.cancel()
            raise


def evaluate(
    skills: Path, findings: list[Path], out: Path, day: str, research: Path | None
) -> Path:
    """Write questions, research (unless supplied) and the assessment into `out`."""
    evaluator = skills / "evaluator"
    out.mkdir(parents=True, exist_ok=True)
    questions = out / "questions.json"
    run_stage(evaluator, "scripts/evaluate.py", "questions", *findings, "--out", questions)
    if research is not None:
        progress.step(f"Reusing the research answers in `{research}`")
    else:
        research = out / "research.json"
        run_stage(
            evaluator,
            "scripts/research.py",
            *("--questions", questions, "--date", day, "--out", research),
        )
    assessment = out / "assessment.json"
    run_stage(
        evaluator,
        "scripts/evaluate.py",
        *("assess", *findings, "--research", research, "--date", day, "--out", assessment),
    )
    return assessment


def report(skills: Path, assessment: Path, out: Path) -> None:
    run_stage(skills / "reporter", "scripts/report.py", assessment, "--out", out)
    print(f"Report: {out / 'report.pdf'}")
    print(f"CBOM: {out / 'cbom.cdx.json'}")


def summarize(out: Path, findings: list[Path]) -> None:
    """Tell the person running the assessment where every output is."""
    rows = [["Findings", ", ".join(f"`{path}`" for path in findings)]]
    for label, name in (("Research", "research.json"), ("Assessment", "assessment.json")):
        if (out / name).is_file():
            rows.append([label, f"`{out / name}`"])
    rows += [["Report", f"`{out / 'report.pdf'}`"], ["CBOM", f"`{out / 'cbom.cdx.json'}`"]]
    progress.table(["Output", "Path"], rows)
    progress.done("the assessment is complete")


def count(minimum: int):
    def parse(text: str) -> int:
        value = int(text)
        if value < minimum:
            raise argparse.ArgumentTypeError(f"must be at least {minimum}")
        return value

    return parse


def iso_date(text: str) -> str:
    try:
        return date.fromisoformat(text).isoformat()
    except ValueError as error:
        raise argparse.ArgumentTypeError("use YYYY-MM-DD") from error


def common_options() -> argparse.ArgumentParser:
    options = argparse.ArgumentParser(add_help=False)
    options.add_argument("--skills", type=Path, default=SKILLS, help="installed skills root")
    return options


def evaluation_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--research", type=Path, help="reuse these research answers")
    parser.add_argument("--date", type=iso_date, default=date.today().isoformat())
