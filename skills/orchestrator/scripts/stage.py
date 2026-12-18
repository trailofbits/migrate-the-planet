"""Run one pipeline stage: a single collector, the evaluator or the reporter."""

import argparse
import sys
from pathlib import Path

import jobs
import preflight


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(description=__doc__)
    stages = top.add_subparsers(dest="stage", required=True)
    common = [jobs.common_options()]
    collect = stages.add_parser("collect", parents=common, help="run one target's collector")
    collect.add_argument("--manifest", type=Path, required=True)
    collect.add_argument("--target", required=True, metavar="ID")
    collect.add_argument("--out", type=Path, required=True, help="findings file")
    collect.add_argument("--retries", type=jobs.count(0), default=3)
    evaluate = stages.add_parser("evaluate", parents=common, help="assess findings")
    evaluate.add_argument("findings", type=Path, nargs="+")
    evaluate.add_argument("--out", type=Path, required=True, help="output directory")
    jobs.evaluation_options(evaluate)
    report = stages.add_parser("report", parents=common, help="render an assessment")
    report.add_argument("assessment", type=Path)
    report.add_argument("--out", type=Path, required=True, help="output directory")
    return top


def collect(args: argparse.Namespace) -> None:
    targets = jobs.load_manifest(args.manifest, jobs.discover(args.skills))
    selected = [job for job in targets if job[0]["id"] == args.target]
    if not selected:
        known = ", ".join(target["id"] for target, _ in targets)
        raise jobs.JobError(f"No target {args.target!r} in {args.manifest}. Targets: {known}")
    target, collector = selected[0]
    preflight.check([target])
    print(f"Findings: {jobs.collect(target, collector, args.out, args.retries)}")


def run(args: argparse.Namespace) -> None:
    if args.stage == "collect":
        collect(args)
    elif args.stage == "evaluate":
        assessment = jobs.evaluate(args.skills, args.findings, args.out, args.date, args.research)
        print(f"Assessment: {assessment}")
    else:
        jobs.report(args.skills, args.assessment, args.out)


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        run(args)
    except preflight.PrerequisiteError as error:
        print(f"stage: {error}", file=sys.stderr)
        return preflight.EXIT_STATUS
    except jobs.JobError as error:
        print(f"stage: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
