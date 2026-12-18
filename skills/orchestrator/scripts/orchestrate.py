"""Run every collector in a manifest, then the evaluator over all findings, then the reporter."""

import argparse
import os
import sys
from pathlib import Path

import interactive
import jobs
import preflight
import progress
from run_ui import RunApp


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(description=__doc__, parents=[jobs.common_options()])
    top.add_argument("--manifest", type=Path, help="targets JSON; omit for the interactive menu")
    top.add_argument("--out", type=Path, default=Path("assessment"))
    jobs.evaluation_options(top)
    top.add_argument("--jobs", type=jobs.count(1), default=1, help="targets collected at once")
    top.add_argument("--retries", type=jobs.count(0), default=3, help="retries per collector")
    return top


def interactive_command(args: argparse.Namespace) -> list[str]:
    command = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--manifest",
        str(args.manifest),
        "--out",
        str(args.out),
        "--skills",
        str(args.skills),
        "--date",
        args.date,
        "--jobs",
        str(args.jobs),
        "--retries",
        str(args.retries),
    ]
    if args.research is not None:
        command += ["--research", str(args.research)]
    return command


def run(args: argparse.Namespace) -> None:
    collectors = jobs.discover(args.skills)
    if args.manifest is None:
        args.manifest, host, args.out = interactive.create_manifest(args.out, collectors)
        if host:
            os.environ["MTP_MODEL_HOST"] = host
        app = RunApp(interactive_command(args), args.out)
        app.run()
        if app.returncode == 130:
            raise KeyboardInterrupt
        if app.returncode == preflight.EXIT_STATUS:
            raise preflight.PrerequisiteError(
                "the audit stopped before collection; see the setup commands on the run screen"
            )
        if app.returncode != 0:
            raise jobs.JobError("the audit failed; see the run screen for the stage error")
        print(f"Assessment: {args.out / 'assessment.json'}")
        print(f"Report: {args.out / 'report.pdf'}")
        print(f"CBOM: {args.out / 'cbom.cdx.json'}")
        return
    targets = jobs.load_manifest(args.manifest, collectors)
    preflight.check([target for target, _ in targets])
    names = ", ".join(f"`{target['id']}`" for target, _ in targets)
    progress.stage(f"Post-quantum assessment of {len(targets)} targets: {names}")
    findings = jobs.collect_all(targets, args.out / "findings", args.jobs, args.retries)
    assessment = jobs.evaluate(args.skills, findings, args.out, args.date, args.research)
    jobs.report(args.skills, assessment, args.out)
    print(f"Assessment: {assessment}")
    jobs.summarize(args.out, findings)


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        run(args)
    except KeyboardInterrupt:
        print("Audit cancelled", file=sys.stderr)
        return 130
    except preflight.PrerequisiteError as error:
        print(f"orchestrate: {error}", file=sys.stderr)
        return preflight.EXIT_STATUS
    except jobs.JobError as error:
        print(f"orchestrate: {error}", file=sys.stderr)
        return 1
    except interactive.Cancelled:
        print("Audit cancelled")
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
