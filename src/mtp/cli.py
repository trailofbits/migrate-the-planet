"""Run the assessment pipeline or one of its stages through the orchestrator skill."""

import argparse
import os
import subprocess
import sys
from pathlib import Path

BUNDLED_SKILLS = Path(__file__).resolve().parents[2] / "skills"


def skills_directory() -> Path:
    value = os.environ.get("MTP_SKILLS_DIR")
    return Path(value).expanduser().resolve() if value else BUNDLED_SKILLS


def model_options(cmd: argparse.ArgumentParser) -> None:
    cmd.add_argument(
        "--model-host",
        choices=("claude", "codex"),
        help="CLI that reviews code and researches products (default: MTP_MODEL_HOST, "
        "then claude inside Claude Code, then the one installed)",
    )
    cmd.add_argument(
        "--model",
        help="model for the host (default: MTP_MODEL, else claude-opus-5-5 for claude "
        "and Codex's configured model for codex)",
    )
    cmd.add_argument(
        "--effort",
        help="thinking level (default: MTP_EFFORT, else high for claude and low for codex)",
    )


def evaluation_options(cmd: argparse.ArgumentParser) -> None:
    cmd.add_argument("--research", help="reuse these research answers")
    cmd.add_argument("--date", metavar="YYYY-MM-DD")


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(
        prog="mtp",
        description="Assess post-quantum migration.",
        epilog="Run mtp without a command to choose audit targets in a macOS or Linux terminal.",
    )
    top.add_argument(
        "--progress",
        choices=("markdown", "json", "quiet"),
        help="progress messages on stderr (default: MTP_PROGRESS or markdown)",
    )
    top.add_argument(
        "--out", default="assessment", help="output directory for mtp without a command"
    )
    sub = top.add_subparsers(dest="command")
    run = sub.add_parser("run", help="collect every target, evaluate and report")
    run.add_argument("--manifest", help="targets JSON; omit to choose targets interactively")
    run.add_argument(
        "--out", default=argparse.SUPPRESS, help="output directory (default: assessment)"
    )
    evaluation_options(run)
    model_options(run)
    run.add_argument("--jobs")
    collect = sub.add_parser("collect", help="run one target's collector")
    collect.add_argument("--manifest", required=True)
    collect.add_argument("--target", required=True, metavar="ID")
    collect.add_argument("--out", required=True)
    model_options(collect)
    evaluate = sub.add_parser("evaluate", help="assess findings files")
    evaluate.add_argument("findings", nargs="+")
    evaluate.add_argument("--out", required=True)
    evaluation_options(evaluate)
    model_options(evaluate)
    report = sub.add_parser("report", help="render an assessment")
    report.add_argument("assessment")
    report.add_argument("--out", required=True)
    top.set_defaults(manifest=None, out="assessment", research=None, date=None, jobs=None)
    return top


def options(args: argparse.Namespace, names: tuple[str, ...]) -> list[str]:
    values = {name: getattr(args, name) for name in names}
    return [part for name, value in values.items() if value for part in (f"--{name}", value)]


def arguments(args: argparse.Namespace) -> tuple[str, list[str]]:
    if args.command == "run":
        return "orchestrate.py", options(args, ("manifest", "out", "research", "date", "jobs"))
    if args.command == "collect":
        return "stage.py", ["collect", *options(args, ("manifest", "target", "out"))]
    if args.command == "evaluate":
        named = options(args, ("out", "research", "date"))
        return "stage.py", ["evaluate", *args.findings, *named]
    return "stage.py", ["report", args.assessment, *options(args, ("out",))]


def environment(args: argparse.Namespace) -> dict[str, str]:
    """Pass the model host, model and progress format to every stage as environment variables."""
    # Each skill has its own uv environment; an inherited VIRTUAL_ENV only makes uv warn.
    env = {k: v for k, v in os.environ.items() if k != "VIRTUAL_ENV"}
    choices = (
        ("model_host", "MTP_MODEL_HOST"),
        ("model", "MTP_MODEL"),
        ("effort", "MTP_EFFORT"),
        ("progress", "MTP_PROGRESS"),
    )
    for option, name in choices:
        if getattr(args, option, None):
            env[name] = getattr(args, option)
    return env


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.command is None:
        args.command = "run"
    skills = skills_directory()
    orchestrator = skills / "orchestrator"
    script, rest = arguments(args)
    command = ["uv", "run", "--frozen", "--project", str(orchestrator), "python"]
    command += [str(orchestrator / "scripts" / script), *rest, "--skills", str(skills)]
    try:
        return subprocess.run(command, env=environment(args), check=False).returncode
    except KeyboardInterrupt:
        return 130
    except OSError as error:
        print(f"mtp: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
