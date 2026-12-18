"""Evaluator double: logs its arguments and writes questions or an assessment."""

import argparse
import json
from pathlib import Path

EVENTS = Path(__file__).resolve().parents[2] / "events.jsonl"


def main() -> None:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="stage", required=True)
    questions = commands.add_parser("questions")
    questions.add_argument("findings", type=Path, nargs="+")
    questions.add_argument("--out", type=Path, required=True)
    assess = commands.add_parser("assess")
    assess.add_argument("findings", type=Path, nargs="+")
    assess.add_argument("--research", type=Path, required=True)
    assess.add_argument("--date", required=True)
    assess.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    event = {"stage": args.stage, "findings": [path.name for path in args.findings]}
    if args.stage == "assess":
        event |= {"research": str(args.research), "date": args.date}
    with EVENTS.open("a") as log:
        print(json.dumps(event), file=log)
    args.out.write_text(json.dumps(event) + "\n")


if __name__ == "__main__":
    main()
