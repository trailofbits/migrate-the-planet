"""Research double: logs its arguments and writes empty answers."""

import argparse
import json
from pathlib import Path

EVENTS = Path(__file__).resolve().parents[2] / "events.jsonl"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--questions", type=Path, required=True)
    parser.add_argument("--date", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    event = {"stage": "research", "questions": args.questions.name, "date": args.date}
    with EVENTS.open("a") as log:
        print(json.dumps(event), file=log)
    args.out.write_text(json.dumps({"answers": []}) + "\n")


if __name__ == "__main__":
    main()
