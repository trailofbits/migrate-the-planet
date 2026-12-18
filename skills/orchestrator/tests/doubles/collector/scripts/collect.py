"""Collector double: logs each attempt, fails as often (and with the status) the target asks."""

import argparse
import json
import sys
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1]
EVENTS = SKILL.parent / "events.jsonl"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    target = json.loads(args.target.read_text())
    counter = SKILL.parent / f"attempts-{target['id']}"
    attempt = int(counter.read_text()) + 1 if counter.exists() else 1
    counter.write_text(str(attempt))
    event = {"stage": "collect", "skill": SKILL.name, "target": target["id"], "attempt": attempt}
    with EVENTS.open("a") as log:
        print(json.dumps(event), file=log)
    if attempt <= target.get("failures", 0):
        print(f"collector double: planned failure {attempt}", file=sys.stderr)
        raise SystemExit(target.get("exit", 1))
    args.out.write_text(json.dumps({"target": target}) + "\n")


if __name__ == "__main__":
    main()
