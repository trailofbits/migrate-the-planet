"""Reporter double: logs its arguments and writes a placeholder PDF and CBOM."""

import argparse
import json
from pathlib import Path

EVENTS = Path(__file__).resolve().parents[2] / "events.jsonl"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("assessment", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    with EVENTS.open("a") as log:
        print(json.dumps({"stage": "report", "assessment": args.assessment.name}), file=log)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "report.pdf").write_bytes(b"%PDF-1.7 double\n")
    (args.out / "cbom.cdx.json").write_text(json.dumps({"bomFormat": "CycloneDX"}) + "\n")


if __name__ == "__main__":
    main()
