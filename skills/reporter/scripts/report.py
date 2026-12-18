"""Render a public-key migration PDF and the complete CycloneDX CBOM."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import progress
import typst
from cbom import ASSETS, SCHEMAS, load, project
from human_cbom import rows as human_cbom_rows
from jsonschema import Draft202012Validator


class ReportError(Exception):
    pass


PUBLIC_KEY_PRIMITIVES = frozenset({"public-key-encryption", "signature", "key-agreement", "kem"})


def public_key_use(use: dict[str, Any]) -> bool:
    """Keep findings whose saved verdict is about public-key cryptography."""
    alternatives = [
        row for row in use["basis"]["alternatives"] if row["primitive"] in PUBLIC_KEY_PRIMITIVES
    ]
    if use["postQuantum"] == "No":
        return any(row["postQuantum"] == "no" for row in alternatives)
    if use["postQuantum"] == "Unknown":
        return any(row["postQuantum"] == "unknown" for row in alternatives) or any(
            path["primitive"] in PUBLIC_KEY_PRIMITIVES for path in use["basis"]["paths"]
        )
    return bool(alternatives)


def report_summary(assessment: dict[str, Any], uses: list[dict[str, Any]]) -> list[list[dict]]:
    """Count only the saved verdicts printed in the public-key report."""
    vulnerable = sum(use["postQuantum"] == "No" for use in uses)
    unknown = sum(use["postQuantum"] == "Unknown" for use in uses)
    migration = "post-quantum migration"
    if vulnerable == 0:
        sentence = f"This assessment identified no public-key uses that require {migration}."
    elif vulnerable == 1:
        sentence = f"This assessment identified one public-key use that requires {migration}."
    else:
        sentence = f"This assessment identified {vulnerable} public-key uses requiring {migration}."
    if unknown == 1:
        sentence += " Additionally, one public-key use has an undetermined algorithm."
    elif unknown > 1:
        sentence += f" Additionally, {unknown} public-key uses have undetermined algorithms."
    summary = [[{"text": sentence, "url": None}]]
    # The evaluator's remaining paragraph is guidance for key agreement.
    if any(
        algorithm["primitive"] == "key-agreement"
        for use in uses
        for algorithm in use["cbom"]["algorithms"]
    ):
        summary.extend(assessment["summary"][1:])
    return summary


def report_view(assessment: dict[str, Any]) -> dict[str, Any]:
    visible = [
        (number, use) for number, use in enumerate(assessment["uses"], 1) if public_key_use(use)
    ]
    uses = [use for _, use in visible]
    finding_numbers = {
        source_number: report_number for report_number, (source_number, _) in enumerate(visible, 1)
    }
    return {
        **assessment,
        "uses": uses,
        "summary": report_summary(assessment, uses),
        "humanCbom": human_cbom_rows(assessment, finding_numbers),
    }


def read_assessment(path: Path) -> dict[str, Any]:
    """Load the evaluator's assessment and stop if it does not match its schema."""
    assessment = load(path)
    validator = Draft202012Validator(load(SCHEMAS / "assessment.schema.json"))
    error = next(iter(validator.iter_errors(assessment)), None)
    if error is not None:
        location = "/".join(map(str, error.absolute_path))
        raise ReportError(f"{path} /{location}: {error.message}")
    return assessment


def render_pdf(assessment: dict[str, Any]) -> bytes:
    """Compile the fixed Typst template with bundled fonts and the assessment as its input."""
    view = report_view(assessment)
    fonts = typst.Fonts(
        include_system_fonts=False, include_embedded_fonts=False, font_paths=[ASSETS / "fonts"]
    )
    try:
        pdf, warnings = typst.compile_with_warnings(
            ASSETS / "report.typ",
            root=ASSETS,
            font_paths=fonts,
            ignore_system_fonts=True,
            sys_inputs={"report": json.dumps(view, ensure_ascii=False)},
            format="pdf",
        )
    except typst.TypstError as error:
        raise ReportError(f"Typst could not typeset the report: {error}") from error
    if warnings:
        raise ReportError(f"Typst reported warnings: {warnings}")
    return pdf


def write_report(assessment_path: Path, out: Path) -> None:
    assessment = read_assessment(assessment_path)
    pdf = render_pdf(assessment)
    bom = project(assessment)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.pdf").write_bytes(pdf)
    (out / "cbom.cdx.json").write_bytes(bom)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("assessment", type=Path, help="assessment.json from the evaluator")
    parser.add_argument("--out", type=Path, required=True, help="directory for the outputs")
    args = parser.parse_args(argv)
    progress.stage("Write the report")
    try:
        write_report(args.assessment, args.out)
    except (ReportError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    progress.step(f"PDF report: `{args.out / 'report.pdf'}`")
    progress.step(f"CycloneDX 1.7 CBOM: `{args.out / 'cbom.cdx.json'}`")
    progress.done("report written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
