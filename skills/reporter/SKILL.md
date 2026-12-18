---
name: reporter
description: >-
  Render the evaluator's assessment.json as the fixed PDF report and a CycloneDX 1.7 CBOM
  when an operator or orchestrator requests a report.
---

# Report an assessment

The reporter reads only `assessment.json` (`schemas/assessment.schema.json`). It prints the
assessment's descriptions, recommendations and verdicts as given. It never infers an algorithm
from prose or reassesses a verdict. The template in `assets/report.typ` supplies headings,
table headers, field labels and section intros.
The executive summary links to Appendix A, which groups each distinct algorithm and named
protocol from `uses[].cbom` into a human-readable CBOM. Its rows show recorded parameters and
roles; finding numbers link to the detailed uses. Algorithm rows with different parameters
stay separate, matching the CycloneDX component identities.
When `githubSshKeyExchange` is present, Appendix B prints its saved GitHub SSH connection
check and configuration example. The appendix is absent when that field is `null`.
Backtick spans in descriptions, recommendations and summary runs print in Roboto Mono without
the backticks; a lone backtick prints as given. A Markdown link `[text](https://…)` in the same
strings prints its text as a link in the report's link colour; a link to any other scheme prints
as given.

```sh
cd skills/reporter
uv run --frozen python scripts/report.py ASSESSMENT --out DIR
```

It writes `DIR/report.pdf` (Typst, bundled fonts only) and `DIR/cbom.cdx.json` (one
`cryptographic-asset` per distinct algorithm (name, family, its own primitive and parameters)
and named protocol, validated against
`assets/schemas/bom-1.7.schema.json`, byte-identical across runs).

## Progress

The script prints Markdown progress on stderr (`MTP_PROGRESS=json` or `quiet` to change it).
Relay it to the user as Markdown in your own words, as the orchestrator skill describes,
rather than showing raw tool output.
