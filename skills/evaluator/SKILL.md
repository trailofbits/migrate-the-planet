---
name: evaluator
description: >-
  Use when collector findings.json files need a post-quantum assessment: list the product and
  service questions, research them, and write assessment.json for the reporter.
---

# Evaluate cryptographic uses

The evaluator reads collector `findings.json` files and its fixed knowledge in
`assets/reference.json`, and writes `assessment.json` (`schemas/assessment.schema.json`) with
every verdict, basis fact and sentence the report prints. The rules are in
`docs/design/pipeline.md`, **Evaluator**. Sentence templates are in `assets/text.md`.
When the inputs include a GitHub user or organization, `githubSshKeyExchange` saves the
per-machine hybrid key exchange guide for the report appendix. It is `null` for other targets.

Run from this directory with Python 3.13 and `uv`.

1. List the product and service questions that no use answers with observed support. Each
   question lists the uses that raised it (titles, algorithms, operations):

   ```sh
   uv run --frozen python scripts/evaluate.py questions FINDINGS... --out questions.json
   ```

2. Research each question on the web with the configured model host (`MTP_MODEL_HOST`:
   `claude` or `codex`; official sources, exact quotes, bare minimum versions). An answer is
   `supported`, or `unsupported` with a plain note and the official page to follow (`watch`)
   when no source documents post-quantum support:

   ```sh
   uv run --frozen python scripts/research.py --questions questions.json --date YYYY-MM-DD \
     --out research.json
   ```

3. Assess. Every question must have an answer; options must be `reference.algorithms` keys.
   After the deterministic verdicts, the model host (no web) writes one plain sentence per
   use on what needs migration (`assets/sentence-prompt.md`, batches of 20). Sentences that
   fail the checks in `scripts/writer.py` are sent back twice, then replaced by a template.

   ```sh
   uv run --frozen python scripts/evaluate.py assess FINDINGS... --research research.json \
     --date YYYY-MM-DD --out assessment.json
   ```

Each step validates its output against its schema before writing and exits nonzero with a
message on invalid input. Rerun a failed step; there is no resume state.

Example: `../../docs/examples/pipeline/` holds findings, research and the expected verdicts.

## Progress

The script prints Markdown progress on stderr (`MTP_PROGRESS=json` or `quiet` to change it).
Relay it to the user as Markdown in your own words, as the orchestrator skill describes,
rather than showing raw tool output.
