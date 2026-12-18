---
name: orchestrator
description: >-
  Use when asked to assess post-quantum migration or inventory cryptography for repositories,
  GitHub or GitLab accounts, cloud SSH keys, SSH endpoints or clients. Runs each target's collector, then the
  evaluator, then the reporter from a target manifest.
---

# Run an assessment

The orchestrator runs jobs. Without a manifest, it first builds one through a
terminal menu on macOS or Linux and saves it in the output directory. For cloud
keys, choose **SSH keys** and select the cloud source directly.
See the [cloud collector guide](../cloud-ssh/SKILL.md) for sources, credentials, and replay formats.
Rerunning repeats every stage.

## Choose the model host

The repository review and the evaluator's research ask a model through the `claude` or
`codex` CLI. Set `MTP_MODEL_HOST` to `claude` or `codex` (and optionally `MTP_MODEL` and `MTP_EFFORT`) before
running. When running as a plugin, set it to the agent you are running in: `claude` in Claude
Code, `codex` in Codex. Without it, a run inside Claude Code uses `claude`, and otherwise the
one CLI that is installed is used. If both are installed, the interactive menu asks which
one to use before collecting; manifest-driven runs require `MTP_MODEL_HOST`.

## Run as a plugin

Run every command from the plugin root, two directories above this file, so that `skills/`,
`schemas/` and `lib/` resolve. Write the manifest in the user's working directory and pass
absolute paths for it and for the output directory:

```sh
MTP_MODEL_HOST=claude uv run --frozen --project skills/orchestrator \
  python skills/orchestrator/scripts/orchestrate.py --manifest /abs/path/targets.json \
  --out /abs/path/assessment
```

Tell the user where `report.pdf` is.

## Keep the user informed

Every stage prints Markdown progress on stderr: a `##` heading per stage, a bullet per step,
`[i/n]` counters for long loops, warnings as `> **Warning:**` quotes, a summary table and a
`**Done:**` line. Collecting a repository and researching products can take many minutes.

- Start the run in the background and follow its output, instead of waiting on one silent
  tool call.
- As new progress lines arrive, relay them to the user in your own message as Markdown: the
  current stage, counts so far and any warning. Summarize long `[i/n]` runs ("reviewed 30 of
  54 files") rather than pasting every line, and never paste raw tool output or JSON.
- When the run ends, show the verdict table and the output table, then point to
  `report.pdf`. If a stage failed, quote its error and say whether rerunning can help (a
  model host out of credits will fail again until the user fixes it).

Set `MTP_PROGRESS=json` for one JSON object per line instead, or `quiet` for none.

## Command

```sh
uv run --frozen --project skills/orchestrator python skills/orchestrator/scripts/orchestrate.py \
  [--manifest targets.json] [--out assessment] [--research research.json] [--date YYYY-MM-DD] \
  [--jobs N] [--retries N]
```

1. Reads `{"targets": [{"id", "kind", ...}]}` ([schema](schemas/manifest.json)), or prompts for
   targets and saves that JSON when `--manifest` is omitted. It finds the
   collector for each kind in `skills/*/collector.json` and validates every target against that
   collector's target schema before running anything. It then checks required tokens, selected
   AWS CLI profiles, and local gcloud sign-in for all live targets. Missing setup stops the run
   before collection and prints shell commands to fix it. The interactive screen waits for Close.
2. Runs each collector as `uv run --frozen --project <skill> python <skill>/<command> --target
   FILE --out OUT/findings/<id>.json`. A failed process is retried `--retries` times (default 3).
   `--jobs` targets run at once (default 1).
3. Runs `evaluate.py questions`, then `research.py` (skipped when `--research` is given), then
   `evaluate.py assess`, writing `questions.json`, `research.json` and `assessment.json`.
4. Runs `report.py`, writing `report.pdf` and `cbom.cdx.json`, and prints their paths.

`scripts/stage.py collect|evaluate|report` runs one stage. `--skills DIR` selects another
skills root.

## Register a collector

Add `collector.json` to the skill ([schema](schemas/collector.json)):

```json
{"id": "github-ssh", "kinds": ["github-user"], "command": "scripts/collect.py",
 "targetSchema": "schemas/targets.json"}
```

The command reads `--target FILE` and writes `--out FILE`, exiting nonzero on failure.
Exit status 3 means retrying cannot help (for example, the model host is out of credits); the
orchestrator then stops at once instead of retrying.
