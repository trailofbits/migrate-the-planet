# Run from a target manifest

A manifest lets `mtp` run without the interactive menu. Save a JSON file such as
`targets.json`:

```json
{
  "targets": [
    {"id": "algo", "kind": "github-repository", "repository": "trailofbits/algo"},
    {"id": "my-app", "kind": "local-repository", "repository": "My App", "path": "/path/to/my-app"},
    {"id": "example-user", "kind": "github-user", "username": "example-user"}
  ]
}
```

Run every stage from the repository root:

```sh
uv run --frozen mtp run --manifest targets.json --out assessment
```

The manifest path bypasses the menu. Before any collection, a run checks required tokens and
local AWS and gcloud setup for live targets, prints setup commands, and exits if access is
missing. Saved exports and optional public-only targets can still run without provider tokens.
Token validity and provider permissions are checked during capture. The output directory
defaults to `assessment/`. A run writes `findings/<id>.json` for each target,
`questions.json`, `research.json`, `assessment.json`, `report.pdf`, and
`cbom.cdx.json`. Pass `--research FILE` to reuse saved research answers.

For target fields and scopes, see the
[manifest schema](../skills/orchestrator/schemas/manifest.json) and the collector
guides for [repositories](../skills/repository-collector/SKILL.md),
[GitHub and GitLab SSH keys](../skills/github-ssh/SKILL.md), and
[cloud SSH keys](../skills/cloud-ssh/SKILL.md).

## Model host

Repository review and product research use a signed-in `claude` or `codex` CLI.
For a manifest run, select the host with `--model-host claude|codex` or
`MTP_MODEL_HOST` when both CLIs are installed. Otherwise `mtp` uses Claude inside
Claude Code, or the one installed CLI. Interactive setup offers a host choice when
both are installed.

`--model` and `--effort` override `MTP_MODEL` and `MTP_EFFORT`. Without
overrides, Claude uses `claude-opus-5-5` at `high`; Codex uses its configured
model at `low`. Progress messages identify the model and thinking level.

## Other commands

| Task | Command |
| --- | --- |
| Run every stage | `mtp run --manifest FILE [--out DIR] [--model-host claude|codex] [--research FILE] [--date YYYY-MM-DD] [--jobs N]` |
| Collect one target | `mtp collect --manifest FILE --target ID --out FILE` |
| Evaluate findings | `mtp evaluate FINDINGS... --out DIR` |
| Render an assessment | `mtp report ASSESSMENT --out DIR` |

Run `uv run --frozen mtp COMMAND --help` for every option. Put
`--progress markdown|json|quiet` before the command to select stderr progress
format. If the CLI is installed separately from this checkout, set
`MTP_SKILLS_DIR` to the absolute path of its skills directory.
