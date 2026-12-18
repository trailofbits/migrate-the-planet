# Collect DigitalOcean SSH keys

Capture reads one team's SSH key registry through `GET /v2/account/keys`. Repeat with that team's
token for each team you assess. [SSH keys API](https://docs.digitalocean.com/reference/api/reference/ssh-keys/)

## Get a team token

1. Select the team. Your team role must let you view SSH keys. **Resource Viewer** is sufficient.
   [Team roles](https://docs.digitalocean.com/platform/teams/roles/predefined/)
2. Open **Account → API → Tokens → Generate New Token**. Under **Custom Scopes**, select
   **View SSH keys** (`ssh_key:read`). The **Read Only** preset also works and covers more resources.
   [Create a token](https://docs.digitalocean.com/reference/api/create-personal-access-token/) ·
   [SSH key scope](https://docs.digitalocean.com/reference/api/scopes/ssh_key/read/)

## Run the collector

In the TUI, select **SSH keys → DigitalOcean team keys**. Enter the target name,
then choose **Capture live**.
For the CLI, save this as `digitalocean-targets.json` and replace the example team label.
The token selects the team. The name and scope are labels in the report and evidence.

```json
{
  "targets": [{
    "id": "digitalocean-team",
    "kind": "digitalocean-ssh-inventory",
    "name": "Example team",
    "capture": {"scope": "Example team", "directory": "evidence/digitalocean"}
  }]
}
```

From the repository root, enter the token at the masked prompt. For the TUI, replace the
last command with `uv run --frozen mtp`. Keep the token out of the manifest.

**Fish**

```fish
begin
    read --silent --local --export --prompt-str 'DigitalOcean token: ' DIGITALOCEAN_TOKEN
    and uv run --frozen mtp run --manifest digitalocean-targets.json --out assessment --model-host codex
end
```

**Bash or Zsh**

```bash
(
    printf 'DigitalOcean token: '
    IFS= read -r -s DIGITALOCEAN_TOKEN || exit 1
    printf '\n'
    export DIGITALOCEAN_TOKEN
    uv run --frozen mtp run --manifest digitalocean-targets.json --out assessment --model-host codex
)
```

Find the PDF at `assessment/report.pdf`. The capture directory printed by the collector holds the
native JSON pages and `replay.json`. Pass that replay manifest to `mtp run` for a token-free run.
See the [cloud collector guide](../SKILL.md#capture-live) for research options.

For HTTP 401, check the token or its expiration. For HTTP 403, check the team, role, and token scope.
