# Interactive audits on macOS and Linux

The setup menu runs in a macOS or Linux terminal when you start `mtp` or
`mtp run` without `--manifest`. Install Python 3.13 and `uv`, sign in to the
Claude or Codex CLI, then run from the repository root:

```sh
uv sync --frozen
uv run --frozen mtp
```

The menu requires an interactive terminal. For scripts or other environments,
[run with a target manifest](cli.md) instead.

## Choose targets

Start with **Code repository** or **SSH keys**:

- **Code repository:** Enter a GitHub URL or a local Git checkout directory. A local
  checkout needs no GitHub remote; commit the files you want scanned first.
- **SSH keys** lists each available target type directly. For GitHub and GitLab
  accounts, groups, and projects, enter the name or path first, then choose the
  member scope if prompted. Selecting an SSH endpoint adds it immediately.
  For cloud sources, enter the target name and follow the
  [cloud SSH setup](cloud-ssh.md) instructions.

**Selected targets** starts empty. After you enter a target’s details, the picker
opens again with that target listed below it. Choose another target type to add
to the list, or select a listed target to edit or remove it. The menu generates
IDs from target names and numbers repeated IDs.

**Start audit** becomes available next to **Cancel** when the list has at least
one target. Press Up from the first picker option to reach **Start audit**.
Press Return to start the audit. If you need to choose a model host, the audit
starts as soon as you select one.

Use any arrow key to move through choices and buttons. Press Return to select
the highlighted item. In a text field, Left and Right move the cursor, Down
moves to the buttons, and Return submits the value. Type to replace a selected
default, or use a movement shortcut to edit it.

| Text field shortcut | Action |
| --- | --- |
| Ctrl-A / Ctrl-E | Move to the start / end of the line |
| Ctrl-B / Ctrl-F | Move back / forward one character |
| Alt-B / Alt-F or Ctrl-Left / Ctrl-Right | Move back / forward one word |
| Ctrl-H / Ctrl-D | Delete the previous / next character |
| Ctrl-U / Ctrl-K | Cut to the start / end of the line |
| Ctrl-W / Alt-D | Cut the previous / next word |
| Ctrl-Y | Insert the last text cut with these shortcuts |

Cut shortcuts act on selected text first. They leave the system clipboard unchanged.

To read long target details, press Up from the first menu item. Use Up and Down
to scroll, then press Right to return to the menu.

Esc on the main picker exits without saving. On other setup screens, Esc goes
back one step. Press Ctrl-C to exit from any setup screen.

## Access and model selection

The menu checks whether `GH_TOKEN` and `GITLAB_TOKEN` contain values. It does not
contact a provider to test them during setup. Public or limited runs can proceed
without optional tokens; the menu warns about the resulting visibility gap.
`GH_TOKEN` is required for a GitHub organization's **All token-visible members**
scope. For GitLab groups and projects, **Include inherited/invited** includes
members visible to the request. Live DigitalOcean capture needs
`DIGITALOCEAN_TOKEN`; see [cloud SSH setup](cloud-ssh.md).

Before collecting any target, the audit checks required tokens, explicitly selected AWS CLI
profiles, and local gcloud sign-in for live OS Login capture. If setup is missing, the audit
screen lists commands to run in the launching shell and waits for **Close**. Saved cloud exports
need no provider credentials. Token validity and provider permissions are checked during capture.

If both model CLIs are installed and no host is configured, choose Codex or Claude
after selecting **Start audit**. Press Esc at the model prompt to return to the
picker with your targets intact.

The default output directory is `assessment/`. To use another directory, start
with `uv run --frozen mtp --out DIR`. If the directory already exists, a warning
appears at the bottom of the picker because a run can replace assessment files there.

## Saved targets and results

The menu saves a validated manifest as `assessment/targets.json`, or in the output
directory you chose. If the name exists, it uses `targets-2.json`, `targets-3.json`,
and so on. Local paths in the saved manifest are absolute so you can reuse it.
Before the audit starts, `mtp` prints the saved path and a `mtp run --manifest`
command.

After launch, the run screen shows the current stage, elapsed time, time since the
last update, and an event log. Output paths appear in the log. When the audit
finishes, use Left and Right to reach **Open report**, **Open output folder**,
or **Close**, then press Return. Up and Down scroll the log and move to the
actions at either end. A run started with `--manifest` uses regular command-line
progress instead of these screens.

On Linux, the open actions use `xdg-open`. If it is unavailable, use the paths
printed in the log to open the files manually.

During or after a run, drag to select text and press **Y** to copy it. **Ctrl-C**
copies a selection too. With nothing selected, **Ctrl-C** stops the audit or
closes the results. **Ctrl-Q** stops or closes even when text is selected.
