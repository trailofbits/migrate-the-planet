"""Build a validated target manifest through a macOS or Linux terminal menu."""

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import jobs
from terminal_ui import CANCEL, OUTPUT_WARNING, SetupApp, TargetPicker

CLOUD_KEYS = (
    ("aws-ssh-inventory", "AWS EC2 key pairs"),
    ("gcp-os-login-profile", "Google Cloud OS Login profile"),
    ("digitalocean-ssh-inventory", "DigitalOcean team keys"),
    ("gcp-ssh-directory", "Google Workspace Directory"),
    ("azure-ssh-inventory", "Azure Compute SSH keys"),
)
CLOUD_LABELS = dict(CLOUD_KEYS)
CLOUD_SCOPE_EXAMPLES = {
    "aws-ssh-inventory": "AWS sandbox / us-east-1",
    "digitalocean-ssh-inventory": "Example team",
    "azure-ssh-inventory": "Example Azure subscription",
}
CLOUD_CAPTURE_FIELDS = {
    "aws-ssh-inventory": (
        ("region", "AWS region", "us-east-1"),
        ("profile", "AWS CLI profile (optional)", "sandbox"),
        ("scope", "AWS account and region label", CLOUD_SCOPE_EXAMPLES["aws-ssh-inventory"]),
    ),
    "gcp-os-login-profile": (
        ("project", "Google Cloud project ID", "example-project"),
        ("account", "Signed-in gcloud account (optional)", "admin@example.test"),
    ),
    "digitalocean-ssh-inventory": (
        (
            "scope",
            "Team label for DIGITALOCEAN_TOKEN",
            CLOUD_SCOPE_EXAMPLES["digitalocean-ssh-inventory"],
        ),
    ),
}
CLOUD_EXPORT_FORMATS = {
    "aws-ssh-inventory": (("aws-ec2-key-pairs", "EC2 key pairs"),),
    "digitalocean-ssh-inventory": (("digitalocean-ssh-keys", "DigitalOcean team keys"),),
    "azure-ssh-inventory": (
        ("azure-ssh-public-keys", "SSH public key resources"),
        ("azure-virtual-machines", "Virtual machines"),
        ("azure-vm-scale-sets", "Virtual machine scale sets"),
    ),
}
SSH_ACCOUNTS = {
    "github-user": ("GitHub user", "username", "GitHub username"),
    "github-organization": ("GitHub organization", "organization", "GitHub organization"),
    "gitlab-user": ("Gitlab user", "username", "GitLab username"),
    "gitlab-group": ("Gitlab group", "group", "GitLab group path"),
    "gitlab-project": ("Gitlab project", "project", "GitLab project path"),
}
SSH_KEYS = (
    *((kind, label) for kind, (label, _, _) in SSH_ACCOUNTS.items()),
    ("github-endpoint", "GitHub SSH endpoint"),
    ("gitlab-endpoint", "GitLab SSH endpoint"),
    *CLOUD_KEYS,
)


class Cancelled(Exception):
    """The operator left the menu before starting an audit."""


class Back(Exception):
    """The operator wants to return to the preceding menu."""


_ACTIVE_UI: SetupApp | None = None


def terminal_ready() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def choose(
    title: str,
    choices: tuple[tuple[str, str], ...],
    *,
    back: bool = False,
    context: tuple[str, ...] = (),
    picker: TargetPicker | None = None,
) -> str:
    if _ACTIVE_UI is None:
        raise jobs.JobError("The audit menu is not active")
    answer = _ACTIVE_UI.request(
        "menu", title, options=choices, context=context, back=back, picker=picker
    )
    if answer is CANCEL:
        raise Cancelled
    if answer is None:
        raise Back if back else Cancelled
    _ACTIVE_UI.clear_notice()
    return answer


def ask(
    label: str,
    default: str = "",
    *,
    allow_blank: bool = False,
    example: str = "",
    prefill: bool = False,
    warning: str | None = None,
) -> str:
    if _ACTIVE_UI is None:
        raise jobs.JobError("The audit menu is not active")
    answer = _ACTIVE_UI.request(
        "input",
        label,
        default=default,
        placeholder=f"e.g. {example}" if example else "",
        initial=default if prefill or allow_blank or not example else "",
        warning=warning,
    )
    if answer is CANCEL:
        raise Cancelled
    if answer is None:
        raise Back
    value = answer.strip()
    if value == "/back":
        raise Back
    _ACTIVE_UI.clear_notice()
    return value if allow_blank else value or default


def notice(message: str) -> None:
    if _ACTIVE_UI is None:
        print(message)
    else:
        _ACTIVE_UI.show_notice(message)


def phase(step: int, label: str) -> None:
    if _ACTIVE_UI is not None:
        _ACTIVE_UI.set_phase(step, label)


def absolute_path(value: str) -> str:
    return str(Path(value).expanduser().resolve())


def ssh_choices(collectors: dict[str, jobs.Collector]) -> tuple[tuple[str, str], ...]:
    """List each available SSH target directly in the picker."""
    return tuple((kind, label) for kind, label in SSH_KEYS if kind in collectors)


def github_scope() -> str:
    phase(2, "Target details")
    if not os.environ.get("GH_TOKEN"):
        return "public"
    return choose(
        "GitHub scope (GH_TOKEN set)",
        (("public", "Public members"), ("token-visible", "All token-visible members")),
        back=True,
    )


def gitlab_scope() -> str:
    phase(2, "Target details")
    state = "token set" if os.environ.get("GITLAB_TOKEN") else "public only"
    return choose(
        f"GitLab scope ({state})",
        (("direct", "Direct members"), ("all-visible", "Include inherited/invited")),
        back=True,
    )


def target_kinds(collectors: dict[str, jobs.Collector]) -> tuple[tuple[str, str], ...]:
    choices = []
    if "github-repository" in collectors or "local-repository" in collectors:
        choices.append(("github-repository", "Code repository"))
    if ssh_choices(collectors):
        choices.append(("ssh", "SSH keys"))
    if not choices:
        raise jobs.JobError("No interactive audit kinds are available in this skills directory")
    return tuple(choices)


def github_name(value: str) -> str:
    for prefix in ("https://github.com/", "git@github.com:", "ssh://git@github.com/"):
        if value.startswith(prefix):
            return value.removeprefix(prefix).rstrip("/").removesuffix(".git")
    raise jobs.JobError("Enter a github.com repository URL or an existing local directory")


def check_local_checkout(path: Path) -> None:
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    try:
        head = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, env=env,
        )  # fmt: skip
        status = subprocess.run(
            ["git", "-C", str(path), "status", "--porcelain", "--untracked-files=no"],
            capture_output=True, text=True, check=False, env=env,
        )  # fmt: skip
    except OSError as error:
        raise jobs.JobError(f"Cannot check local Git checkout: {error}") from error
    if head.returncode or status.returncode:
        raise jobs.JobError("Local directory must be a Git checkout with at least one commit")
    if status.stdout.strip():
        raise jobs.JobError("Commit tracked changes in the local checkout before auditing it")


def local_repository_options(target: dict, source: str, current: dict | None) -> None:
    local = Path(source).expanduser()
    if not local.is_dir():
        raise jobs.JobError(f"Local directory does not exist: {source}")
    check_local_checkout(local)
    name = ask(
        "Project name for the report",
        current["repository"] if current and current.get("path") else local.resolve().name,
    )
    target.update(kind="local-repository", path=absolute_path(source), repository=name)


def github_repository_options(
    target: dict, source: str, collectors: dict[str, jobs.Collector], current: dict | None
) -> None:
    repository = github_name(source)
    candidate = {"id": "preview", "kind": "github-repository", "repository": repository}
    jobs.check(candidate, collectors["github-repository"].validator, "Repository URL")
    ref = ask("Git ref (optional; default HEAD)", current.get("ref", "") if current else "")
    target.update(kind="github-repository", repository=repository)
    if ref:
        target["ref"] = ref


def repository_options(
    target: dict, collectors: dict[str, jobs.Collector], current: dict | None = None
) -> None:
    default = ""
    if current:
        default = current.get("path") or f"https://github.com/{current['repository']}"
    while True:
        source = ask("Git repository URL or local directory", default)
        if not source:
            notice("Enter a GitHub URL or a local checkout directory, or press Esc to go back.")
            continue
        try:
            local = Path(source).expanduser()
            if local.is_dir() or source.startswith(("/", "./", "../", "~/")):
                local_repository_options(target, source, current)
            else:
                github_repository_options(target, source, collectors, current)
            return
        except Back:
            default = source
        except jobs.JobError as error:
            notice(f"{error}. Try the repository source again, or press Esc to go back.")


def cloud_export_path(default: str, filename: str) -> str:
    while True:
        value = ask("Path to saved JSON export", default, example=f"~/cloud-ssh/exports/{filename}")
        if value and (path := Path(value).expanduser()).is_file():
            return str(path.resolve())
        notice("Enter a path to an existing JSON file, or press Esc to go back.")


def cloud_exports(target: dict, previous: list) -> list:
    kind = target["kind"]
    formats = CLOUD_EXPORT_FORMATS.get(kind, ())
    if kind == "gcp-os-login-profile":
        return [cloud_export_path(previous[0] if previous else "", "os-login-profile.json")]
    scope = ""
    if formats:
        scope = ask(
            "Export scope label",
            previous[0]["scope"] if previous else target["name"],
            example=CLOUD_SCOPE_EXAMPLES[kind],
        )
    exports = []
    while True:
        index = len(exports)
        old = previous[index] if index < len(previous) else None
        if formats:
            choices = tuple(sorted(formats, key=lambda item: not old or item[0] != old["format"]))
            fmt = (
                choose("Azure export type", choices, back=True)
                if len(choices) > 1
                else choices[0][0]
            )
            path = cloud_export_path(old["path"] if old else "", f"{fmt}.json")
            exports.append({"format": fmt, "scope": scope, "path": path})
        else:
            exports.append(cloud_export_path(old or "", f"workspace-users-page-{index + 1}.json"))
        if (
            choose(
                f"{len(exports)} export file(s) selected",
                (("done", "Use these exports"), ("add", "Add the next export file")),
                back=True,
            )
            == "done"
        ):
            return exports


def cloud_capture(target: dict, previous: dict) -> dict:
    capture = {}
    for field, label, example in CLOUD_CAPTURE_FIELDS[target["kind"]]:
        default = target["name"] if field == "scope" else ""
        optional = field in ("account", "profile")
        value = ask(label, previous.get(field, default), allow_blank=optional, example=example)
        if value or not optional:
            capture[field] = value
    default_directory = previous.get("directory", absolute_path("evidence"))
    warning = None
    if target["kind"] == "digitalocean-ssh-inventory" and not os.environ.get("DIGITALOCEAN_TOKEN"):
        warning = "Set DIGITALOCEAN_TOKEN before running live DigitalOcean capture."
    capture["directory"] = absolute_path(
        ask(
            "Directory for captured JSON",
            default_directory,
            example="~/cloud-ssh/evidence",
            warning=warning,
        )
    )
    return capture


def cloud_options(target: dict, current: dict | None) -> None:
    previous = current or {}
    label = CLOUD_LABELS[target["kind"]]
    target["name"] = ask(
        "Cloud target name for the report", previous.get("name", label), example=label, prefill=True
    )
    modes = (("capture", "Capture live"), ("exports", "Replay saved JSON"))
    if "exports" in previous:
        modes = modes[::-1]
    if (
        target["kind"] in CLOUD_CAPTURE_FIELDS
        and choose("Collection mode", modes, back=True) == "capture"
    ):
        target["capture"] = cloud_capture(target, previous.get("capture", {}))
    else:
        target["exports"] = cloud_exports(target, previous.get("exports", []))


def target_subject(target: dict) -> str:
    for field in ("repository", "username", "organization", "group", "project", "endpoint", "name"):
        if field in target:
            return target[field]
    return target["hosts"][0] if target.get("hosts") else target["kind"]


def generate_id(target: dict, existing: list[dict]) -> str:
    base = re.sub(r"[^a-z0-9._-]+", "-", target_subject(target).lower()).strip("._-")
    base = base or target["kind"]
    used = {saved["id"] for saved in existing}
    candidate, number = base, 2
    while candidate in used:
        candidate, number = f"{base}-{number}", number + 1
    return candidate


def account_options(target: dict, current: dict | None) -> None:
    """Ask for the account first, keeping its name when backing out of scope selection."""
    kind = target["kind"]
    _, field, prompt = SSH_ACCOUNTS[kind]
    name = current.get(field, "") if current else ""
    warning = None
    if kind == "github-organization" and not os.environ.get("GH_TOKEN"):
        warning = "GH_TOKEN is not set. This organization audit will include public members only."
    elif kind in ("gitlab-group", "gitlab-project") and not os.environ.get("GITLAB_TOKEN"):
        warning = "GITLAB_TOKEN is not set. Only publicly visible GitLab members will appear."
    while True:
        name = ask(prompt, name, warning=warning)
        target[field] = name
        if "membershipScope" in target or "scope" in target:
            return
        try:
            change_scope(target)
        except Back:
            continue
        return


def prompt_target(
    seed: dict,
    existing: list[dict],
    collectors: dict[str, jobs.Collector],
    current: dict | None = None,
) -> dict:
    phase(2, "Target details")
    target = seed.copy()
    kind = target["kind"]
    if kind in SSH_ACCOUNTS:
        account_options(target, current)
    elif kind in ("github-repository", "local-repository"):
        repository_options(target, collectors, current)
    elif kind in ("github-endpoint", "gitlab-endpoint"):
        target["endpoint"] = f"{kind.split('-')[0]}.com:22"
    elif kind in CLOUD_LABELS:
        cloud_options(target, current)
    target["id"] = generate_id(target, existing)
    return target


def describe_cloud(target: dict) -> str:
    kind = target["kind"]
    label = f"SSH keys: {CLOUD_LABELS[kind]} · {target['name']}"
    if "exports" in target:
        exports = target["exports"]
        source = exports[0]
        scope = f"{source['scope']}, " if isinstance(source, dict) else ""
        return f"{label} (saved JSON, {scope}{len(exports)} file(s))"
    capture = target["capture"]
    if kind == "gcp-os-login-profile":
        scope = f"{capture['project']}, {capture.get('account', 'active gcloud account')}"
    elif kind == "aws-ssh-inventory":
        scope = (
            f"{capture['scope']}, {capture['region']}, "
            f"{capture.get('profile', 'default AWS CLI credential selection')}"
        )
    else:
        scope = f"{capture['scope']} via DIGITALOCEAN_TOKEN"
    return f"{label} (live, {scope}, saves JSON to {capture['directory']})"


def describe(target: dict) -> str:
    kind = target["kind"]
    if kind in CLOUD_LABELS:
        return describe_cloud(target)
    if kind == "github-repository":
        return f"Code repository: GitHub {target['repository']} (ref {target.get('ref', 'HEAD')})"
    if kind == "local-repository":
        return f"Code repository: local {target['repository']} ({target['path']})"
    if kind == "github-user":
        return f"SSH keys: GitHub user {target['username']}"
    if kind == "github-organization":
        scope = (
            "public members" if target["membershipScope"] == "public" else "token-visible members"
        )
        return f"SSH keys: GitHub organization {target['organization']} ({scope})"
    if kind == "gitlab-user":
        return f"SSH keys: GitLab user {target['username']}"
    if kind in ("gitlab-group", "gitlab-project"):
        scope = (
            "visible direct members"
            if target["scope"] == "direct"
            else "inherited/invited when visible"
        )
        subject = kind.removeprefix("gitlab-")
        return f"SSH keys: GitLab {subject} {target[subject]} ({scope})"
    return f"SSH endpoint: {target['endpoint']}"


def picker_label(target: dict) -> str:
    """Format a selected target for the initial audit picker."""
    kind = target["kind"]
    if kind == "local-repository":
        return f"{target['repository']} ({target['path']})"
    if kind == "github-repository":
        return f"{target['repository']} (ref {target.get('ref', 'HEAD')})"
    if kind in SSH_ACCOUNTS:
        label, field, _ = SSH_ACCOUNTS[kind]
        if kind == "github-organization":
            label = "GitHub organisation"
        return f"{label} {target[field]} (SSH keys)"
    return f"{target['id']} · {describe(target)}"


def select_model_host() -> str | None:
    phase(3, "Model host")
    configured = os.environ.get("MTP_MODEL_HOST")
    if configured:
        if configured not in ("claude", "codex"):
            raise jobs.JobError("MTP_MODEL_HOST must be claude or codex")
        return configured
    if os.environ.get("CLAUDECODE"):
        return "claude"
    installed = [host for host in ("codex", "claude") if shutil.which(host)]
    if len(installed) == 2:
        return choose(
            "Model host for review and research",
            (("codex", "Codex"), ("claude", "Claude")),
            back=True,
        )
    return installed[0] if installed else None


def save_manifest(manifest: dict, out: Path, collectors: dict[str, jobs.Collector]) -> Path:
    temporary: Path | None = None
    try:
        out.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", dir=out, prefix=".targets-", suffix=".json", delete=False
        ) as file:
            temporary = Path(file.name)
            file.write(json.dumps(manifest, indent=2) + "\n")
            file.flush()
            os.fsync(file.fileno())
        jobs.load_manifest(temporary, collectors)
        number = 1
        while True:
            name = "targets.json" if number == 1 else f"targets-{number}.json"
            destination = out / name
            try:
                os.link(temporary, destination)
            except FileExistsError:
                number += 1
                continue
            return destination
    except OSError as error:
        raise jobs.JobError(f"Cannot save targets JSON in {out}: {error}") from error
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def validated_target(
    seed: dict,
    existing: list[dict],
    collectors: dict[str, jobs.Collector],
    current: dict | None = None,
) -> dict:
    while True:
        try:
            target = prompt_target(seed, existing, collectors, current)
        except jobs.JobError as error:
            notice(f"Invalid target: {error}. Correct that target, or press Esc to go back.")
            continue
        try:
            jobs.validate_manifest(
                {"targets": [*existing, target]}, collectors, "Interactive targets"
            )
        except jobs.JobError as error:
            notice(f"Invalid target: {error}. Correct that target, or press Esc to go back.")
            current = target
            continue
        return target


def add_target(kind: str, targets: list[dict], collectors: dict[str, jobs.Collector]) -> None:
    if kind != "ssh":
        targets.append(validated_target({"kind": kind}, targets, collectors))
        return
    choices = ssh_choices(collectors)
    while True:
        phase(1, "Choose target")
        source = choose("Where are the SSH keys?", choices, back=True)
        try:
            target = validated_target({"kind": source}, targets, collectors)
        except Back:
            continue
        targets.append(target)
        return


def change_scope(target: dict) -> None:
    if target["kind"] == "github-organization":
        target["membershipScope"] = github_scope()
    elif target["kind"] in ("gitlab-group", "gitlab-project"):
        target["scope"] = gitlab_scope()


def apply_target_action(
    action: str, targets: list[dict], index: int, collectors: dict[str, jobs.Collector]
) -> None:
    selected = targets[index]
    if action == "edit":
        seed = {
            key: value
            for key, value in selected.items()
            if key in ("kind", "scope", "membershipScope")
        }
        targets[index] = validated_target(
            seed, targets[:index] + targets[index + 1 :], collectors, selected
        )
    elif action == "scope":
        change_scope(selected)
    elif action == "remove":
        targets.pop(index)


def review_target_actions(
    targets: list[dict], index: int, collectors: dict[str, jobs.Collector]
) -> None:
    selected = targets[index]
    actions = [("edit", "Edit details")]
    if selected["kind"] in ("github-organization", "gitlab-group", "gitlab-project"):
        actions.append(("scope", "Change member scope"))
    actions += [("remove", "Remove this target"), ("back", "Back to targets")]
    while True:
        try:
            action = choose(
                "Change this target",
                tuple(actions),
                back=True,
                context=(f"{selected['id']} · {describe(selected)}",),
            )
        except Back:
            return
        if action == "back":
            return
        try:
            apply_target_action(action, targets, index, collectors)
        except Back:
            continue
        return


def output_warning(out: Path) -> str | None:
    if out.is_dir():
        return OUTPUT_WARNING
    return None


def start_audit(
    targets: list[dict], out: Path, collectors: dict[str, jobs.Collector]
) -> tuple[Path, str | None, Path]:
    """Save validated targets once the operator starts the audit and selects a host."""
    host = select_model_host()
    manifest = save_manifest({"targets": targets}, out, collectors)
    return manifest, host, out


def announce_manifest(manifest: Path, out: Path, host: str | None) -> None:
    path = manifest.resolve()
    print(f"Targets JSON: {path}")
    if host:
        print(f"Model host: {host}")
    reuse = f"mtp run --manifest {shlex.quote(str(path))} --out {shlex.quote(str(out.resolve()))}"
    if host:
        reuse += f" --model-host {host}"
    print(f"Reuse: {reuse}")


def _create_manifest(
    out: Path, collectors: dict[str, jobs.Collector]
) -> tuple[Path, str | None, Path]:
    targets: list[dict] = []
    kinds = target_kinds(collectors)
    while True:
        phase(1, "Choose targets")
        if _ACTIVE_UI is not None:
            _ACTIVE_UI.clear_notice()
        picker = TargetPicker(
            targets=tuple(picker_label(target) for target in targets),
            warning=output_warning(out),
        )
        action = choose("What would you like to audit?", kinds, picker=picker)
        try:
            if action == "start":
                return start_audit(targets, out, collectors)
            if action.isdecimal():
                review_target_actions(targets, int(action), collectors)
            else:
                add_target(action, targets, collectors)
        except Back:
            continue


def _run_session(out: Path, collectors: dict[str, jobs.Collector]) -> tuple[Path, str | None, Path]:
    def workflow(app: SetupApp) -> tuple[Path, str | None, Path]:
        global _ACTIVE_UI
        previous = _ACTIVE_UI
        _ACTIVE_UI = app
        try:
            return _create_manifest(out, collectors)
        finally:
            _ACTIVE_UI = previous

    app = SetupApp(workflow)
    result = app.run()
    if app.error is not None:
        raise app.error
    if result is None:
        raise Cancelled
    return result


def create_manifest(
    out: Path, collectors: dict[str, jobs.Collector]
) -> tuple[Path, str | None, Path]:
    if not terminal_ready():
        raise jobs.JobError("Interactive mode needs a terminal; pass --manifest targets.json")
    manifest, host, selected_out = _run_session(out, collectors)
    announce_manifest(manifest, selected_out, host)
    return manifest, host, selected_out
