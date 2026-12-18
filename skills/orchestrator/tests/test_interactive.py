"""Exercise the interactive manifest producer without live provider or model calls."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import SCRIPTS

sys.path.insert(0, str(SCRIPTS))
import interactive  # noqa: E402
import jobs  # noqa: E402
import orchestrate  # noqa: E402


@pytest.fixture
def collectors() -> dict[str, jobs.Collector]:
    return jobs.discover(SCRIPTS.parents[1])


def answers(monkeypatch: pytest.MonkeyPatch, choices: list[str], values: list[str]) -> list[str]:
    monkeypatch.setenv("MTP_MODEL_HOST", "codex")
    monkeypatch.setattr(interactive, "terminal_ready", lambda: True)
    monkeypatch.setattr(
        interactive,
        "_run_session",
        lambda out, collectors: interactive._create_manifest(out, collectors),
    )
    selected = iter(choices)
    entered = iter(values)
    monkeypatch.setattr(interactive, "choose", lambda *_, **__: next(selected))

    examples = []

    def answer(label: str, *_: object, example: str = "", **__: object) -> str:
        examples.append(example)
        return next(entered)

    monkeypatch.setattr(interactive, "ask", answer)
    return examples


def make_checkout(path: Path) -> None:
    path.mkdir()
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    subprocess.run(["git", "init", str(path)], check=True, capture_output=True, env=env)
    subprocess.run(
        [
            "git",
            "-C",
            str(path),
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "--allow-empty",
            "-m",
            "Initial commit",
        ],
        check=True,
        capture_output=True,
        env=env,
    )


def test_multiple_targets_are_saved_and_named(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, collectors: dict[str, jobs.Collector], capsys
) -> None:
    answers(
        monkeypatch,
        ["ssh", "github-user", "ssh", "github-user", "start"],
        ["alice", "bob"],
    )
    path, host, out = interactive.create_manifest(tmp_path / "out", collectors)
    assert path.name == "targets.json"
    assert host == "codex"
    assert out == tmp_path / "out"
    assert json.loads(path.read_text()) == {
        "targets": [
            {"id": "alice", "kind": "github-user", "username": "alice"},
            {"id": "bob", "kind": "github-user", "username": "bob"},
        ]
    }
    output = capsys.readouterr().out
    assert f"Targets JSON: {path}" in output
    assert "--model-host codex" in output


def test_invalid_repository_source_is_reentered_before_save(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, collectors: dict[str, jobs.Collector], capsys
) -> None:
    answers(
        monkeypatch,
        ["github-repository", "start"],
        [
            "https://gitlab.com/owner/repo",
            "https://github.com/owner/repo",
            "",
        ],
    )
    path, _, _ = interactive.create_manifest(tmp_path / "out", collectors)
    assert json.loads(path.read_text())["targets"][0]["id"] == "owner-repo"
    assert "Try the repository source again" in capsys.readouterr().out


def test_missing_token_selects_public_scope(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, collectors: dict[str, jobs.Collector]
) -> None:
    monkeypatch.delenv("GH_TOKEN", raising=False)
    answers(
        monkeypatch,
        ["ssh", "github-organization", "start"],
        ["example"],
    )
    path, _, _ = interactive.create_manifest(tmp_path / "out", collectors)
    assert json.loads(path.read_text())["targets"][0]["membershipScope"] == "public"


def test_missing_tokens_warn_on_the_relevant_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITLAB_TOKEN", raising=False)
    monkeypatch.delenv("DIGITALOCEAN_TOKEN", raising=False)
    warnings = {}

    def enter(label: str, *_: object, warning: str | None = None, **__: object) -> str:
        if warning:
            warnings[label] = warning
        return "example"

    monkeypatch.setattr(interactive, "ask", enter)
    monkeypatch.setattr(interactive, "choose", lambda *_, **__: "direct")
    interactive.account_options({"kind": "gitlab-group"}, None)
    interactive.cloud_capture({"kind": "digitalocean-ssh-inventory", "name": "team"}, {})
    assert "Only publicly visible GitLab members" in warnings["GitLab group path"]
    assert "DIGITALOCEAN_TOKEN" in warnings["Directory for captured JSON"]


def test_both_installed_model_hosts_are_offered(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MTP_MODEL_HOST", raising=False)
    monkeypatch.delenv("CLAUDECODE", raising=False)
    monkeypatch.setattr(interactive.shutil, "which", lambda _: "/installed")
    offered = []

    def choose(_title: str, options: tuple[tuple[str, str], ...], **_: object) -> str:
        offered.extend(options)
        return "codex"

    monkeypatch.setattr(interactive, "choose", choose)
    assert interactive.select_model_host() == "codex"
    assert offered == [("codex", "Codex"), ("claude", "Claude")]


def test_selected_model_host_reaches_run_screen(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, collectors: dict[str, jobs.Collector]
) -> None:
    monkeypatch.delenv("MTP_MODEL_HOST", raising=False)
    manifest = tmp_path / "targets.json"
    manifest.write_text(
        json.dumps({"targets": [{"id": "u", "kind": "github-user", "username": "u"}]})
    )
    selected_out = tmp_path / "chosen"
    monkeypatch.setattr(
        interactive, "create_manifest", lambda *_, **__: (manifest, "codex", selected_out)
    )
    monkeypatch.setattr(jobs, "discover", lambda _: collectors)

    captured: list[tuple[list[str], Path]] = []

    class FakeRunApp:
        returncode = 0

        def __init__(self, command: list[str], out: Path) -> None:
            captured.append((command, out))

        def run(self) -> None:
            assert os.environ["MTP_MODEL_HOST"] == "codex"

    monkeypatch.setattr(orchestrate, "RunApp", FakeRunApp)
    args = orchestrate.parser().parse_args(["--out", str(tmp_path)])
    orchestrate.run(args)
    command, out = captured[0]
    assert args.out == out == selected_out
    assert command[command.index("--out") + 1] == str(selected_out)
    assert command[command.index("--manifest") + 1] == str(manifest)


def test_interactive_preflight_failure_keeps_blocked_status(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, collectors: dict[str, jobs.Collector]
) -> None:
    manifest = tmp_path / "targets.json"
    monkeypatch.setattr(interactive, "create_manifest", lambda *_, **__: (manifest, None, tmp_path))
    monkeypatch.setattr(jobs, "discover", lambda _: collectors)

    class BlockedRunApp:
        returncode = 4

        def __init__(self, command: list[str], out: Path) -> None:
            pass

        def run(self) -> None:
            pass

    monkeypatch.setattr(orchestrate, "RunApp", BlockedRunApp)
    args = orchestrate.parser().parse_args(["--out", str(tmp_path)])
    with pytest.raises(orchestrate.preflight.PrerequisiteError, match="stopped before collection"):
        orchestrate.run(args)


def test_cancel_and_non_terminal_leave_no_manifest(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, collectors: dict[str, jobs.Collector]
) -> None:
    out = tmp_path / "out"
    monkeypatch.setattr(interactive, "terminal_ready", lambda: False)
    with pytest.raises(jobs.JobError, match="--manifest"):
        interactive.create_manifest(out, collectors)
    monkeypatch.setattr(interactive, "terminal_ready", lambda: True)
    monkeypatch.setattr(
        interactive,
        "_run_session",
        lambda out, collectors: interactive._create_manifest(out, collectors),
    )

    def cancel(*_: object, **__: object) -> None:
        raise interactive.Cancelled

    monkeypatch.setattr(interactive, "choose", cancel)
    with pytest.raises(interactive.Cancelled):
        interactive.create_manifest(out, collectors)
    assert not out.exists()


def test_existing_manifest_is_preserved(
    tmp_path: Path, collectors: dict[str, jobs.Collector]
) -> None:
    out = tmp_path / "out"
    first = {"targets": [{"id": "a", "kind": "github-user", "username": "alice"}]}
    second = {"targets": [{"id": "b", "kind": "github-user", "username": "bob"}]}
    path = interactive.save_manifest(first, out, collectors)
    next_path = interactive.save_manifest(second, out, collectors)
    assert (path.name, next_path.name) == ("targets.json", "targets-2.json")
    assert json.loads(path.read_text()) == first
    assert json.loads(next_path.read_text()) == second
    assert list(out.glob(".targets-*.json")) == []


def test_prompted_local_path_is_saved_absolute(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    make_checkout(tmp_path / "checkout")
    values = iter(("checkout", "My Project"))
    monkeypatch.setattr(interactive, "ask", lambda *_, **__: next(values))
    collectors = jobs.discover(SCRIPTS.parents[1])
    target = interactive.prompt_target({"kind": "github-repository"}, [], collectors)
    assert target["path"] == str(tmp_path / "checkout")
    assert target["kind"] == "local-repository"
    assert target["repository"] == "My Project"
    assert interactive.picker_label(target) == f"My Project ({tmp_path / 'checkout'})"


def test_local_directory_creates_reusable_local_target(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, collectors: dict[str, jobs.Collector]
) -> None:
    checkout = tmp_path / "checkout"
    make_checkout(checkout)
    answers(monkeypatch, ["github-repository", "start"], [str(checkout), "My Project"])
    path, _, _ = interactive.create_manifest(tmp_path / "out", collectors)
    assert json.loads(path.read_text())["targets"] == [
        {
            "kind": "local-repository",
            "path": str(checkout),
            "repository": "My Project",
            "id": "my-project",
        }
    ]


def test_local_manifest_path_is_relative_to_manifest(
    tmp_path: Path, collectors: dict[str, jobs.Collector]
) -> None:
    manifest = tmp_path / "targets.json"
    manifest.write_text(
        json.dumps(
            {
                "targets": [
                    {
                        "id": "app",
                        "kind": "local-repository",
                        "repository": "My App",
                        "path": "checkout",
                    }
                ]
            }
        )
    )
    targets = jobs.load_manifest(manifest, collectors)
    assert targets[0][0]["path"] == str(tmp_path / "checkout")


def test_repository_urls_are_normalized() -> None:
    assert interactive.github_name("https://github.com/owner/repo.git") == "owner/repo"
    assert interactive.github_name("git@github.com:owner/repo.git") == "owner/repo"
    with pytest.raises(jobs.JobError, match="github.com"):
        interactive.github_name("https://gitlab.com/owner/repo")


def test_first_menu_has_two_choices(collectors: dict[str, jobs.Collector]) -> None:
    assert interactive.target_kinds(collectors) == (
        ("github-repository", "Code repository"),
        ("ssh", "SSH keys"),
    )
    with pytest.raises(jobs.JobError, match="No interactive audit kinds"):
        interactive.target_kinds({})


@pytest.mark.parametrize(
    ("kind", "field", "name", "scope"),
    [
        ("github-user", "username", "fegge", None),
        ("github-organization", "organization", "trailofbits", "token-visible"),
        ("gitlab-user", "username", "foo", None),
        ("gitlab-group", "group", "team/ops", "direct"),
        ("gitlab-project", "project", "team/ops/app", "all-visible"),
        ("github-endpoint", "endpoint", "github.com:22", None),
        ("gitlab-endpoint", "endpoint", "gitlab.com:22", None),
    ],
)
def test_ssh_picker_asks_for_name_before_scope(
    monkeypatch: pytest.MonkeyPatch,
    collectors: dict[str, jobs.Collector],
    *,
    kind: str,
    field: str,
    name: str,
    scope: str | None,
) -> None:
    monkeypatch.setenv("GH_TOKEN", "present")
    steps = []

    def pick(_: str, options: tuple[tuple[str, str], ...], **__: object) -> str:
        if not steps:
            assert kind in dict(options)
            steps.append("target")
            return kind
        assert steps == ["target", "name"]
        assert scope and scope in dict(options)
        steps.append("scope")
        return scope

    def enter_name(*_: object, **__: object) -> str:
        assert steps == ["target"]
        steps.append("name")
        return name

    monkeypatch.setattr(interactive, "choose", pick)
    monkeypatch.setattr(interactive, "ask", enter_name)
    targets = []
    interactive.add_target("ssh", targets, collectors)
    (target,) = targets
    assert target["kind"] == kind and target[field] == name
    if scope:
        assert target["membershipScope" if field == "organization" else "scope"] == scope


def test_local_ssh_client_is_hidden_but_supplied_manifest_still_works(
    tmp_path: Path, collectors: dict[str, jobs.Collector]
) -> None:
    assert "ssh-client" not in dict(interactive.ssh_choices(collectors))
    manifest = tmp_path / "targets.json"
    manifest.write_text(
        json.dumps({"targets": [{"id": "client", "kind": "ssh-client", "hosts": ["github.com"]}]})
    )
    assert jobs.load_manifest(manifest, collectors)[0][0]["kind"] == "ssh-client"


def test_picker_keeps_targets_when_returning_from_model_selection(
    monkeypatch: pytest.MonkeyPatch, collectors: dict[str, jobs.Collector], tmp_path: Path
) -> None:
    snapshots = []
    actions = iter(("github-repository", "start", "0", "remove", "cancel"))

    def choose_next(*_: object, picker=None, **__: object) -> str:
        if picker is not None:
            snapshots.append(picker.targets)
        action = next(actions)
        if action == "cancel":
            raise interactive.Cancelled
        return action

    def go_back(*_: object) -> None:
        raise interactive.Back

    monkeypatch.setattr(interactive, "choose", choose_next)
    monkeypatch.setattr(interactive, "select_model_host", go_back)
    values = iter(("https://github.com/owner/project", "release/v2"))
    monkeypatch.setattr(interactive, "ask", lambda *_, **__: next(values))
    with pytest.raises(interactive.Cancelled):
        interactive._create_manifest(tmp_path, collectors)
    assert [len(rows) for rows in snapshots] == [0, 1, 1, 0]
    assert snapshots[1] == snapshots[2]
    assert snapshots[1] == ("owner/project (ref release/v2)",)


@pytest.mark.parametrize(
    ("target", "label"),
    [
        ({"kind": "github-user", "username": "fegge"}, "GitHub user fegge (SSH keys)"),
        ({"kind": "gitlab-user", "username": "foo"}, "Gitlab user foo (SSH keys)"),
        (
            {
                "kind": "github-organization",
                "organization": "trailofbits",
                "membershipScope": "public",
            },
            "GitHub organisation trailofbits (SSH keys)",
        ),
        (
            {"kind": "gitlab-group", "group": "team/ops", "scope": "direct"},
            "Gitlab group team/ops (SSH keys)",
        ),
        (
            {"kind": "gitlab-project", "project": "team/ops/app", "scope": "all-visible"},
            "Gitlab project team/ops/app (SSH keys)",
        ),
    ],
)
def test_ssh_picker_labels(target: dict, label: str) -> None:
    assert interactive.picker_label({"id": "generated-id", **target}) == label


def test_repeated_target_names_get_unique_ids() -> None:
    target = {"kind": "github-user", "username": "Alice"}
    existing = [
        {"id": "alice", **target},
        {"id": "alice-2", **target},
    ]
    assert interactive.generate_id(target, existing) == "alice-3"


def test_local_checkout_is_checked_before_audit(tmp_path: Path) -> None:
    checkout = tmp_path / "checkout"
    make_checkout(checkout)
    interactive.check_local_checkout(checkout)
    file = checkout / "source.py"
    file.write_text("print('hello')\n")
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    subprocess.run(["git", "-C", str(checkout), "add", "source.py"], check=True, env=env)
    with pytest.raises(jobs.JobError, match="Commit tracked changes"):
        interactive.check_local_checkout(checkout)
    with pytest.raises(jobs.JobError, match="Git checkout"):
        interactive.check_local_checkout(tmp_path)


def test_review_can_edit_and_remove_targets(
    monkeypatch: pytest.MonkeyPatch, collectors: dict[str, jobs.Collector]
) -> None:
    targets = [{"id": "alice", "kind": "github-user", "username": "alice"}]
    selections = iter(("edit", "remove"))
    monkeypatch.setattr(interactive, "choose", lambda *_, **__: next(selections))
    monkeypatch.setattr(
        interactive,
        "validated_target",
        lambda *_, **__: {"id": "bob", "kind": "github-user", "username": "bob"},
    )
    interactive.review_target_actions(targets, 0, collectors)
    assert targets[0]["username"] == "bob"
    interactive.review_target_actions(targets, 0, collectors)
    assert targets == []


def test_escape_from_edit_returns_to_target_actions(
    monkeypatch: pytest.MonkeyPatch, collectors: dict[str, jobs.Collector]
) -> None:
    targets = [{"id": "alice", "kind": "github-user", "username": "alice"}]
    selections = iter(("edit", "back"))
    titles = []

    def pick(title: str, *_: object, **__: object) -> str:
        titles.append(title)
        choice = next(selections)
        if choice == "escape":
            raise interactive.Back
        return choice

    monkeypatch.setattr(interactive, "choose", pick)

    def back_from_edit(*_: object, **__: object) -> None:
        raise interactive.Back

    monkeypatch.setattr(interactive, "validated_target", back_from_edit)
    interactive.review_target_actions(targets, 0, collectors)
    assert titles == [
        "Change this target",
        "Change this target",
    ]


def test_token_visible_scope_is_saved_for_run_preflight(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, collectors: dict[str, jobs.Collector]
) -> None:
    monkeypatch.delenv("GH_TOKEN", raising=False)
    target = {
        "id": "example",
        "kind": "github-organization",
        "organization": "example",
        "membershipScope": "token-visible",
    }
    monkeypatch.setattr(interactive, "select_model_host", lambda: None)
    manifest, _, _ = interactive.start_audit([target], tmp_path, collectors)
    assert json.loads(manifest.read_text())["targets"] == [target]


def test_escape_from_name_returns_to_ssh_picker(
    monkeypatch: pytest.MonkeyPatch, collectors: dict[str, jobs.Collector]
) -> None:
    choices = iter(("github-user", "github-endpoint"))

    def pick(_: str, options: tuple[tuple[str, str], ...], **__: object) -> str:
        choice = next(choices)
        assert choice in dict(options)
        return choice

    def back(*_: object, **__: object) -> str:
        raise interactive.Back

    monkeypatch.setattr(interactive, "choose", pick)
    monkeypatch.setattr(interactive, "ask", back)
    targets = []
    interactive.add_target("ssh", targets, collectors)
    assert [target["kind"] for target in targets] == ["github-endpoint"]


def test_escape_from_target_actions_keeps_target(
    monkeypatch: pytest.MonkeyPatch, collectors: dict[str, jobs.Collector]
) -> None:
    targets = [{"id": "alice", "kind": "github-user", "username": "alice"}]

    def back(*_: object, **__: object) -> str:
        raise interactive.Back

    monkeypatch.setattr(interactive, "choose", back)
    interactive.review_target_actions(targets, 0, collectors)
    assert targets[0]["id"] == "alice"


@pytest.mark.parametrize(
    ("kind", "details", "expected"),
    [
        (
            "aws-ssh-inventory",
            ["us-east-1", "sandbox", "Example account / us-east-1"],
            {"region": "us-east-1", "profile": "sandbox", "scope": "Example account / us-east-1"},
        ),
        (
            "gcp-os-login-profile",
            ["example-project", "admin@example.test"],
            {"project": "example-project", "account": "admin@example.test"},
        ),
        ("digitalocean-ssh-inventory", ["Example team"], {"scope": "Example team"}),
    ],
)
def test_tui_saves_live_cloud_target(
    monkeypatch, tmp_path: Path, collectors: dict[str, jobs.Collector], kind, details, expected
) -> None:
    directory = tmp_path / "evidence"
    monkeypatch.setenv("DIGITALOCEAN_TOKEN", "test-secret")
    examples = answers(
        monkeypatch,
        ["ssh", kind, "capture", "start"],
        ["Cloud sandbox", *details, str(directory)],
    )
    manifest, _, _ = interactive.create_manifest(tmp_path / "out", collectors)
    assert examples and all(examples)
    data = manifest.read_text()
    assert "test-secret" not in data
    assert json.loads(data)["targets"] == [
        {
            "kind": kind,
            "id": "cloud-sandbox",
            "name": "Cloud sandbox",
            "capture": {**expected, "directory": str(directory)},
        }
    ]


@pytest.mark.parametrize(
    ("kind", "selections", "formats"),
    [
        ("aws-ssh-inventory", ["exports", "done"], ["aws-ec2-key-pairs"]),
        ("digitalocean-ssh-inventory", ["exports", "done"], ["digitalocean-ssh-keys"]),
        ("gcp-os-login-profile", ["exports"], []),
        ("gcp-ssh-directory", ["add", "done"], []),
        (
            "azure-ssh-inventory",
            [
                "azure-ssh-public-keys",
                "add",
                "azure-virtual-machines",
                "add",
                "azure-vm-scale-sets",
                "done",
            ],
            ["azure-ssh-public-keys", "azure-virtual-machines", "azure-vm-scale-sets"],
        ),
    ],
)
def test_tui_saves_cloud_export_paths(
    monkeypatch, tmp_path: Path, collectors: dict[str, jobs.Collector], kind, selections, formats
) -> None:
    monkeypatch.chdir(tmp_path)
    count = len(formats) or (2 if kind == "gcp-ssh-directory" else 1)
    filenames = [f"page-{index}.json" for index in range(count)]
    for filename in filenames:
        (tmp_path / filename).write_text("{}")
    scope = ["Example scope"] if formats else []
    examples = answers(
        monkeypatch,
        ["ssh", kind, *selections, "start"],
        ["Cloud sandbox", *scope, *filenames],
    )
    manifest, _, _ = interactive.create_manifest(tmp_path / "out", collectors)
    assert examples and all(examples)
    (target,) = json.loads(manifest.read_text())["targets"]
    paths = [str(tmp_path / filename) for filename in filenames]
    assert target["kind"] == kind
    assert target["exports"] == (
        [
            {"format": fmt, "scope": "Example scope", "path": path}
            for fmt, path in zip(formats, paths, strict=True)
        ]
        if formats
        else paths
    )
