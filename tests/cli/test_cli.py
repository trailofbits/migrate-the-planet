"""Check that each `mtp` command calls the orchestrator scripts with the right arguments."""

import subprocess
from pathlib import Path

import pytest

from mtp import cli

SKILLS = Path(__file__).resolve().parents[2] / "skills"


ENVIRONMENTS: list[dict[str, str]] = []


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    seen: list[list[str]] = []
    ENVIRONMENTS.clear()

    def fake_run(
        command: list[str], env: dict[str, str], check: bool
    ) -> subprocess.CompletedProcess:
        seen.append(command)
        ENVIRONMENTS.append(env)
        return subprocess.CompletedProcess(command, 7)

    for name in ("MTP_SKILLS_DIR", "MTP_MODEL_HOST", "MTP_MODEL", "MTP_EFFORT", "MTP_PROGRESS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    return seen


def prefix(skills: Path, script: str) -> list[str]:
    project = str(skills / "orchestrator")
    return ["uv", "run", "--frozen", "--project", project, "python", f"{project}/scripts/{script}"]


def test_run_passes_every_option(calls: list[list[str]]) -> None:
    argv = ["run", "--manifest", "m.json", "--out", "o", "--research", "r.json"]
    assert cli.main([*argv, "--date", "2026-12-10", "--jobs", "2"]) == 7
    assert calls == [
        [
            *prefix(SKILLS, "orchestrate.py"),
            *("--manifest", "m.json", "--out", "o", "--research", "r.json"),
            *("--date", "2026-12-10", "--jobs", "2", "--skills", str(SKILLS)),
        ]
    ]


def test_run_omits_unset_options(calls: list[list[str]]) -> None:
    cli.main(["run", "--manifest", "m.json", "--out", "o"])
    tail = ["--manifest", "m.json", "--out", "o", "--skills", str(SKILLS)]
    assert calls == [[*prefix(SKILLS, "orchestrate.py"), *tail]]


def test_no_command_and_run_without_manifest_start_interactive(calls: list[list[str]]) -> None:
    assert cli.main([]) == 7
    assert cli.main(["--out", "top-custom"]) == 7
    assert cli.main(["run", "--out", "custom"]) == 7
    assert calls == [
        [*prefix(SKILLS, "orchestrate.py"), "--out", "assessment", "--skills", str(SKILLS)],
        [*prefix(SKILLS, "orchestrate.py"), "--out", "top-custom", "--skills", str(SKILLS)],
        [*prefix(SKILLS, "orchestrate.py"), "--out", "custom", "--skills", str(SKILLS)],
    ]


def test_collect_runs_one_target(calls: list[list[str]]) -> None:
    cli.main(["collect", "--manifest", "m.json", "--target", "laptop", "--out", "f.json"])
    args = ["collect", "--manifest", "m.json", "--target", "laptop", "--out", "f.json"]
    assert calls == [[*prefix(SKILLS, "stage.py"), *args, "--skills", str(SKILLS)]]


def test_evaluate_and_report(calls: list[list[str]]) -> None:
    cli.main(["evaluate", "a.json", "b.json", "--out", "o", "--date", "2026-01-02"])
    cli.main(["report", "o/assessment.json", "--out", "o"])
    stage = prefix(SKILLS, "stage.py")
    assert calls == [
        [*stage, "evaluate", "a.json", "b.json", "--out", "o", "--date", "2026-01-02"]
        + ["--skills", str(SKILLS)],
        [*stage, "report", "o/assessment.json", "--out", "o", "--skills", str(SKILLS)],
    ]


def test_skills_root_comes_from_the_environment(
    calls: list[list[str]], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("MTP_SKILLS_DIR", str(tmp_path))
    cli.main(["report", "a.json", "--out", "o"])
    assert calls[0][:7] == prefix(tmp_path.resolve(), "stage.py")
    assert calls[0][-2:] == ["--skills", str(tmp_path.resolve())]


def test_missing_arguments_are_rejected(calls: list[list[str]]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["collect", "--manifest", "m.json"])
    assert exit_info.value.code == 2
    assert calls == []


def test_model_host_and_model_reach_every_stage(calls: list[list[str]]) -> None:
    cli.main(["run", "--manifest", "m.json", "--out", "o", "--model-host", "claude"])
    cli.main(
        ["evaluate", "a.json", "--out", "o", "--model-host", "codex", "--model", "gpt-x",
         "--effort", "high"]
    )  # fmt: skip
    assert "--model-host" not in calls[0] and "--model" not in calls[1]
    assert "--effort" not in calls[1]
    assert ENVIRONMENTS[0]["MTP_MODEL_HOST"] == "claude" and "MTP_MODEL" not in ENVIRONMENTS[0]
    assert (ENVIRONMENTS[1]["MTP_MODEL_HOST"], ENVIRONMENTS[1]["MTP_MODEL"]) == ("codex", "gpt-x")
    assert ENVIRONMENTS[1]["MTP_EFFORT"] == "high" and "MTP_EFFORT" not in ENVIRONMENTS[0]


def test_unknown_model_host_is_rejected(calls: list[list[str]]) -> None:
    with pytest.raises(SystemExit):
        cli.main(["run", "--manifest", "m.json", "--out", "o", "--model-host", "gemini"])
    assert calls == []


def test_progress_format_reaches_every_stage(
    calls: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VIRTUAL_ENV", "/somewhere/.venv")
    cli.main(["--progress", "json", "report", "a.json", "--out", "o"])
    assert ENVIRONMENTS[0]["MTP_PROGRESS"] == "json"
    assert "VIRTUAL_ENV" not in ENVIRONMENTS[0]


def test_ctrl_c_exits_without_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def interrupted(*_: object, **__: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(cli.subprocess, "run", interrupted)
    assert cli.main([]) == 130
    assert "Traceback" not in capsys.readouterr().err
