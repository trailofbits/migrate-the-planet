"""Run the orchestrator against stage doubles through real `uv run --frozen --project` calls."""

import json
import os
from pathlib import Path

from conftest import SCRIPTS, events, run, write_manifest

ALPHA = {"id": "repo", "kind": "alpha", "path": "a"}
BETA = {"id": "laptop", "kind": "beta", "path": "b"}


def orchestrate(skills: Path, tmp_path: Path, *targets: dict, extra: tuple = ()):
    manifest = write_manifest(tmp_path / "targets.json", *targets)
    out = tmp_path / "out"
    return run("orchestrate.py", skills, "--manifest", manifest, "--out", out, *extra), out


def test_runs_collectors_then_evaluator_then_reporter(skills: Path, tmp_path: Path) -> None:
    result, out = orchestrate(skills, tmp_path, ALPHA, BETA, extra=("--date", "2026-12-10"))
    assert result.returncode == 0, result.stderr
    assert [(e["stage"], e.get("skill")) for e in events(skills)] == [
        ("collect", "alpha-collector"),
        ("collect", "beta-collector"),
        ("questions", None),
        ("research", None),
        ("assess", None),
        ("report", None),
    ]
    assess = events(skills)[4]
    assert assess["findings"] == ["repo.json", "laptop.json"]
    assert assess == {**assess, "research": str(out / "research.json"), "date": "2026-12-10"}
    assert json.loads((out / "findings/repo.json").read_text())["target"] == ALPHA
    for name in ("questions.json", "research.json", "assessment.json", "report.pdf"):
        assert (out / name).is_file()
    for name in ("report.pdf", "cbom.cdx.json", "assessment.json"):
        assert str(out / name) in result.stdout


def test_collects_targets_concurrently(skills: Path, tmp_path: Path) -> None:
    result, out = orchestrate(skills, tmp_path, ALPHA, BETA, extra=("--jobs", "2"))
    assert result.returncode == 0, result.stderr
    assert {path.name for path in (out / "findings").iterdir()} == {"repo.json", "laptop.json"}


def test_retries_a_failing_collector(skills: Path, tmp_path: Path) -> None:
    result, _ = orchestrate(skills, tmp_path, {**ALPHA, "failures": 2}, BETA)
    assert result.returncode == 0, result.stderr
    attempts = [e["attempt"] for e in events(skills) if e.get("target") == "repo"]
    assert attempts == [1, 2, 3]
    assert "planned failure 2" in result.stderr
    assert "attempt 2/4" in result.stderr


def test_missing_late_target_token_blocks_before_any_collection(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.delenv("DIGITALOCEAN_TOKEN", raising=False)
    monkeypatch.setenv("SHELL", "/bin/sh")
    manifest = write_manifest(
        tmp_path / "targets.json",
        {"id": "github", "kind": "github-user", "username": "example"},
        {
            "id": "team",
            "kind": "digitalocean-ssh-inventory",
            "name": "Example team",
            "capture": {"scope": "Example team", "directory": str(tmp_path / "evidence")},
        },
    )
    out = tmp_path / "out"
    result = run("orchestrate.py", SCRIPTS.parents[1], "--manifest", manifest, "--out", out)
    assert result.returncode == 4
    assert "team: DIGITALOCEAN_TOKEN is missing" in result.stderr
    assert "Run: export DIGITALOCEAN_TOKEN='<token>'" in result.stderr
    assert not out.exists() and not (tmp_path / "evidence").exists()


def test_missing_aws_profile_blocks_before_other_targets_run(tmp_path: Path, monkeypatch) -> None:
    aws = tmp_path / "aws"
    aws.write_text("#!/bin/sh\nprintf 'default\\n'\n")
    aws.chmod(0o700)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    manifest = write_manifest(
        tmp_path / "targets.json",
        {"id": "github", "kind": "github-user", "username": "example"},
        {
            "id": "aws",
            "kind": "aws-ssh-inventory",
            "name": "Example AWS account",
            "capture": {
                "scope": "Example account / us-east-1",
                "region": "us-east-1",
                "profile": "sandbox",
                "directory": str(tmp_path / "evidence"),
            },
        },
    )
    out = tmp_path / "out"
    result = run("orchestrate.py", SCRIPTS.parents[1], "--manifest", manifest, "--out", out)
    assert result.returncode == 4
    assert "AWS CLI profile 'sandbox' is not configured" in result.stderr
    assert "aws configure sso --profile sandbox" in result.stderr
    assert not out.exists() and not (tmp_path / "evidence").exists()


def test_permanent_failure_is_not_retried(skills: Path, tmp_path: Path) -> None:
    result, out = orchestrate(skills, tmp_path, {**ALPHA, "failures": 99, "exit": 3})
    assert result.returncode == 1
    assert "retrying cannot help" in result.stderr
    assert [e["stage"] for e in events(skills)] == ["collect"]
    assert not (out / "assessment.json").exists()


def test_stops_after_the_retry_limit(skills: Path, tmp_path: Path) -> None:
    result, out = orchestrate(skills, tmp_path, {**ALPHA, "failures": 99}, extra=("--retries", "1"))
    assert result.returncode == 1
    assert "alpha-collector failed for target 'repo' after 2 attempts" in result.stderr
    assert [e["stage"] for e in events(skills)] == ["collect", "collect"]
    assert not (out / "assessment.json").exists()


def test_reports_an_unknown_kind_with_the_available_kinds(skills: Path, tmp_path: Path) -> None:
    result, _ = orchestrate(skills, tmp_path, ALPHA, {"id": "x", "kind": "gamma", "path": "c"})
    assert result.returncode == 1
    assert "No collector for kind 'gamma' (target 'x'). Available kinds: alpha, beta" in (
        result.stderr
    )
    assert events(skills) == []


def test_rejects_a_target_that_does_not_match_its_schema(skills: Path, tmp_path: Path) -> None:
    result, _ = orchestrate(skills, tmp_path, ALPHA, {"id": "laptop", "kind": "beta"})
    assert result.returncode == 1
    assert "Target 'laptop' is invalid" in result.stderr
    assert "'path' is a required property" in result.stderr
    assert events(skills) == []


def test_rejects_repeated_target_ids(skills: Path, tmp_path: Path) -> None:
    result, _ = orchestrate(skills, tmp_path, ALPHA, {**BETA, "id": "repo"})
    assert result.returncode == 1
    assert "repeats target IDs: repo" in result.stderr


def test_supplied_research_skips_the_research_step(skills: Path, tmp_path: Path) -> None:
    research = tmp_path / "research.json"
    research.write_text("{}")
    result, out = orchestrate(skills, tmp_path, ALPHA, extra=("--research", research))
    assert result.returncode == 0, result.stderr
    stages = [e["stage"] for e in events(skills)]
    assert stages == ["collect", "questions", "assess", "report"]
    assert events(skills)[2]["research"] == str(research)
    assert not (out / "research.json").exists()


def test_stage_collect_runs_one_collector(skills: Path, tmp_path: Path) -> None:
    manifest = write_manifest(tmp_path / "targets.json", ALPHA, BETA)
    out = tmp_path / "laptop.json"
    result = run("stage.py", skills, "collect", "--manifest", manifest, "--target", "laptop")
    assert result.returncode == 2
    result = run(
        "stage.py", skills, "collect", "--manifest", manifest, "--target", "laptop", "--out", out
    )
    assert result.returncode == 0, result.stderr
    assert [e["target"] for e in events(skills)] == ["laptop"]
    assert out.is_file()


def test_stage_collect_checks_live_token_before_start(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("DIGITALOCEAN_TOKEN", raising=False)
    manifest = write_manifest(
        tmp_path / "targets.json",
        {
            "id": "team",
            "kind": "digitalocean-ssh-inventory",
            "name": "Example team",
            "capture": {"scope": "Example team", "directory": str(tmp_path / "evidence")},
        },
    )
    out = tmp_path / "team.json"
    result = run(
        "stage.py",
        SCRIPTS.parents[1],
        "collect",
        "--manifest",
        manifest,
        "--target",
        "team",
        "--out",
        out,
    )
    assert result.returncode == 4
    assert "DIGITALOCEAN_TOKEN is missing" in result.stderr
    assert not out.exists() and not (tmp_path / "evidence").exists()


def test_stage_collect_names_the_known_targets(skills: Path, tmp_path: Path) -> None:
    manifest = write_manifest(tmp_path / "targets.json", ALPHA, BETA)
    result = run(
        "stage.py", skills, "collect", "--manifest", manifest, "--target", "nope", "--out", "x"
    )
    assert result.returncode == 1
    assert "No target 'nope'" in result.stderr and "Targets: repo, laptop" in result.stderr


def test_stage_evaluate_and_report(skills: Path, tmp_path: Path) -> None:
    findings = tmp_path / "f.json"
    findings.write_text("{}")
    out = tmp_path / "out"
    result = run("stage.py", skills, "evaluate", findings, "--out", out, "--date", "2026-01-02")
    assert result.returncode == 0, result.stderr
    result = run("stage.py", skills, "report", out / "assessment.json", "--out", out)
    assert result.returncode == 0, result.stderr
    assert [e["stage"] for e in events(skills)] == ["questions", "research", "assess", "report"]
    assert (out / "cbom.cdx.json").is_file()
