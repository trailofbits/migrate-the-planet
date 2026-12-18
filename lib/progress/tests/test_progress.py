import json

import pytest

import progress


def report() -> None:
    progress.stage("Collect trailofbits/algo", target="algo")
    progress.step("Found 120 leads in 40 files")
    progress.item(3, 9, "Reviewed `roles/strongswan/tasks/main.yml`")
    progress.warn("Trailmark is not installed")
    progress.table(["Stage", "Result"], [["Collect", "167 uses"]])
    progress.done("167 uses, 1 gap")
    progress.error("Cannot save the report")


def test_markdown_is_the_default(monkeypatch, capsys):
    monkeypatch.delenv("MTP_PROGRESS", raising=False)
    report()
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == (
        "\n## Collect trailofbits/algo\n"
        "- Found 120 leads in 40 files\n"
        "- [3/9] Reviewed `roles/strongswan/tasks/main.yml`\n"
        "> **Warning:** Trailmark is not installed\n"
        "\n| Stage | Result |\n| --- | --- |\n| Collect | 167 uses |\n"
        "\n**Done:** 167 uses, 1 gap\n"
        "> **Error:** Cannot save the report\n"
    )


def test_json_lines_carry_event_and_fields(monkeypatch, capsys):
    monkeypatch.setenv("MTP_PROGRESS", "json")
    report()
    events = [json.loads(line) for line in capsys.readouterr().err.splitlines()]
    assert [e["event"] for e in events] == [
        "stage",
        "step",
        "item",
        "warning",
        "table",
        "done",
        "error",
    ]
    assert events[0] == {"event": "stage", "message": "Collect trailofbits/algo", "target": "algo"}
    assert (events[2]["index"], events[2]["total"]) == (3, 9)
    assert events[6] == {"event": "error", "message": "Cannot save the report"}
    assert events[4]["rows"] == [["Collect", "167 uses"]]


@pytest.mark.parametrize("mode", ["quiet"])
def test_quiet_prints_nothing(monkeypatch, capsys, mode):
    monkeypatch.setenv("MTP_PROGRESS", mode)
    report()
    assert capsys.readouterr().err == ""
