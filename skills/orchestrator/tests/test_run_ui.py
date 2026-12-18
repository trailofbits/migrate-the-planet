"""Exercise the live audit screen with local subprocesses only."""

import asyncio
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import SCRIPTS
from rich.color import Color
from textual.widgets import Button, Static

sys.path.insert(0, str(SCRIPTS))
import run_ui  # noqa: E402


@pytest.mark.parametrize(("platform", "opener"), [("darwin", "open"), ("linux", "xdg-open")])
def test_open_path_uses_platform_opener(
    monkeypatch: pytest.MonkeyPatch, platform: str, opener: str
) -> None:
    calls = []

    def run(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(returncode=0, stderr="")

    monkeypatch.setattr(run_ui, "sys", SimpleNamespace(platform=platform))
    monkeypatch.setattr(run_ui, "subprocess", SimpleNamespace(run=run))
    run_ui.open_path(Path("report.pdf"))

    assert calls == [
        ([opener, "report.pdf"], {"capture_output": True, "text": True, "check": False})
    ]


def test_open_path_reports_missing_linux_opener(monkeypatch: pytest.MonkeyPatch):
    def missing(*args, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(run_ui, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(run_ui, "subprocess", SimpleNamespace(run=missing))
    with pytest.raises(OSError, match="xdg-open is unavailable"):
        run_ui.open_path(Path("report.pdf"))


async def wait_for_completion(app: run_ui.RunApp) -> None:
    for _ in range(100):
        if app.returncode is not None:
            return
        await asyncio.sleep(0.05)
    raise AssertionError("audit did not reach the completion screen")


async def wait_for_messages(app: run_ui.RunApp, count: int) -> None:
    for _ in range(100):
        if len(app.query("#log Static")) >= count:
            return
        await asyncio.sleep(0.05)
    raise AssertionError(f"expected {count} messages in the audit log")


def test_run_screen_shows_stage_heartbeat_and_completion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "assessment"
    out.mkdir()
    command = [
        sys.executable,
        "-c",
        "from pathlib import Path; import sys; "
        'print(\'{"event":"stage","message":"Collecting targets"}\'); '
        "Path(sys.argv[1]).write_bytes(b'report')",
        str(out / "report.pdf"),
    ]
    opened: list[Path] = []
    monkeypatch.setattr(run_ui, "open_path", opened.append)

    async def drive() -> None:
        app = run_ui.RunApp(command, out)
        async with app.run_test(size=(90, 28)) as pilot:
            await wait_for_completion(app)
            await pilot.pause()
            assert app.returncode == 0
            assert "Audit complete" in str(app.query_one("#title", Static).render())
            assert str(app.query_one("#log Static", Static).render()) == "▸ Collecting targets"
            assert "Collecting targets" in str(app.query_one("#stage", Static).render())
            assert "Elapsed" in str(app.query_one("#heartbeat", Static).render())
            assert not app.query_one("#open-report", Button).disabled
            assert not app.query_one("#open-folder", Button).disabled
            await pilot.click("#open-report")
            await pilot.click("#open-folder")
            for _ in range(20):
                if len(opened) == 2:
                    break
                await asyncio.sleep(0.05)
            assert opened == [out / "report.pdf", out]
            await pilot.click("#close")

    asyncio.run(drive())


def test_run_uses_severity_colors_and_keeps_counts_purple(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    command = [
        sys.executable,
        "-c",
        "import progress; progress.stage('Review'); progress.item(1, 19, 'Reviewed'); "
        "progress.warn('Partial coverage'); print('warning: retrying', flush=True); "
        "print('error: bad input', flush=True); "
        "progress.error('Stopped'); raise SystemExit(1)",
    ]

    async def drive() -> None:
        app = run_ui.RunApp(command, tmp_path)
        async with app.run_test(size=(90, 28)) as pilot:
            await wait_for_completion(app)
            await pilot.pause()
            stage, item, warning, retry, diagnostic, error = app.query("#log Static")
            assert "1/19" in str(item.render())
            assert "Warning: Partial coverage" in str(warning.render())
            assert "Error: Stopped" in str(error.render())
            heading = stage.get_style_at(0, 0)
            assert heading.bold and heading.color == app.query_one("#brand").rich_style.color
            assert item.get_style_at(2, 0).color == Color.parse("#9986e8")
            for widget in (warning, retry, app.query_one("#notice")):
                assert widget.get_style_at(0, 0).color == Color.parse("#ffbf55")
            for widget in (diagnostic, error, app.query_one("#title")):
                assert widget.get_style_at(0, 0).color == Color.parse("#ff7070")
            await pilot.press("ctrl+q")

    asyncio.run(drive())


def test_resize_reflows_existing_log_and_keeps_completion_actions_visible(tmp_path: Path) -> None:
    message = "Checking " + "repository/" * 7 + "keys"
    command = [sys.executable, "-c", f"print({message!r})"]

    async def drive() -> None:
        app = run_ui.RunApp(command, tmp_path / "output")
        async with app.run_test(size=(150, 32)) as pilot:
            await wait_for_completion(app)
            await pilot.pause()
            log = app.query_one("#log")
            title = app.query_one("#title")
            assert title.region.y == 11
            assert log.region.width == app.query_one("#monitor").content_size.width
            row = log.query_one(Static)
            assert row.size.height == 1
            await pilot.resize_terminal(80, 24)
            assert title.region.y == 8
            await pilot.resize_terminal(80, 18)
            assert title.region.y == 2
            await pilot.resize_terminal(32, 10)
            assert title.region.y == 0
            await pilot.resize_terminal(38, 12)
            assert title.region.y == 1
            assert log.size.height > 0 and log.max_scroll_x == 0
            assert row.size.height > 1
            x, y = row.region.offset
            await pilot.mouse_down(offset=(x, y))
            end = (row.region.right - 1, row.region.bottom - 1)
            await pilot.hover(offset=end)
            await pilot.mouse_up(offset=end)
            assert app.screen.get_selected_text() == message
            for button in app.query(Button):
                assert app.screen.region.contains_region(button.region)
                assert button.region.height > 0
            await pilot.resize_terminal(150, 32)
            assert title.region.y == 11
            assert row.size.height == 1 and str(row.render()) == message
            await pilot.click("#close")

    asyncio.run(drive())


def test_arrows_scroll_and_reach_enabled_result_actions(tmp_path: Path) -> None:
    command = [sys.executable, "-c", "print('Reviewing keys\\n' * 40)"]

    async def drive() -> None:
        app = run_ui.RunApp(command, tmp_path)
        async with app.run_test(size=(110, 24)) as pilot:
            await wait_for_completion(app)
            await pilot.pause()
            log = app.query_one("#log")
            await pilot.press("up")
            await pilot.pause()
            assert log.has_focus and log.scroll_y < log.max_scroll_y
            await pilot.press("right")
            assert app.query_one("#open-folder").has_focus
            await pilot.resize_terminal(38, 12)
            assert app.query_one("#open-folder").has_focus
            await pilot.press("right")
            assert app.query_one("#close").has_focus
            await pilot.press("left", "left")
            assert log.has_focus
            await pilot.press("left", "enter")
        assert app.returncode == 0

    asyncio.run(drive())


def test_down_leaves_finished_log_and_return_opens_selected_action(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    command = [sys.executable, "-c", "print('Checking keys\\n' * 40)"]
    opened: list[Path] = []
    monkeypatch.setattr(run_ui, "open_path", opened.append)

    async def drive() -> None:
        app = run_ui.RunApp(command, tmp_path)
        async with app.run_test(size=(38, 12)) as pilot:
            await wait_for_completion(app)
            await pilot.pause()
            await pilot.press("end", "down")
            assert app.query_one("#open-folder").has_focus
            await pilot.press("enter", "up")
            assert app.query_one("#log").has_focus
            await pilot.press("home", "up")
            assert app.query_one("#close").has_focus
            await pilot.press("enter")
        assert opened == [tmp_path.resolve()]

    asyncio.run(drive())


def test_run_screen_can_stop_child_process(tmp_path: Path) -> None:
    (tmp_path / "report.pdf").write_bytes(b"earlier report")
    command = [
        sys.executable,
        "-c",
        "import time; print('Reviewing repository files\\n' * 40, flush=True); time.sleep(30)",
    ]

    async def drive() -> None:
        app = run_ui.RunApp(command, tmp_path)
        async with app.run_test(size=(90, 28)) as pilot:
            log = app.query_one("#log")
            await wait_for_messages(app, 40)
            await pilot.pause()
            app._tick()
            assert "last update" in str(app.query_one("#heartbeat", Static).render())
            await pilot.resize_terminal(110, 10)
            assert log.is_vertical_scroll_end
            await pilot.press("home")
            await pilot.pause()
            await pilot.resize_terminal(40, 14)
            assert log.scroll_y == 0 and log.max_scroll_y > 0
            await pilot.press("ctrl+c")
            await wait_for_completion(app)
            assert app.returncode == 130
            assert "Audit stopped" in str(app.query_one("#title", Static).render())
            assert app.query_one("#open-report", Button).disabled
            assert "earlier audits" in str(app.query_one("#notice", Static).render())
            await pilot.click("#close")

    asyncio.run(drive())


def test_select_and_copy_during_run_and_after_completion(tmp_path: Path, monkeypatch) -> None:
    copied = []
    monkeypatch.setattr(run_ui.RunApp, "copy_to_clipboard", lambda self, text: copied.append(text))
    command = [
        sys.executable,
        "-c",
        "import time; print('Checking keys\\nReview complete', flush=True); time.sleep(30)",
    ]

    async def drive() -> None:
        app = run_ui.RunApp(command, tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            log = app.query_one("#log")
            await wait_for_messages(app, 2)
            await pilot.press("y")
            assert not copied and app.returncode is None
            await pilot.pause()
            x, y = log.scrollable_content_region.offset
            await pilot.mouse_down(offset=(x + 9, y))
            await pilot.hover(offset=(x + 6, y + 1))
            await pilot.mouse_up(offset=(x + 6, y + 1))
            assert app.screen.get_selected_text() == "keys\nReview"
            app._receive("Another update")
            await pilot.pause()
            await pilot.press("ctrl+c")
            assert copied == ["keys\nReview"]
            assert app.returncode is None
            await pilot.press("ctrl+q")
            await wait_for_completion(app)
            await pilot.pause()
            x, y = log.scrollable_content_region.offset
            await pilot.mouse_down(offset=(x, y))
            await pilot.hover(offset=(x + 7, y))
            await pilot.mouse_up(offset=(x + 7, y))
            await pilot.press("y")
            assert copied[-1] == "Checking"
            await pilot.click("#close")

    asyncio.run(drive())


@pytest.mark.parametrize("fails", [False, True])
def test_macos_clipboard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fails: bool) -> None:
    app = run_ui.RunApp([], tmp_path)
    notices = []
    calls = []

    def pbcopy(command, **kwargs):
        calls.append((command, kwargs["input"]))
        if fails:
            raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(subprocess, "run", pbcopy)
    monkeypatch.setattr(app, "notify", lambda message, **kwargs: notices.append(message))
    app.copy_to_clipboard("▸ Collect\nReview")
    assert calls == [(["/usr/bin/pbcopy"], "▸ Collect\nReview")]
    assert notices[0].startswith("Could not copy" if fails else "Copied")


def test_failed_run_warns_about_earlier_outputs(tmp_path: Path) -> None:
    report = tmp_path / "report.pdf"
    report.write_bytes(b"earlier report")
    (tmp_path / "assessment.json").write_text("{}")
    (tmp_path / "findings").mkdir()
    command = [sys.executable, "-c", "raise SystemExit(1)"]

    async def drive() -> None:
        app = run_ui.RunApp(command, tmp_path)
        async with app.run_test(size=(90, 28)) as pilot:
            await wait_for_completion(app)
            assert app.returncode == 1
            assert "Audit failed" in str(app.query_one("#title", Static).render())
            assert "earlier audits" in str(app.query_one("#notice", Static).render())
            assert not app.query("#log Static")
            assert app.query_one("#open-report", Button).disabled
            assert not app.query_one("#open-folder", Button).disabled
            await pilot.click("#close")

    asyncio.run(drive())
    assert report.read_bytes() == b"earlier report"


def test_preflight_block_shows_setup_command_and_waits_for_close(tmp_path: Path) -> None:
    command = [
        sys.executable,
        "-c",
        "print('orchestrate: Required setup is missing', flush=True); "
        "print('  Run: export DIGITALOCEAN_TOKEN=\\'<token>\\'', flush=True); "
        "raise SystemExit(4)",
    ]

    async def drive() -> None:
        app = run_ui.RunApp(command, tmp_path / "output")
        async with app.run_test(size=(90, 28)) as pilot:
            await wait_for_completion(app)
            await pilot.pause()
            assert app.returncode == 4
            assert "Audit blocked" in str(app.query_one("#title", Static).render())
            assert "Run: export DIGITALOCEAN_TOKEN" in str(app.query("#log Static")[1].render())
            assert "close this screen" in str(app.query_one("#stage", Static).render())
            assert "No collection started" in str(app.query_one("#notice", Static).render())
            assert app.query_one("#close", Button).has_focus
            await pilot.click("#close")

    asyncio.run(drive())
