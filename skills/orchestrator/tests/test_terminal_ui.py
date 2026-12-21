"""Exercise the Textual presentation without running provider or model stages."""

import asyncio
import json
import sys
from pathlib import Path

import pytest
from conftest import SCRIPTS
from rich.color import Color
from textual import events
from textual.widgets import Button, Input, OptionList, Static

sys.path.insert(0, str(SCRIPTS))
import interactive  # noqa: E402
import jobs  # noqa: E402
from terminal_ui import CANCEL, SetupApp, TargetPicker  # noqa: E402


def test_target_picker_stays_centered_and_selectable_after_resize(tmp_path: Path) -> None:
    answers = []

    def workflow(app: SetupApp) -> tuple[Path, None, Path]:
        app.set_phase(1, "Choose target")
        options = (("github-repository", "Code repository"), ("ssh", "SSH keys"))
        picker = TargetPicker((), None)
        answers.append(app.request("menu", "Choose target", options, back=False, picker=picker))
        return tmp_path / "targets.json", None, tmp_path

    async def drive() -> None:
        app = SetupApp(workflow)
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            picker = app.query_one("#choices", OptionList)
            assert abs(picker.region.center[0] - app.screen.region.center[0]) <= 1
            keys = app.query_one("#keys", Static)
            assert "↑ ↓  ← → Move" in str(keys.render())
            assert str(picker.get_option_at_index(0).prompt).startswith("›")
            await pilot.press("down")
            await pilot.resize_terminal(38, 12)
            assert "↑ ↓ Move" in str(keys.render())
            assert "esc Cancel" in str(keys.render())
            assert len(str(keys.render())) <= keys.content_size.width
            assert picker.highlighted == 1
            assert not str(picker.get_option_at_index(0).prompt).startswith("›")
            assert str(picker.get_option_at_index(1).prompt).startswith("›")
            assert picker.max_scroll_y == 0
            await pilot.resize_terminal(32, 10)
            assert app.screen.region.contains_region(app.query_one("#back").region)
            assert picker.max_scroll_y == 0
            await pilot.click(picker, offset=(3, picker.size.height - 1))
        assert app.error is None

    asyncio.run(drive())
    assert answers == ["ssh"]


def test_picker_and_input_positions_match_at_each_terminal_size(tmp_path: Path) -> None:
    def workflow(app: SetupApp) -> tuple[Path, None, Path]:
        options = (("github-repository", "Code repository"), ("ssh", "SSH keys"))
        picker = TargetPicker((), interactive.output_warning(tmp_path))
        app.request("menu", "What would you like to audit?", options, back=False, picker=picker)
        app.request("input", "Git repository URL or local directory")
        app.request("input", "Git ref (optional; default HEAD)", default="HEAD")
        app.request("menu", "Where are the SSH keys?", (("github-user", "GitHub user"),))
        app.request("input", "GitHub username", warning="Account visibility warning")
        app.request("menu", "Model host for review and research", (("codex", "Codex"),))
        return tmp_path / "targets.json", None, tmp_path

    async def drive() -> None:
        app = SetupApp(workflow)
        title_rows = {
            (120, 35): 11,
            (80, 28): 11,
            (80, 27): 8,
            (80, 24): 8,
            (80, 18): 2,
            (38, 12): 1,
            (32, 10): 0,
        }
        positions = {}
        widths = {}
        async with app.run_test(size=(120, 35)) as pilot:
            for selector in ("#choices", "#answer", "#answer", "#choices", "#answer", "#choices"):
                for size, title_row in title_rows.items():
                    await pilot.resize_terminal(*size)
                    await pilot.pause()
                    title = app.query_one("#prompt-title").region
                    entry = app.query_one(selector)
                    assert entry.has_focus
                    if size == (80, 24):
                        assert app.query_one("#form").max_scroll_y == 0
                    assert title.y == title_row
                    assert title.x == entry.region.x
                    assert title.width == entry.region.width
                    assert entry.region.width == widths.setdefault(size[0], entry.region.width)
                    assert entry.region.y == title.bottom
                    layout = (title.x, title.y, entry.region.y, entry.region.width)
                    assert layout == positions.setdefault(size, layout)
                    assert app.screen.region.contains_region(app.query_one("#back").region)
                await pilot.press("enter")
        assert app.error is None

    asyncio.run(drive())


def test_selected_target_stays_visible_when_list_shrinks(tmp_path: Path) -> None:
    answers = []

    def workflow(app: SetupApp) -> tuple[Path, None, Path]:
        options = (("github-repository", "Code repository"),)
        targets = tuple(f"owner/project-{i}" for i in range(20))
        picker = TargetPicker(targets, interactive.output_warning(tmp_path))
        answers.append(app.request("menu", "Choose target", options, back=False, picker=picker))
        return tmp_path / "targets.json", None, tmp_path

    async def drive() -> None:
        app = SetupApp(workflow)
        async with app.run_test(size=(100, 30)) as pilot:
            await pilot.pause()
            await pilot.press("down", "end")
            targets = app.query_one("#targets", OptionList)
            assert targets.has_focus and targets.highlighted == 19
            for width, height in ((38, 12), (80, 18), (32, 10), (100, 30)):
                await pilot.resize_terminal(width, height)
                await pilot.pause()
                assert targets.has_focus and targets.highlighted == 19
                assert targets.is_vertical_scroll_end
                assert targets.region.height >= 1
                assert app.screen.region.contains_region(app.query_one("#start").region)
                assert app.query_one("#selection").max_scroll_y == 0
                warning = app.query_one("#warning").region
                assert warning.y >= app.query_one("#actions").region.bottom
                keys = app.query_one("#keys")
                bottom = keys.region.y if keys.display else app.screen.region.bottom
                assert warning.bottom == bottom
            await pilot.press("down")
            assert app.query_one("#back").has_focus
            await pilot.press("up", "enter")
        assert app.error is None

    asyncio.run(drive())
    assert answers == ["19"]


def test_setup_resizes_without_losing_selection_input_or_target_context() -> None:
    answers = []
    path = "/projects/" + "long-directory/" * 6 + "assessment"

    def workflow(app: SetupApp) -> tuple[Path, None, Path]:
        options = (("repo", "Code repository"), ("ssh", "SSH keys"))
        answers.append(app.request("menu", "Choose source", options=options))
        app.set_phase(2, "Target details")
        answers.append(app.request("input", "Output directory"))
        context = ("Target details",) * 12 + (path,)
        options = (("edit", "Edit details"), ("back", "Back to targets"))
        answers.append(app.request("menu", "Change this target", options=options, context=context))
        return Path("targets.json"), None, Path(".")

    async def drive() -> None:
        app = SetupApp(workflow)
        async with app.run_test(size=(120, 35)) as pilot:
            await pilot.press("down")
            choices = app.query_one("#choices", OptionList)
            wide = choices.region
            await pilot.resize_terminal(40, 12)
            assert choices.region.width < wide.width
            assert choices.has_focus and choices.highlighted == 1
            await pilot.press("enter")
            field = app.query_one("#answer", Input)
            field.value = path
            await pilot.resize_terminal(120, 35)
            await pilot.resize_terminal(36, 10)
            assert field.has_focus and field.value == path
            assert field.scrollable_content_region.height == 1
            assert app.screen.region.contains_region(app.query_one("#continue").region)
            await pilot.click("#continue")
            await pilot.pause()
            assert choices.has_focus and choices.region.height >= 2
            assert app.screen.region.contains_region(choices.region)
            await pilot.press("shift+tab", "end")
            await pilot.pause()
            assert app.focused is not None and app.focused.scroll_y > 0
            await pilot.press("tab", "down")
            await pilot.resize_terminal(120, 35)
            await pilot.press("enter")
        assert app.error is None

    asyncio.run(drive())
    assert answers == ["ssh", path, "back"]


def test_all_arrows_move_between_choices_and_buttons_and_return_selects(tmp_path: Path) -> None:
    answers = []

    def workflow(app: SetupApp) -> tuple[Path, None, Path]:
        targets = (("github-repository", "Code repository"), ("ssh", "SSH keys"))
        answers.append(app.request("menu", "Choose target", targets, back=False))
        answers.append(app.request("menu", "Choose source", (("cloud", "Cloud"),)))
        actions = (("edit", "Edit details"), ("back", "Back to targets"))
        answers.append(app.request("menu", "Change this target", actions, context=("Scope",) * 15))
        return tmp_path / "targets.json", None, tmp_path

    async def drive() -> None:
        app = SetupApp(workflow)
        async with app.run_test(size=(80, 20)) as pilot:
            await pilot.pause()
            choices = app.query_one("#choices", OptionList)
            await pilot.press("right")
            assert choices.has_focus and choices.highlighted == 1
            await pilot.press("down")
            assert app.query_one("#back").has_focus
            await pilot.press("right")
            assert choices.has_focus and choices.highlighted == 0
            await pilot.press("left", "up", "enter")
            assert answers == ["ssh"]
            assert str(choices.get_option_at_index(0).prompt) == "›  Cloud"
            await pilot.press("down")
            assert not str(choices.get_option_at_index(0).prompt).startswith("›")
            await pilot.press("enter")
            assert answers == ["ssh", None]
            await pilot.press("left")
            assert choices.has_focus and choices.highlighted == 1
            assert str(choices.get_option_at_index(1).prompt) == "›  Back to targets"
            await pilot.press("right", "up")
            assert app.query_one("#details").has_focus
            await pilot.press("end", "down")
            assert choices.has_focus and choices.highlighted == 0
            await pilot.press("down", "shift+tab")
            assert app.query_one("#details").has_focus
            await pilot.press("enter")
        assert app.error is None

    asyncio.run(drive())
    assert answers == ["ssh", None, "back"]


def test_arrow_keys_move_focus_without_losing_menu_selection_or_editing(tmp_path: Path) -> None:
    answers = []

    def workflow(app: SetupApp) -> tuple[Path, None, Path]:
        options = (("repo", "Code repository"), ("ssh", "SSH keys"))
        answers.append(app.request("menu", "Choose source", options=options))
        answers.append(app.request("input", "Username"))
        return tmp_path / "targets.json", None, tmp_path

    async def drive() -> None:
        app = SetupApp(workflow)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("down", "right")
            assert app.query_one("#back").has_focus
            await pilot.press("left")
            assert app.query_one("#choices").has_focus
            await pilot.press("enter", "a", "c", "left", "b", "right")
            field = app.query_one("#answer", Input)
            assert field.has_focus and field.cursor_position == 3 and field.value == "abc"
            await pilot.press("down", "right")
            assert app.query_one("#continue").has_focus
            await pilot.press("left", "up")
            assert field.has_focus
            await pilot.press("down", "right", "enter")
        assert app.error is None

    asyncio.run(drive())
    assert answers == ["ssh", "abc"]


def test_terminal_shortcuts_edit_and_restore_text_without_submitting(tmp_path: Path) -> None:
    answers = []

    def workflow(app: SetupApp) -> tuple[Path, None, Path]:
        answers.append(app.request("input", "Name", initial="alpha beta"))
        return tmp_path / "targets.json", None, tmp_path

    async def drive() -> None:
        app = SetupApp(workflow)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            field = app.query_one("#answer", Input)
            await pilot.press("ctrl+a", "ctrl+k")
            assert field.value == ""
            await pilot.press("ctrl+y", "ctrl+a", "ctrl+f", "ctrl+f", "ctrl+b")
            assert field.cursor_position == 1
            await pilot.press("ctrl+k")
            assert field.value == "a"
            await pilot.press("ctrl+k", "ctrl+y", "ctrl+e", "ctrl+w")
            assert field.value == "alpha "
            await pilot.press("ctrl+y", "alt+b", "ctrl+u")
            assert field.value == "beta"
            await pilot.press("ctrl+y", "ctrl+a", "alt+f")
            assert field.cursor_position == 6
            # Traditional escape-prefixed Alt+D also carries a printable character.
            app.post_message(events.Key("alt+d", "d"))
            await pilot.pause()
            assert field.value == "alpha "
            await pilot.press("ctrl+y", "ctrl+backspace")
            assert field.value == "alpha "
            await pilot.press("ctrl+y", "ctrl+a", "ctrl+d", "ctrl+e", "ctrl+h")
            assert field.value == "lpha bet"
            await pilot.press("shift+left", "ctrl+k", "ctrl+y")
            assert field.value == "lpha bet" and field.has_focus
            assert not answers
            await pilot.press("enter")
        assert app.error is None

    asyncio.run(drive())
    assert answers == ["lpha bet"]


def test_output_warning_is_yellow_and_clears_on_next_prompt(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    warning = interactive.output_warning(tmp_path)
    assert warning == "Output folder already exists. This run may replace assessment files in it."

    def workflow(app: SetupApp) -> tuple[Path, None, Path]:
        picker = TargetPicker((), warning)
        options = (("ssh", "SSH keys"),)
        app.request("menu", "Choose target", options, back=False, picker=picker)
        app.request("input", "GitHub username")
        return tmp_path / "targets.json", None, tmp_path

    async def drive() -> None:
        app = SetupApp(workflow)
        async with app.run_test(size=(54, 22)) as pilot:
            await pilot.pause()
            context = app.query_one("#warning", Static)
            assert str(context.render()) == warning
            x = context.content_region.x - context.region.x
            assert context.get_style_at(x, 0).color == Color.parse("#ffdf60")
            assert context.get_style_at(x, 1).color == Color.parse("#ffdf60")
            await pilot.press("enter")
            assert not context.display
            await pilot.press("escape")
        assert app.error is None

    asyncio.run(drive())


def test_url_field_and_buttons_share_the_picker_highlight(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    url = "https://github.com/trailofbits/algo"

    def workflow(app: SetupApp) -> tuple[Path, None, Path]:
        options = (("github-repository", "Code repository"),)
        app.request("menu", "Choose target", options, back=False)
        app.request("input", "Git repository URL or local directory", initial=url)
        return tmp_path / "targets.json", None, tmp_path

    async def drive() -> None:
        app = SetupApp(workflow)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            purple = app.query_one("#prompt-title").rich_style.color
            gray = app.query_one("#brand").rich_style.color
            assert purple != gray
            await pilot.press("enter")
            field = app.query_one("#answer", Input)
            assert field.value == url
            for key, selector in (("down", "#back"), ("right", "#continue")):
                await pilot.press(key)
                button = app.query_one(selector)
                assert button.has_focus
                style = button.rich_style
                assert not style.underline
                assert (style.color if style.reverse else style.bgcolor) == purple
            for part in ("input--cursor", "input--selection"):
                style = field.get_component_rich_style(part)
                assert (style.color if style.reverse else style.bgcolor) in (purple, gray)
            await pilot.press("enter")
        assert app.error is None

    asyncio.run(drive())


def test_cancel_from_menu_returns_cancel_signal() -> None:
    answers = []

    def workflow(app: SetupApp) -> tuple[Path, None, Path]:
        answers.append(app.request("menu", "Audit source", options=(("repo", "Repository"),)))
        return Path("unused.json"), None, Path(".")

    async def drive() -> None:
        app = SetupApp(workflow)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("escape")
            await pilot.pause()
        assert app.error is None

    asyncio.run(drive())
    assert answers == [None]
    assert answers != [CANCEL]


@pytest.mark.parametrize("populated", [False, True])
def test_escape_exits_main_picker_without_saving(tmp_path: Path, populated: bool) -> None:
    collectors = jobs.discover(SCRIPTS.parents[1])

    def workflow(app: SetupApp) -> tuple[Path, str | None, Path]:
        interactive._ACTIVE_UI = app
        try:
            return interactive._create_manifest(tmp_path / "out", collectors)
        finally:
            interactive._ACTIVE_UI = None

    async def drive() -> None:
        app = SetupApp(workflow)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            if populated:
                await pilot.press("down", "enter", "enter")
                app.query_one("#answer", Input).value = "alice"
                await pilot.press("enter")
                await pilot.pause()
                assert app.query_one("#targets", OptionList).option_count == 1
            await pilot.press("escape")
            await pilot.pause()
            assert isinstance(app.error, interactive.Cancelled)

    asyncio.run(drive())
    assert not (tmp_path / "out").exists()


def test_ctrl_c_cancels_from_text_field() -> None:
    answers = []

    def workflow(app: SetupApp) -> tuple[Path, None, Path]:
        answers.append(app.request("input", "GitHub username"))
        return Path("unused.json"), None, Path(".")

    async def drive() -> None:
        app = SetupApp(workflow)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("ctrl+c")
            await pilot.pause()
        assert app.error is None

    asyncio.run(drive())
    assert answers == [CANCEL]


def test_picker_adds_and_removes_targets_before_start(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("MTP_MODEL_HOST", "codex")
    collectors = jobs.discover(SCRIPTS.parents[1])

    def workflow(app: SetupApp) -> tuple[Path, str | None, Path]:
        interactive._ACTIVE_UI = app
        try:
            return interactive._create_manifest(tmp_path / "out", collectors)
        finally:
            interactive._ACTIVE_UI = None

    async def drive() -> None:
        app = SetupApp(workflow)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            choices = app.query_one("#choices", OptionList)
            targets = app.query_one("#targets", OptionList)
            start = app.query_one("#start")
            cancel = app.query_one("#back")
            assert targets.option_count == 0 and start.disabled
            assert start.region.y == cancel.region.y > choices.region.bottom
            await pilot.click("#start")
            await pilot.press("up")
            assert cancel.has_focus
            await pilot.press("down")
            assert choices.has_focus
            for name in ("alpha", "beta"):
                await pilot.press("enter")
                app.query_one("#answer", Input).value = f"https://github.com/owner/{name}"
                await pilot.press("enter", "enter")
                await pilot.pause()
                assert choices.has_focus and not start.disabled
            assert targets.option_count == 2
            assert str(targets.get_option_at_index(0).prompt).strip() == "owner/alpha (ref HEAD)"
            assert str(targets.get_option_at_index(1).prompt).strip() == "owner/beta (ref HEAD)"
            assert choices.region.bottom <= targets.region.y < start.region.y
            await pilot.press("down", "down", "right")
            assert targets.has_focus and targets.highlighted == 1
            await pilot.resize_terminal(38, 12)
            assert targets.has_focus and targets.highlighted == 1
            assert app.screen.region.contains_region(start.region)
            await pilot.press("enter", "down", "enter")  # Remove beta
            await pilot.pause()
            assert targets.option_count == 1 and not start.disabled
            await pilot.resize_terminal(32, 10)
            assert app.screen.region.contains_region(start.region)
            await pilot.press("down", "down", "enter", "down", "enter")
            await pilot.pause()
            assert targets.option_count == 0 and start.disabled
            assert choices.has_focus
            await pilot.click("#back")
        assert isinstance(app.error, interactive.Cancelled)

    asyncio.run(drive())
    assert not (tmp_path / "out").exists()


def test_escape_while_adding_keeps_existing_target(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("MTP_MODEL_HOST", "codex")
    collectors = jobs.discover(SCRIPTS.parents[1])

    def workflow(app: SetupApp) -> tuple[Path, str | None, Path]:
        interactive._ACTIVE_UI = app
        try:
            return interactive._create_manifest(tmp_path / "out", collectors)
        finally:
            interactive._ACTIVE_UI = None

    async def drive() -> None:
        app = SetupApp(workflow)
        async with app.run_test(size=(90, 28)) as pilot:
            await pilot.pause()
            await pilot.press("down", "enter")  # SSH keys
            await pilot.pause()
            await pilot.press("enter")  # GitHub user
            await pilot.pause()
            app.query_one("#answer", Input).value = "alice"
            await pilot.press("enter")
            await pilot.pause()
            targets = app.query_one("#targets", OptionList)
            assert targets.option_count == 1
            assert "alice" in str(targets.get_option_at_index(0).prompt)

            await pilot.press("down", "enter", "escape")  # Back out of SSH setup
            await pilot.pause()
            assert targets.option_count == 1

            await pilot.press("enter")  # Add code repository
            await pilot.pause()
            assert app.query_one("#answer", Input).display
            app.query_one("#answer", Input).value = "https://github.com/owner/repo"
            await pilot.press("enter")
            await pilot.pause()
            assert "Git ref" in str(app.query_one("#prompt-title", Static).render())
            await pilot.press("escape")  # Git ref -> repository URL
            await pilot.pause()
            title = app.query_one("#prompt-title", Static)
            assert str(title.render()) == "Git repository URL or local directory"
            field = app.query_one("#answer", Input)
            assert field.value == "https://github.com/owner/repo"
            await pilot.press("ctrl+a", "ctrl+k")
            assert field.value == "" and field.placeholder != "https://github.com/owner/repo"
            await pilot.press("escape")  # Repository URL -> target type
            await pilot.pause()
            assert "What would you like to audit?" in str(
                app.query_one("#prompt-title", Static).render()
            )
            assert targets.option_count == 1
            assert "alice" in str(targets.get_option_at_index(0).prompt)

            await pilot.press("up", "enter")  # Start with the original target
            await pilot.pause()
        assert app.error is None

    asyncio.run(drive())
    saved = tmp_path / "out" / "targets.json"
    assert json.loads(saved.read_text()) == {
        "targets": [{"id": "alice", "kind": "github-user", "username": "alice"}]
    }


def test_ssh_picker_opens_name_then_scope_and_preserves_input(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("GH_TOKEN", "present")
    collectors = jobs.discover(SCRIPTS.parents[1])

    def workflow(app: SetupApp) -> tuple[Path, str | None, Path]:
        interactive._ACTIVE_UI = app
        try:
            return interactive._create_manifest(tmp_path / "out", collectors)
        finally:
            interactive._ACTIVE_UI = None

    async def drive() -> None:
        app = SetupApp(workflow)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("down", "enter")
            choices = app.query_one("#choices", OptionList)
            labels = [str(option.prompt).lstrip("› ") for option in choices.options]
            assert labels[:5] == [
                "GitHub user",
                "GitHub organization",
                "GitLab user",
                "GitLab group",
                "GitLab project",
            ]
            assert "GitHub SSH endpoint" in labels and "AWS EC2 key pairs" in labels
            assert choices.max_scroll_y == 0
            await pilot.press("down", "enter")
            field = app.query_one("#answer", Input)
            assert field.has_focus
            assert not app.query_one("#warning").display
            field.value = "trailofbits"
            await pilot.press("enter")
            assert choices.has_focus and choices.get_option_at_index(0).id == "public"
            await pilot.press("escape")
            assert field.has_focus and field.value == "trailofbits"
            await pilot.press("escape", "end")
            await pilot.resize_terminal(38, 12)
            await pilot.pause()
            assert choices.has_focus and choices.is_vertical_scroll_end
            await pilot.press("escape")
            assert app.query_one("#targets", OptionList).option_count == 0
            await pilot.press("ctrl+c")
        assert isinstance(app.error, interactive.Cancelled)

    asyncio.run(drive())


def test_host_choice_starts_audit_and_escape_returns_to_picker(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.delenv("MTP_MODEL_HOST", raising=False)
    monkeypatch.delenv("CLAUDECODE", raising=False)
    monkeypatch.setattr(interactive.shutil, "which", lambda _: "/installed")
    collectors = jobs.discover(SCRIPTS.parents[1])
    out = tmp_path / "out"

    def workflow(app: SetupApp) -> tuple[Path, str | None, Path]:
        interactive._ACTIVE_UI = app
        try:
            return interactive._create_manifest(out, collectors)
        finally:
            interactive._ACTIVE_UI = None

    async def drive() -> None:
        app = SetupApp(workflow)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("down", "enter", "enter")
            app.query_one("#answer", Input).value = "alice"
            await pilot.press("enter", "up", "enter")
            assert "Model host" in str(app.query_one("#prompt-title", Static).render())
            await pilot.press("escape")
            assert app.query_one("#targets", OptionList).option_count == 1
            assert not out.exists()
            await pilot.press("up", "enter", "down", "enter")
            await pilot.pause()
            assert app.return_value == (out / "targets.json", "claude", out)
        assert app.error is None

    asyncio.run(drive())
    assert (out / "targets.json").is_file()


def test_full_setup_shows_target_and_visibility_before_saving(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("MTP_MODEL_HOST", "codex")
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("NO_COLOR", raising=False)
    collectors = jobs.discover(SCRIPTS.parents[1])

    def workflow(app: SetupApp) -> tuple[Path, str | None, Path]:
        interactive._ACTIVE_UI = app
        try:
            return interactive._create_manifest(tmp_path / "out", collectors)
        finally:
            interactive._ACTIVE_UI = None

    async def drive() -> None:
        app = SetupApp(workflow)
        async with app.run_test(size=(90, 28)) as pilot:
            await pilot.pause()
            await pilot.press("down", "enter")  # SSH keys
            await pilot.pause()
            await pilot.press("down", "enter")  # GitHub organization
            await pilot.pause()
            notice = app.query_one("#notice", Static)
            assert not notice.display
            warning = app.query_one("#warning", Static)
            assert str(warning.render()) == (
                "GH_TOKEN is not set. This organization audit will include public members only."
            )
            for width, height in ((90, 28), (38, 12), (80, 24)):
                await pilot.resize_terminal(width, height)
                await pilot.pause()
                assert warning.region.height == 1
                assert warning.region.y >= app.query_one("#actions").region.bottom
                assert warning.region.bottom == app.query_one("#keys").region.y
                x = warning.content_region.x - warning.region.x
                assert warning.get_style_at(x, 0).color == Color.parse("#ffdf60")
            await pilot.press("enter")  # Empty organization name
            await pilot.pause()
            assert warning.display and notice.display
            assert "Invalid target" in str(notice.render())
            app.query_one("#answer", Input).value = "example"
            await pilot.press("enter")
            await pilot.pause()
            assert "Step 1 of 3" in str(app.query_one("#progress-label", Static).render())
            targets = app.query_one("#targets", OptionList)
            label = str(targets.get_option_at_index(0).prompt).strip()
            assert label == "GitHub organisation example (SSH keys)"
            assert not app.query_one("#warning").display
            assert [str(button.label) for button in app.query(Button) if button.display] == [
                "Cancel",
                "Start audit",
            ]
            await pilot.click("#start")  # Start audit
            await pilot.pause()
            assert (tmp_path / "out" / "targets.json").is_file()
        assert app.error is None

    asyncio.run(drive())
    saved = tmp_path / "out" / "targets.json"
    assert json.loads(saved.read_text()) == {
        "targets": [
            {
                "id": "example",
                "kind": "github-organization",
                "organization": "example",
                "membershipScope": "public",
            }
        ]
    }


@pytest.mark.parametrize(
    ("kind", "name", "fields", "capture"),
    [
        (
            "aws-ssh-inventory",
            "AWS EC2 key pairs",
            (("us-east-1", "us-east-1"), ("sandbox", ""), ("AWS sandbox / us-east-1", "")),
            {"region": "us-east-1", "scope": "AWS EC2 key pairs"},
        ),
        (
            "gcp-os-login-profile",
            "Google Cloud OS Login profile",
            (("example-project", "example-project"), ("admin@example.test", "admin@example.test")),
            {"project": "example-project", "account": "admin@example.test"},
        ),
    ],
)
def test_cloud_only_menu_prefills_name_and_shows_examples(
    monkeypatch, tmp_path: Path, kind, name, fields, capture
) -> None:
    monkeypatch.setenv("MTP_MODEL_HOST", "codex")
    collector = jobs.discover(SCRIPTS.parents[1])[kind]

    def workflow(app: SetupApp) -> tuple[Path, str | None, Path]:
        interactive._ACTIVE_UI = app
        try:
            return interactive._create_manifest(tmp_path / "out", {kind: collector})
        finally:
            interactive._ACTIVE_UI = None

    async def drive() -> None:
        app = SetupApp(workflow)
        async with app.run_test(size=(90, 28)) as pilot:
            await pilot.pause()
            await pilot.press("enter", "enter")  # SSH keys, source
            await pilot.pause()
            answer = app.query_one("#answer", Input)
            assert answer.value == name
            await pilot.press("enter", "enter")  # Keep the name and choose live capture
            await pilot.pause()
            for example, value in (*fields, ("~/cloud-ssh/evidence", str(tmp_path / "capture"))):
                assert not answer.value
                assert answer.placeholder == f"e.g. {example}"
                answer.value = value
                await pilot.press("enter")
                await pilot.pause()
            targets = app.query_one("#targets", OptionList)
            label = str(targets.get_option_at_index(0).prompt)
            for value in capture.values():
                assert value in label
            await pilot.press("up", "enter")
            await pilot.pause()
        assert app.error is None

    asyncio.run(drive())
    (saved,) = json.loads((tmp_path / "out" / "targets.json").read_text())["targets"]
    assert saved["name"] == name
    assert saved["capture"] == {**capture, "directory": str(tmp_path / "capture")}
