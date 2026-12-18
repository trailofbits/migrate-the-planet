"""Textual presentation for the interactive target-manifest workflow."""

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from queue import Queue
from typing import Any

from audit_ui import EMPHASIS, GRAY, AuditApp, ScrollPane
from rich.text import Text
from textual import events, work
from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.geometry import Size
from textual.widgets import Button, Input, Label, OptionList, Static
from textual.widgets.option_list import Option

CANCEL = object()
WARNING_STYLE = "bold #ffdf60"
OUTPUT_WARNING = "Output folder already exists. This run may replace assessment files in it."
Result = tuple[Path, str | None, Path]


@dataclass(frozen=True)
class TargetPicker:
    """Selected targets and the optional output warning for the picker."""

    targets: tuple[str, ...]
    warning: str | None


class AuditInput(Input):
    """Use terminal editing shortcuts without overwriting the system clipboard."""

    BINDINGS = [
        ("ctrl+b", "cursor_left", "Previous character"),
        ("ctrl+f", "cursor_right", "Next character"),
        ("ctrl+h", "delete_left", "Backspace"),
        ("alt+b,alt+left", "cursor_left_word", "Previous word"),
        ("alt+f,alt+right", "cursor_right_word", "Next word"),
        ("ctrl+k", "kill('end')", "Cut to end"),
        ("ctrl+u", "kill('start')", "Cut to start"),
        ("ctrl+w,ctrl+backspace,alt+backspace", "kill('left')", "Cut previous word"),
        ("alt+d,ctrl+delete", "kill('right')", "Cut next word"),
        ("ctrl+y", "yank", "Restore cut text"),
    ]

    def __init__(self) -> None:
        super().__init__(id="answer", select_on_focus=False)
        self._cut_text = ""

    def on_key(self, event: events.Key) -> None:
        # Some terminals include the printable letter in an Alt shortcut.
        if event.key in ("alt+b", "alt+f", "alt+d"):
            event.prevent_default()

    def action_kill(self, motion: str) -> None:
        """Cut the selection or the text between the cursor and the requested boundary."""
        if self.selection.is_empty:
            move = {
                "start": self.action_home,
                "end": self.action_end,
                "left": self.action_cursor_left_word,
                "right": self.action_cursor_right_word,
            }[motion]
            move(select=True)
        if text := self.selected_text:
            self._cut_text = text
            self.delete_selection()

    def action_yank(self) -> None:
        """Insert the last cut at the cursor or replace the selection."""
        if self._cut_text:
            self.replace(self._cut_text, *self.selection)


class AuditMenu(OptionList):
    """Navigate menu items and adjacent buttons as one sequence."""

    BINDINGS = [
        ("up", "app.previous_row", "Previous row"),
        ("left", "app.move(-1)", "Previous"),
        ("right,down", "app.move(1)", "Next"),
    ]

    TARGET_HINTS = {
        "github-repository": "GitHub or local checkout",
        "ssh": "Accounts, hosts and cloud",
    }

    def __init__(self, *, id: str) -> None:
        super().__init__(id=id)
        self._labels: list[Text] = []
        self._marked: int | None = None

    def set_rows(self, options: tuple[tuple[str, str], ...], *, hints: bool = False) -> None:
        """Replace the menu rows and reset the cursor to the first option."""
        self._labels.clear()
        self._marked = None
        rows: list[Option | None] = []
        for index, (key, label) in enumerate(options):
            text = Text(label)
            if hints:
                if index:
                    rows.append(None)
                text.stylize("bold")
                text.append("\n   ").append(self.TARGET_HINTS[key], style=f"not bold {GRAY}")
            self._labels.append(text)
            rows.append(Option(self._choice_prompt(index), id=key))
        self.clear_options().add_options(rows)
        self.highlighted = 0 if options else None
        self.refresh_cursor()

    def _choice_prompt(self, index: int) -> Text:
        marker = "›  " if index == self._marked else "   "
        return Text().append(marker, style=EMPHASIS).append(self._labels[index])

    def refresh_cursor(self) -> None:
        """Mark just the focused row, including when moving between lists."""
        current = self.highlighted if self.has_focus else None
        if current == self._marked:
            return
        previous, self._marked = self._marked, current
        for index in (previous, current):
            if index is not None:
                self.replace_option_prompt_at_index(index, self._choice_prompt(index))

    def on_option_list_option_highlighted(self) -> None:
        self.refresh_cursor()

    def on_resize(self) -> None:
        if self.has_focus:
            self.call_after_refresh(self.scroll_to_highlight)


class SetupApp(AuditApp[Result | None]):
    """Display each workflow request in one styled terminal application."""

    SUB_TITLE = "Post-quantum audit setup"
    BINDINGS = [
        ("enter", "select_choice", "Select"),
        ("escape", "previous_prompt", "Back"),
        ("ctrl+c", "cancel", "Cancel"),
        ("ctrl+q", "cancel", "Cancel"),
    ]

    def __init__(self, workflow: Callable[["SetupApp"], Result]) -> None:
        super().__init__()
        self.workflow = workflow
        self.error: Exception | None = None
        self._pending: Queue[Any] | None = None
        self._can_go_back = True
        self._kinds: tuple[tuple[str, str], ...] = ()
        self._show_hints = False

    def compose(self) -> ComposeResult:
        with Horizontal(id="masthead"):
            yield Static(self.title, id="brand")
            yield Static("Step 1 of 3", id="progress-label")
        with Container(id="workspace"):
            with Vertical(id="form"):
                yield Label("Choose a target", id="prompt-title")
                with ScrollPane(id="details"):
                    yield Static(id="context")
                with Container(id="menu"):
                    yield AuditMenu(id="choices")
                with Vertical(id="selection", classes="home-only"):
                    yield Static(id="targets-title")
                    yield Static("No targets selected", id="empty")
                    yield AuditMenu(id="targets")
                yield AuditInput()
                yield Static(id="default")
                yield Static(id="notice")
                with Horizontal(id="actions"):
                    yield Button("Back", id="back", compact=True)
                    yield Button(
                        "Start audit",
                        id="start",
                        variant="primary",
                        compact=True,
                        classes="home-only",
                    )
                    yield Button("Continue", id="continue", variant="primary", compact=True)
        yield Static(id="warning")
        yield Static(id="keys")

    def on_mount(self) -> None:
        self.query_one("#details").display = False
        self.query_one("#answer").display = False
        self.query_one("#default").display = False
        self.query_one("#notice").display = False
        self.query_one("#continue").display = False
        self._run_workflow()

    @work(thread=True)
    def _run_workflow(self) -> None:
        try:
            result = self.workflow(self)
        except Exception as error:
            self.error = error
            self.call_from_thread(self.exit)
        else:
            self.call_from_thread(self.exit, result)

    def request(
        self,
        kind: str,
        title: str,
        options: tuple[tuple[str, str], ...] = (),
        *,
        context: tuple[str, ...] = (),
        default: str = "",
        back: bool = True,
        placeholder: str = "",
        initial: str = "",
        warning: str | None = None,
        picker: TargetPicker | None = None,
    ) -> Any:
        response: Queue[Any] = Queue(maxsize=1)
        self.call_from_thread(
            self._show_request,
            response,
            kind,
            title,
            options=options,
            context=context,
            default=default,
            back=back,
            placeholder=placeholder,
            initial=initial,
            warning=picker.warning if picker else warning,
            picker=picker,
        )
        return response.get()

    def _show_request(
        self,
        response: Queue[Any],
        kind: str,
        title: str,
        *,
        options: tuple[tuple[str, str], ...],
        context: tuple[str, ...],
        default: str,
        back: bool,
        placeholder: str,
        initial: str,
        warning: str | None,
        picker: TargetPicker | None,
    ) -> None:
        self._pending = response
        self._can_go_back = back
        self.query_one("#prompt-title", Label).update(title)
        context_widget = self.query_one("#context", Static)
        context_widget.update(Text("\n".join(context)))
        details = self.query_one("#details", VerticalScroll)
        details.display = bool(context)
        details.scroll_home(animate=False)
        form = self.query_one("#form")
        form.set_class(bool(options) and not context, "picker")
        form.set_class(picker is not None, "home")
        self._kinds = options if picker is not None else ()
        warning_widget = self.query_one("#warning", Static)
        warning_widget.update(Text(warning or "", style=WARNING_STYLE))
        warning_widget.set_class(kind == "input", "single-line")
        warning_widget.display = bool(warning)
        self.query_one("#menu").display = kind != "input"
        input_widget = self.query_one("#answer", Input)
        input_widget.display = kind == "input"
        default_widget = self.query_one("#default", Static)
        default_widget.display = kind == "input" and bool(default)
        default_widget.update(Text(f"Enter to keep {default}"))
        self.query_one("#continue", Button).display = kind == "input"
        back_button = self.query_one("#back", Button)
        back_button.label = "Back" if back else "Cancel"
        back_button.display = not any(value in ("back", "cancel") for value, _ in options)
        self.query_one("#actions").display = back_button.display or kind == "input"
        self._layout_form(self.size, reset=True)
        if kind == "input":
            input_widget.value = initial
            input_widget.placeholder = placeholder or "Type here"
            input_widget.select_all()
            input_widget.focus()
        elif picker is not None:
            self._show_picker(picker)
        else:
            choices = self.query_one("#choices", AuditMenu)
            choices.set_rows(options)
            choices.focus()

    def _show_picker(self, picker: TargetPicker) -> None:
        count = len(picker.targets)
        heading = Text("Selected targets  ", style="bold").append(str(count), style=EMPHASIS)
        self.query_one("#targets-title", Static).update(heading)
        targets = self.query_one("#targets", AuditMenu)
        targets.set_rows(tuple((str(i), label) for i, label in enumerate(picker.targets)))
        targets.display = bool(count)
        self.query_one("#empty").display = not count
        self.query_one("#start").disabled = not count
        self.query_one("#choices").focus()

    def _layout_form(self, size: Size, *, reset: bool = False) -> None:
        width, height = size
        self._update_keys(width)
        hide_keys = height < 12 and bool(self._kinds) and self.query_one("#warning").display
        self.query_one("#keys").display = not hide_keys
        if not self._kinds:
            return
        hints = height >= 18 and width >= 32
        if reset or hints != self._show_hints:
            self._show_hints = hints
            choices = self.query_one("#choices", AuditMenu)
            index = 0 if reset else choices.highlighted
            choices.set_rows(self._kinds, hints=hints)
            choices.highlighted = index

    def on_descendant_focus(self) -> None:
        for menu in self.query(AuditMenu):
            menu.refresh_cursor()

    def action_previous_row(self) -> None:
        """Scroll through long target details above the first menu row."""
        choices = self.query_one("#choices", OptionList)
        details = self.query_one("#details", ScrollPane)
        if choices.highlighted == 0 and details.display and details.max_scroll_y:
            details.focus()
            details.scroll_end(animate=False)
        else:
            self.action_move(-1)

    def action_move(self, direction: int) -> None:
        """Cycle through all choices, including the separate Back or Cancel button."""
        choices = self.query_one("#choices", OptionList)
        if self.query_one("#answer").display or not choices.option_count:
            super().action_move(direction)
            return
        if self.query_one("#details").has_focus:
            choices.focus()
            return
        if isinstance(self.focused, AuditMenu):
            menu = self.focused
            index = (menu.highlighted or 0) + direction
            if 0 <= index < menu.option_count or not self.query_one("#actions").display:
                menu.highlighted = index % menu.option_count
                return
        super().action_move(direction)
        if isinstance(self.focused, AuditMenu):
            self.focused.highlighted = 0 if direction > 0 else self.focused.option_count - 1

    def action_select_choice(self) -> None:
        """Select the highlighted menu item while reading its details."""
        if self.query_one("#details").has_focus:
            self.query_one("#choices", OptionList).action_select()

    def on_resize(self, event: events.Resize) -> None:
        if self._pending is not None:
            self._layout_form(event.size)

    def _update_keys(self, width: int) -> None:
        editing = self.query_one("#answer").display
        compact = width < 64
        keys = Text()
        if editing:
            keys.append("↓ ", EMPHASIS).append("Buttons  ")
        else:
            arrows = "↑ ↓ " if compact else "↑ ↓  ← → "
            keys.append(arrows, EMPHASIS).append("Move  ")
            if not compact and self.query_one("#details").display:
                keys.append("Tab ", EMPHASIS).append("Details  ")
        keys.append("↵ ", EMPHASIS).append("Continue  " if editing else "Select  ")
        keys.append("esc ", EMPHASIS)
        if self._can_go_back:
            keys.append("Back")
            if not compact:
                keys.append("  ").append("^c ", EMPHASIS).append("Cancel")
        else:
            if not compact:
                keys.append("/ ").append("^c ", EMPHASIS)
            keys.append("Cancel")
        self.query_one("#keys", Static).update(keys)

    def _answer(self, value: Any) -> None:
        if self._pending is not None:
            self._pending.put_nowait(value)
            self._pending = None

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        self._answer(event.option_id)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._answer(event.value)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "back":
            self.action_previous_prompt()
        elif event.button.id == "start":
            self._answer(event.button.id)
        elif event.button.id == "continue":
            self._answer(self.query_one("#answer", Input).value)

    def action_previous_prompt(self) -> None:
        """Go back one prompt, or cancel setup from the main picker."""
        self._answer(None if self._can_go_back else CANCEL)

    def action_cancel(self) -> None:
        self._answer(CANCEL)

    def on_unmount(self) -> None:
        self._answer(CANCEL)

    def show_notice(self, message: str) -> None:
        def update() -> None:
            notice = self.query_one("#notice", Static)
            notice.update(Text(message))
            notice.display = True

        self.call_from_thread(update)

    def clear_notice(self) -> None:
        def update() -> None:
            self.query_one("#notice").display = False

        self.call_from_thread(update)

    def set_phase(self, step: int, label: str) -> None:
        def update() -> None:
            self.query_one("#progress-label", Static).update(f"Step {step} of 3 · {label}")

        self.call_from_thread(update)
