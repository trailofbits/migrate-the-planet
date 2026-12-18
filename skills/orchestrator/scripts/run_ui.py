"""Live terminal status and completion actions for an interactive audit."""

import json
import os
import signal
import subprocess
import sys
from collections import deque
from pathlib import Path
from threading import Timer
from time import monotonic

import preflight
from audit_ui import GRAY, PURPLE, AuditApp, ScrollPane
from rich.text import Text
from textual import events, work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Static

BOLD_GRAY = f"bold {GRAY}"
WARNING = "bold #ffbf55"
ERROR = "bold #ff7070"


def elapsed(seconds: float) -> str:
    minutes, remainder = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours:02d}:{minutes:02d}:{remainder:02d}"


def open_path(path: Path) -> None:
    if sys.platform == "darwin":
        opener = "open"
    elif sys.platform.startswith("linux"):
        opener = "xdg-open"
    else:
        raise OSError(f"Cannot open files on {sys.platform}; open {path} manually")
    try:
        result = subprocess.run([opener, str(path)], capture_output=True, text=True, check=False)
    except FileNotFoundError as error:
        raise OSError(f"{opener} is unavailable; open {path} manually") from error
    if result.returncode:
        detail = result.stderr.strip() or f"{opener} exited with status {result.returncode}"
        raise OSError(f"Could not open {path}: {detail}")


class ActivityLog(ScrollPane):
    """Keep the most recent messages selectable while Textual handles line wrapping."""

    def __init__(self) -> None:
        self.transcript = Vertical(id="transcript")
        super().__init__(self.transcript, id="log")
        self.messages: deque[Static] = deque(maxlen=1000)

    def on_mount(self) -> None:
        self.anchor()

    def append(self, message: Text) -> None:
        """Append a selectable message without replacing text the user is reading."""
        if len(self.messages) == self.messages.maxlen:
            self.messages[0].remove()
        row = Static(message)
        self.messages.append(row)
        self.transcript.mount(row)


class RunApp(AuditApp[None]):
    """Keep an audit visible until the operator closes its result screen."""

    SUB_TITLE = "Audit in progress"
    BINDINGS = [
        ("y", "copy_selection", "Copy selection"),
        ("ctrl+c", "cancel", "Stop or close"),
        ("ctrl+q", "cancel", "Stop or close"),
    ]

    def __init__(self, command: list[str], out: Path) -> None:
        super().__init__()
        self.command = command
        self.out = out.resolve()
        self.returncode: int | None = None
        self._stop_requested = False
        self._process: subprocess.Popen[str] | None = None
        self._kill_timer: Timer | None = None
        self._started = 0.0
        self._last_output = 0.0
        self._stage = "Starting the assessment"

    def compose(self) -> ComposeResult:
        with Horizontal(id="masthead"):
            yield Static(self.title, id="brand")
            yield Static("Elapsed 00:00:00", id="heartbeat")
        with Vertical(id="monitor"):
            yield Static("Running the audit", id="title")
            yield Static(self._stage, id="stage", markup=False)
            yield ActivityLog()
            yield Static(id="notice")
            with Horizontal(id="actions"):
                yield Button("Open report", id="open-report", compact=True)
                yield Button("Open output folder", id="open-folder", compact=True)
                yield Button("Close", id="close", variant="primary", compact=True)
        yield Static(
            f"[{BOLD_GRAY}]↑ ↓ [/]Scroll  [{BOLD_GRAY}]y [/]Copy  [{BOLD_GRAY}]^q [/]Stop",
            id="keys",
        )

    def on_mount(self) -> None:
        self._started = self._last_output = monotonic()
        self.query_one("#notice").display = False
        self.query_one("#actions", Horizontal).display = False
        self.set_interval(1, self._tick)
        self._run_process()

    def on_resize(self, event: events.Resize) -> None:
        compact = event.size.width < 48
        self.query_one("#open-report", Button).label = "Report" if compact else "Open report"
        self.query_one("#open-folder", Button).label = "Folder" if compact else "Open output folder"

    def _tick(self) -> None:
        if self.returncode is not None:
            return
        now = monotonic()
        quiet = int(now - self._last_output)
        duration = elapsed(now - self._started)
        self.query_one("#heartbeat", Static).update(f"{duration} · last update {quiet}s ago")

    @work(thread=True)
    def _run_process(self) -> None:
        environment = {**os.environ, "MTP_PROGRESS": "json"}
        try:
            with subprocess.Popen(
                self.command,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                start_new_session=True,
                env=environment,
            ) as process:
                self._process = process
                if self._stop_requested:
                    self._stop_process()
                assert process.stdout is not None
                for line in process.stdout:
                    self.call_from_thread(self._receive, line.rstrip("\n"))
                code = process.wait()
        except OSError as error:
            self.call_from_thread(self._finish, 1, str(error))
        else:
            self.call_from_thread(self._finish, code, None)

    def _receive(self, line: str) -> None:
        self._last_output = monotonic()
        try:
            record = json.loads(line)
        except ValueError:
            record = None
        if not isinstance(record, dict) or "event" not in record:
            if line:
                self.query_one(ActivityLog).append(self._diagnostic(line))
            return
        self._show_event(record)

    @staticmethod
    def _diagnostic(line: str) -> Text:
        """Keep plain subprocess output intact, including explicit diagnostic prefixes."""
        prefix = line.lstrip().partition(":")[0].lower()
        if prefix in ("error", "fatal", "orchestrate"):
            return Text(line, style=ERROR)
        if prefix == "warning":
            return Text(line, style=WARNING)
        return Text(line)

    def _show_event(self, record: dict) -> None:
        event, message = record["event"], record.get("message", "")
        log = self.query_one(ActivityLog)
        if event == "stage":
            self._stage = message
            self.query_one("#stage", Static).update(Text(message))
            log.append(Text(f"▸ {message}", style=BOLD_GRAY))
        elif event == "item":
            count = f"{record.get('index', '?')}/{record.get('total', '?')}"
            log.append(Text().append(f"  {count}  ", style=PURPLE).append(message))
        elif event == "warning":
            log.append(Text(f"Warning: {message}", style=WARNING))
        elif event == "error":
            log.append(Text(f"Error: {message}", style=ERROR))
        elif event == "table":
            for row in record.get("rows", []):
                log.append(Text("  ".join(row)))
        elif message:
            log.append(Text(message))

    def _finish(self, code: int, error: str | None) -> None:
        self.returncode = 130 if self._stop_requested else code
        if self._kill_timer is not None:
            self._kill_timer.cancel()
        duration = elapsed(monotonic() - self._started)
        if self._stop_requested:
            title = Text("Audit stopped")
        elif code == 0:
            title = Text("Audit complete")
        elif code == preflight.EXIT_STATUS:
            title = Text("Audit blocked", style=ERROR)
        else:
            title = Text("Audit failed", style=ERROR)
        self.sub_title = title.plain
        self.query_one("#title", Static).update(title)
        self.query_one("#keys", Static).update(
            f"[{BOLD_GRAY}]← → [/]Move  [{BOLD_GRAY}]↵ [/]Select  "
            f"[{BOLD_GRAY}]y [/]Copy  [{BOLD_GRAY}]^q [/]Close"
        )
        if self.returncode == preflight.EXIT_STATUS:
            stage = Text(
                "Set up access, then close this screen and rerun the audit.", style=WARNING
            )
        else:
            stage = Text(error, style=ERROR) if error else Text(f"Last stage · {self._stage}")
        self.query_one("#stage", Static).update(stage)
        self.query_one("#heartbeat", Static).update(f"Elapsed {duration}")
        if self.returncode != 0:
            notice = self.query_one("#notice", Static)
            message = (
                "No collection started. Close this screen to set up access."
                if self.returncode == preflight.EXIT_STATUS
                else "The output folder may contain files from earlier audits."
            )
            notice.update(Text(message, style=WARNING))
            notice.display = True
        self.query_one("#actions", Horizontal).display = True
        self.query_one("#open-report", Button).disabled = (
            self.returncode != 0 or not (self.out / "report.pdf").is_file()
        )
        self.query_one("#open-folder", Button).disabled = not self.out.is_dir()
        if self.returncode == preflight.EXIT_STATUS:
            self.query_one("#close", Button).focus()

    def _signal_group(self, number: signal.Signals) -> None:
        process = self._process
        if process is not None:
            try:
                os.killpg(process.pid, number)
            except ProcessLookupError:
                pass

    def _stop_process(self) -> None:
        if self._process is None:
            return
        self._signal_group(signal.SIGTERM)
        self._kill_timer = Timer(5, self._signal_group, args=(signal.SIGKILL,))
        self._kill_timer.daemon = True
        self._kill_timer.start()

    def action_copy_selection(self) -> None:
        """Copy the selection without stopping the audit when nothing is selected."""
        if text := self.screen.get_selected_text():
            self.copy_to_clipboard(text)
        else:
            self.notify("Drag to select text first", timeout=2)

    def copy_to_clipboard(self, text: str) -> None:
        """Use the macOS pasteboard even when the terminal blocks clipboard escapes."""
        if not text:
            return
        if sys.platform != "darwin":
            super().copy_to_clipboard(text)
            return
        try:
            subprocess.run(["/usr/bin/pbcopy"], input=text, encoding="utf-8", check=True, timeout=2)
        except (OSError, subprocess.SubprocessError) as error:
            self.notify(f"Could not copy text: {error}", severity="error")
            return
        self.notify("Copied selection", timeout=1)

    def action_cancel(self) -> None:
        if self.returncode is not None:
            self.exit()
        elif not self._stop_requested:
            self._stop_requested = True
            self.query_one("#stage", Static).update("Stopping the audit…")
            self._stop_process()

    def on_unmount(self) -> None:
        if self.returncode is None:
            self._stop_requested = True
            self._stop_process()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "close":
            self.exit()
        elif event.button.id == "open-report":
            self._open(self.out / "report.pdf")
        elif event.button.id == "open-folder":
            self._open(self.out)

    @work(thread=True)
    def _open(self, path: Path) -> None:
        try:
            open_path(path)
        except OSError as error:
            message = str(error)

            def show_error() -> None:
                notice = self.query_one("#notice", Static)
                notice.update(Text(message, style=ERROR))
                notice.display = True

            self.call_from_thread(show_error)
