"""Report pipeline progress to the person running it.

Every event goes to stderr, so a stage's stdout stays free for its result. MTP_PROGRESS picks
the format: `markdown` (default) prints friendly Markdown lines, `json` prints one JSON object
per line with `event`, `message` and any extra fields, and `quiet` prints nothing.
"""

import json
import os
import sys
import threading

_lock = threading.Lock()


def _emit(event: str, line: str, message: str, fields: dict) -> None:
    mode = os.environ.get("MTP_PROGRESS", "markdown")
    if mode == "quiet":
        return
    text = json.dumps({"event": event, "message": message, **fields}) if mode == "json" else line
    with _lock:
        print(text, file=sys.stderr, flush=True)


def stage(title: str, **fields) -> None:
    """Start a pipeline stage, such as collecting one target."""
    _emit("stage", f"\n## {title}", title, fields)


def step(message: str, **fields) -> None:
    """Report one thing the stage did or found."""
    _emit("step", f"- {message}", message, fields)


def item(index: int, total: int, message: str, **fields) -> None:
    """Report progress through a known number of items."""
    _emit(
        "item",
        f"- [{index}/{total}] {message}",
        message,
        {"index": index, "total": total, **fields},
    )


def warn(message: str, **fields) -> None:
    """Report something the user should know about without stopping."""
    _emit("warning", f"> **Warning:** {message}", message, fields)


def error(message: str, **fields) -> None:
    """Report a failure that prevents the current operation from completing."""
    _emit("error", f"> **Error:** {message}", message, fields)


def done(message: str, **fields) -> None:
    """Report the stage's result."""
    _emit("done", f"\n**Done:** {message}", message, fields)


def table(header: list[str], rows: list[list[str]], **fields) -> None:
    """Report a small summary table."""
    lines = ["", "| " + " | ".join(header) + " |", "|" + " --- |" * len(header)]
    lines += ["| " + " | ".join(row) + " |" for row in rows]
    _emit("table", "\n".join(lines), "", {"header": header, "rows": rows, **fields})
