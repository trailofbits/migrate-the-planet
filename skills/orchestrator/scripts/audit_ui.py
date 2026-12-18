"""Shared keyboard navigation and appearance for the two audit screens."""

from rich.segment import Segment, Segments
from rich.style import Style
from textual import events
from textual.actions import SkipAction
from textual.app import App
from textual.containers import VerticalScroll
from textual.scrollbar import ScrollBarRender

PURPLE = "#9986e8"
GRAY = "#a0a0a0"
EMPHASIS = f"bold {PURPLE}"


class ScrollPane(VerticalScroll):
    """Let arrow navigation continue past the ends of the text."""

    def action_scroll_up(self) -> None:
        if self.scroll_offset.y == 0:
            raise SkipAction()
        super().action_scroll_up()

    def action_scroll_down(self) -> None:
        if self.is_vertical_scroll_end:
            raise SkipAction()
        super().action_scroll_down()


class SlimScrollBar(ScrollBarRender):
    """Draw a thin handle while retaining Textual's scroll and drag targets."""

    @classmethod
    def render_bar(cls, *args, **kwargs) -> Segments:
        bar = super().render_bar(*args, **kwargs)
        for index, segment in enumerate(bar.segments):
            style = segment.style
            if style and style.color:
                handle = style + Style(reverse=False, bgcolor=kwargs.get("back_color"))
                bar.segments[index] = Segment("│", handle)
        return bar


class AuditApp[T](App[T]):
    """Let focused controls handle arrows first, then move focus with unused arrows."""

    TITLE = "Migrate the Planet"
    CSS_PATH = "audit.tcss"
    HORIZONTAL_BREAKPOINTS = [(0, "narrow"), (64, "normal"), (80, "wide")]
    VERTICAL_BREAKPOINTS = [(0, "short"), (18, "tall"), (24, "large"), (28, "roomy")]
    BINDINGS = [
        ("left,up", "move(-1)", "Previous"),
        ("right,down", "move(1)", "Next"),
    ]

    def __init__(self) -> None:
        super().__init__(ansi_color=True)

    def get_css_variables(self) -> dict[str, str]:
        return {**super().get_css_variables(), "highlight": PURPLE, "ink": GRAY}

    def on_resize(self, event: events.Resize) -> None:
        width, height = event.size
        self.query_one("#masthead").display = height >= 11
        compact = height < (31 if width >= 80 else 26)
        self.query_one("#form, #monitor").set_class(compact, "compact")

    def action_move(self, direction: int) -> None:
        """Move to the next enabled control in the requested direction."""
        if direction < 0:
            self.screen.focus_previous()
        else:
            self.screen.focus_next()

    def on_mount(self) -> None:
        scrollable = "#form, #choices, #targets, #details, #log, #stage, #notice, #default"
        for widget in self.query(scrollable):
            # Textual documents per-scrollbar overrides despite the ClassVar annotation.
            widget.vertical_scrollbar.renderer = SlimScrollBar  # ty: ignore[invalid-attribute-access]
