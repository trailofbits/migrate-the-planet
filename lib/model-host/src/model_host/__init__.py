"""Ask the operator's Claude or Codex CLI for one JSON answer.

The host is chosen by MTP_MODEL_HOST (claude or codex). Without it, a process running inside
Claude Code uses claude, and otherwise the one host installed on PATH is used. MTP_MODEL
selects the model and MTP_EFFORT the thinking level; DEFAULT_MODEL and DEFAULT_EFFORT apply
when they are unset, so progress messages can name both before the first request.
"""

import json
import os
import shutil
import subprocess
import tempfile
import tomllib
from collections.abc import Callable
from pathlib import Path

HOSTS = ("claude", "codex")
TIMEOUT = 600
# The model and thinking level per host. Codex's model defaults to its own config.toml.
DEFAULT_MODEL = {"claude": "claude-opus-5-5", "codex": None}
DEFAULT_EFFORT = {"claude": "high", "codex": "low"}
EFFORTS = {
    "claude": ("low", "medium", "high", "xhigh", "max"),
    "codex": ("minimal", "low", "medium", "high", "xhigh"),
}
# An agent that fails its task is started afresh up to this many times.
RETRIES = 3


class HostError(RuntimeError):
    """The model host itself failed (selection, login, credits); retrying won't help."""


class HostTimeout(HostError):
    """One request exceeded the timeout; other requests may still succeed."""


def selected() -> str:
    """Return the configured model host."""
    host = os.environ.get("MTP_MODEL_HOST")
    if host:
        if host not in HOSTS:
            raise HostError(f"MTP_MODEL_HOST must be one of {', '.join(HOSTS)}, not {host!r}")
        return host
    if os.environ.get("CLAUDECODE"):
        return "claude"
    installed = [h for h in HOSTS if shutil.which(h)]
    if len(installed) == 1:
        return installed[0]
    found = "both are installed" if installed else "neither is installed"
    raise HostError(f"Set MTP_MODEL_HOST to claude or codex ({found})")


def model(host: str) -> str | None:
    """The model the host will use, or None when only the host itself knows it."""
    chosen = os.environ.get("MTP_MODEL") or DEFAULT_MODEL[host]
    return chosen or (codex_settings()[0] if host == "codex" else None)


def effort(host: str) -> str:
    """The thinking level the host will use."""
    level = os.environ.get("MTP_EFFORT") or DEFAULT_EFFORT[host]
    if level not in EFFORTS[host]:
        raise HostError(f"MTP_EFFORT for {host} must be one of {', '.join(EFFORTS[host])}")
    return level


def describe() -> str:
    """The model and thinking level that answer, for progress messages: `m (thinking: high)`."""
    host = selected()
    return f"{model(host) or f'the {host} default model'} (thinking: {effort(host)})"


def claude_command(
    model: str | None, web: bool, effort: str = DEFAULT_EFFORT["claude"]
) -> list[str]:
    tools = "WebSearch,WebFetch" if web else ""
    command = ["claude", "-p", "--output-format", "json", "--no-session-persistence"]
    command += ["--setting-sources", "", "--strict-mcp-config", "--tools", tools]
    if web:
        command += ["--allowedTools", tools]
    return command + ["--effort", effort] + (["--model", model] if model else [])


def codex_settings() -> tuple[str | None, str]:
    """Read only the model and login store from the operator's Codex configuration."""
    directory = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
    config = directory / "config.toml"
    settings = tomllib.loads(config.read_text()) if config.is_file() else {}
    return settings.get("model"), settings.get("cli_auth_credentials_store", "auto")


def codex_command(
    model: str | None, web: bool, result: Path, effort: str = DEFAULT_EFFORT["codex"]
) -> list[str]:
    configured, login = codex_settings()
    model = model or configured
    search = "live" if web else "disabled"
    # fmt: off
    command = [
        "codex", "exec", "--ignore-user-config", "--ephemeral", "--skip-git-repo-check",
        "--sandbox", "read-only", "--disable", "shell_tool", "--disable", "unified_exec",
        "--disable", "apps", "-c", "agents.enabled=false", "-c", f'web_search="{search}"',
        "-c", "project_doc_max_bytes=0", "-c", f'model_reasoning_effort="{effort}"',
        "-c", f"cli_auth_credentials_store={json.dumps(login)}",
        "--output-last-message", str(result),
    ]
    # fmt: on
    return command + (["-m", model] if model else []) + ["-"]


def run(command: list[str], prompt: bytes, folder: str) -> subprocess.CompletedProcess:
    # Nested sessions must not inherit the parent's Claude Code session markers.
    env = {k: v for k, v in os.environ.items() if k != "CLAUDECODE"}
    try:
        done = subprocess.run(
            command, input=prompt, cwd=folder, env=env, capture_output=True,
            timeout=TIMEOUT, check=False,
        )  # fmt: skip
    except subprocess.TimeoutExpired as error:
        raise HostTimeout(f"{command[0]} exceeded its {TIMEOUT // 60}-minute timeout") from error
    except FileNotFoundError as error:
        raise HostError(f"{command[0]} is not installed or not on PATH") from error
    if done.returncode:
        raise HostError(
            f"{command[0]} failed (exit {done.returncode}); check its login and credits.\n"
            + failure_detail(done)
        )
    return done


def failure_detail(done: subprocess.CompletedProcess) -> str:
    """The host's own explanation: claude -p's JSON `result`, otherwise the last output lines."""
    try:
        reply = json.loads(done.stdout or b"")
    except ValueError:
        reply = None
    if isinstance(reply, dict) and isinstance(reply.get("result"), str):
        return reply["result"]
    output = (done.stderr or b"") + b"\n" + (done.stdout or b"")
    return "\n".join(output.decode(errors="replace").strip().splitlines()[-3:])


def parse(message: str) -> object:
    """Parse the reply's first JSON object, ignoring prose, a code fence or anything after it."""
    message = message.strip()
    try:
        return json.loads(message)
    except ValueError:
        start = message.find("{")
        if start < 0:
            raise
        value, _ = json.JSONDecoder().raw_decode(message, start)
        return value


def ask(prompt: bytes, *, web: bool = False) -> object:
    """Ask the configured host, with web search when `web`, and parse its JSON reply.

    Raises HostError when the host fails and ValueError when the reply is not JSON.
    """
    host = selected()
    chosen, level = model(host), effort(host)
    with tempfile.TemporaryDirectory() as folder:
        if host == "claude":
            done = run(claude_command(chosen, web, level), prompt, folder)
            reply = json.loads(done.stdout)
            if reply.get("is_error"):
                raise HostError(f"claude failed: {reply.get('result') or reply.get('subtype')}")
            return parse(reply["result"])
        result = Path(folder) / "response"
        run(codex_command(chosen, web, result, level), prompt, folder)
        return parse(result.read_text())


def restarting[T](task: Callable[[], T], what: str) -> T:
    """Run an agent task, starting it afresh up to RETRIES times when it fails its task.

    The task fails by raising ValueError (an unusable or wrong answer) or HostTimeout. Restarts
    are silent; when every attempt fails, the error names `what` failed and its last reason.
    Any other HostError (login, credits, limits) propagates at once.
    """
    for retry in range(RETRIES + 1):
        try:
            return task()
        except (ValueError, HostTimeout) as error:
            if retry < RETRIES:
                continue
            message = f"{what} failed {RETRIES + 1} times; the last time: {error}"
            if isinstance(error, HostTimeout):
                raise HostTimeout(message) from error
            raise ValueError(message) from error
    raise AssertionError("unreachable")
