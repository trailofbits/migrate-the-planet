"""Have a tool-free model review lead batches, answering its read and search requests."""

import json
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from itertools import islice
from pathlib import Path, PurePosixPath

import callgraph
import model_host
import progress
from jsonschema import Draft202012Validator
from jsonschema.exceptions import best_match

SKILL = Path(__file__).resolve().parents[1]
GUIDE = (SKILL / "references" / "review.md").read_bytes()
REPLY = Draft202012Validator(json.loads((SKILL / "references" / "review.schema.json").read_text()))
BATCH = 40
HINTS = 30
HINT_LINES = 10
CORROBORATING = {"doc", "test"}
TURNS = 10
PAGE = 25
HostError = model_host.HostError


def ask(prompt: bytes) -> object:
    """Ask the configured model host, without tools, for one JSON reply."""
    return model_host.ask(prompt, web=False)


class Workspace:
    """Read-only access to the tracked text files of one checkout."""

    def __init__(
        self,
        files: dict[str, list[str]],
        dependencies: list[dict] | None = None,
        graph: callgraph.Graph | None = None,
    ):
        self.files = files
        self.paths = sorted(files)
        self.dependencies = dependencies or []
        self.graph = graph

    def inspect(self, request: dict) -> dict:
        action = request["action"]
        if action == "read":
            return {"request": request, **self.read(request)}
        if action == "related":
            return {"request": request, **self.related(request)}
        if action == "search":
            text, prefix = request["text"].casefold(), request.get("prefix", "")
            rows = (
                {"path": path, "line": number, "text": line}
                for path in self.paths
                if path.startswith(prefix)
                for number, line in enumerate(self.files[path], 1)
                if text in line.casefold()
            )
            return {"request": request, **page(rows, request)}
        text = request["text"].casefold()
        rows = (path for path in self.paths if text in path.casefold())
        return {"request": request, **page(rows, request)}

    def read(self, request: dict) -> dict:
        lines = self.files.get(request["path"])
        if lines is None:
            return {"error": "not a tracked text file"}
        start = request.get("start", 1)
        stop = min(request.get("end", start + 59), start + 119, len(lines))
        return {
            "lines": [{"line": n, "text": lines[n - 1]} for n in range(start, stop + 1)],
            "fileLines": len(lines),
        }

    def related(self, request: dict) -> dict:
        if self.graph is None:
            return {"error": "Trailmark is not installed; the graph is not available"}
        path, line = request["path"], request["line"]
        if path not in self.files:
            return {"error": "not a tracked text file"}
        return {
            "enclosing": self.graph.enclosing(path, line),
            "results": self.graph.related(path, line),
        }


def page(rows, request: dict) -> dict:
    offset = request.get("offset", 0)
    found = list(islice(rows, offset, offset + PAGE + 1))
    return {"results": found[:PAGE], "next": offset + PAGE if len(found) > PAGE else None}


def component(path: str) -> str:
    """An Ansible role (`roles/<name>`, at any depth), else the file's directory."""
    parts = PurePosixPath(path).parts
    if "roles" in parts[:-2]:
        at = parts.index("roles")
        return "/".join(parts[: at + 2])
    return "/".join(parts[:-1]) or "."


def chunks(rows: list[dict]) -> list[list[dict]]:
    """Pack whole files into chunks of at most BATCH leads; split only a file larger than that."""
    by_path: dict[str, list[dict]] = {}
    for row in rows:
        by_path.setdefault(row["path"], []).append(row)
    result: list[list[dict]] = []
    for file in by_path.values():
        if result and len(result[-1]) + len(file) <= BATCH:
            result[-1] += file
        else:
            result += [file[i : i + BATCH] for i in range(0, len(file), BATCH)]
    return result


def packed(groups: list[tuple[str, list[dict]]]) -> list[dict]:
    """Merge adjacent small groups under the same top-level directory, up to BATCH leads."""
    result: list[dict] = []
    for name, rows in groups:
        last = result[-1] if result else None
        top = name.split("/")[0]
        if last and last["top"] == top and len(last["leads"]) + len(rows) <= BATCH:
            last["leads"] += rows
            last["components"].append(name)
        else:
            result.append({"top": top, "components": [name], "leads": list(rows)})
    return [{"components": batch["components"], "leads": batch["leads"]} for batch in result]


def terms(rows: list[dict]) -> set[str]:
    return {
        r.removeprefix("text:") for row in rows for r in row["reasons"] if r.startswith("text:")
    }


def hints(batch: list[dict], corroborating: dict[str, list[dict]]) -> list[dict]:
    """Doc and test files whose matched terms overlap the batch's, most overlap first."""
    wanted = terms(batch)
    rows = [
        {
            "path": path,
            "lines": [row["line"] for row in found][:HINT_LINES],
            "terms": sorted(terms(found)),
        }  # fmt: skip
        for path, found in corroborating.items()
        if wanted & terms(found)
    ]
    rows.sort(key=lambda row: (-len(wanted.intersection(row["terms"])), row["path"]))
    return rows[:HINTS]


def where(components: list[str]) -> str:
    return ", ".join("the repository root" if c == "." else f"`{c}`" for c in components)


def plural(count: int, one: str, many: str | None = None) -> str:
    return f"{count} {one if count == 1 else many or one + 's'}"


def batches(leads: list[dict]) -> list[dict]:
    """Group code and configuration leads by component; docs and tests become search hints."""
    by_component: dict[str, list[dict]] = {}
    corroborating: dict[str, list[dict]] = {}
    for lead in leads:
        if lead["role"] in CORROBORATING:
            corroborating.setdefault(lead["path"], []).append(lead)
        else:
            by_component.setdefault(component(lead["path"]), []).append(lead)
    groups = [(name, rows) for name in sorted(by_component) for rows in chunks(by_component[name])]
    return [{**batch, "hints": hints(batch["leads"], corroborating)} for batch in packed(groups)]


FINAL = "This is your last turn: reply with your answer. Inspections are no longer served."


def size(result: dict) -> int:
    return len(result.get("lines") or result.get("results") or [])


class Session:
    """One batch's inspect/answer loop. Each turn sends the latest results only, with the
    model's own notes and a list of what it already inspected, and is recorded for the trace."""

    def __init__(self, batch: dict, workspace: Workspace):
        self.workspace = workspace
        self.state = {
            "leads": batch["leads"],
            "hints": batch["hints"],
            "repositoryFiles": len(workspace.paths),
            "dependencies": workspace.dependencies,
            "notes": "",
            "inspected": [],
            "inspections": [],
        }
        self.served: dict[str, int] = {}
        self.turns: list[dict] = []

    def prompt(self, turn: int) -> bytes:
        self.state["remainingTurns"] = TURNS - turn + 1
        if turn == TURNS:
            self.state["feedback"] = " ".join(filter(None, [self.state.get("feedback"), FINAL]))
        return GUIDE + b"\n\nInput (JSON):\n" + json.dumps(self.state).encode()

    def serve(self, turn: int, request: dict, record: dict) -> dict:
        """Answer a request; an identical earlier request is not served again."""
        key = json.dumps(request, sort_keys=True)
        repeated = key in self.served
        if repeated:
            served = self.served[key]
            result = {"request": request, "error": f"already served on turn {served}"}
        else:
            self.served[key] = turn
            self.state["inspected"].append({"turn": turn, "request": request})
            result = self.workspace.inspect(request)
        arguments = {name: value for name, value in request.items() if name != "action"}
        record["inspections"].append(
            {
                "action": request["action"],
                "arguments": arguments,
                "resultSize": size(result),
                "repeated": repeated,
            }  # fmt: skip
        )
        return result

    def run(self, host: Callable) -> dict:
        """Return the schema-valid answer, or raise ValueError after the last turn."""
        for turn in range(1, TURNS + 1):
            reply = host(self.prompt(turn))
            feedback = self.state.pop("feedback", None)
            record = {"turn": turn, "reply": "invalid", "feedback": feedback, "inspections": []}
            self.turns.append(record)
            error = best_match(REPLY.iter_errors(reply))
            if error is not None:
                self.state["feedback"] = f"Last reply failed the reply schema: {error.message}"
            elif "inspect" in reply:
                record["reply"] = "inspect"
                self.state["notes"] = reply["notes"]
                self.state["inspections"] = [self.serve(turn, r, record) for r in reply["inspect"]]
            else:
                record["reply"] = "answer"
                return reply
        raise ValueError(f"no valid answer after {TURNS} turns")


def review(leads: list[dict], workspace: Workspace, jobs: int, host: Callable = ask) -> list:
    """Return (batch, answer or error message, turns) for every batch. A failing host stops
    the run."""

    def one(batch: dict) -> tuple[dict, dict | str, list[dict]]:
        what = f"The review of {where(batch['components'])}"
        turns: list[dict] = []  # every run's turns, for the trace

        def run() -> dict:
            session = Session(batch, workspace)
            try:
                return session.run(host)
            finally:
                turns.extend(session.turns)

        try:
            return batch, model_host.restarting(run, what), turns
        except model_host.HostTimeout as error:
            return batch, str(error), turns
        except HostError:
            raise
        except ValueError as error:
            return batch, str(error), turns

    groups = batches(leads)
    reviewed = sum(len(batch["leads"]) for batch in groups)
    progress.step(
        f"Reviewing {plural(reviewed, 'lead')} in code and configuration with "
        f"{model_host.describe()}, in "
        f"{plural(len(groups), 'batch', 'batches')} grouped by directory"
    )
    if hinted := len(leads) - reviewed:
        progress.step(f"Offering {plural(hinted, 'lead')} in docs and tests as hints, not reviewed")
    results: list = [None] * len(groups)
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        pending = {pool.submit(one, batch): i for i, batch in enumerate(groups)}
        for count, future in enumerate(as_completed(pending), 1):
            i = pending[future]
            results[i] = future.result()
            answer, names = results[i][1], groups[i]["components"]
            found = len(answer.get("uses", [])) if isinstance(answer, dict) else 0
            outcome = plural(found, "use") if isinstance(answer, dict) else "not reviewed"
            label = where(names)
            size = plural(len(groups[i]["leads"]), "lead")
            progress.item(count, len(groups), f"Reviewed {size} in {label}: {outcome}")
    return results
