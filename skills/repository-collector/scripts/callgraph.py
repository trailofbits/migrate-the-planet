"""Trailmark's graph of the screened files: call sites, enclosing units and their neighbours."""

import json
import re
import tempfile
from pathlib import Path

# Trailmark frontends that ship with Trailmark instead of a downloaded grammar.
BUILTIN = frozenset({"ansible", "cairo", "circom", "dafny", "fstar", "masm", "move"})
BUILTIN |= {"proverif", "rego", "rocq", "sql", "tamarin", "vb", "whyml"}
# Units a lead can sit in; modules and roles span whole files and say nothing more.
SCOPES = {"function", "method", "class", "task", "handler", "play"}
WHOLE = {"module", "role", "proxy"}
# Edges that link templates, variables, artifacts and tasks; calls only towards callers.
LINKS = {"renders", "produces", "consumed_by", "configures", "references", "includes"}
LINKS |= {"notifies", "removes"}
RELATED = 25


def build(files: dict[str, list[str]]) -> "Graph | None":
    """Graph the screened text (secrets redacted), never the checkout; None without Trailmark."""
    try:
        import tree_sitter_language_pack as pack
        from trailmark import parse
        from trailmark.query.api import QueryEngine
    except ImportError:
        return None
    available = BUILTIN | set(pack.downloaded_languages())
    suffixes = {
        suffix
        for language, values in parse._LANGUAGE_EXTENSIONS.items()
        if language in available
        for suffix in values
    }
    with tempfile.TemporaryDirectory(prefix="mtp-trailmark-") as folder:
        staged = Path(folder).resolve()
        for path, lines in files.items():
            if Path(path).suffix.lower() in suffixes:
                (staged / path).parent.mkdir(parents=True, exist_ok=True)
                (staged / path).write_text("\n".join(lines) + "\n")
        engine = QueryEngine.from_directory(str(staged), language="auto", allow_empty=True)
        graph = json.loads(engine.to_snapshot(source_revision=None, indent=None))["graph"]
    return Graph(graph, str(staged) + "/")


# One innermost parenthesized argument list.
ARGUMENTS = re.compile(r"\([^()]*\)")
# Stand-ins for a collapsed argument list while the name is split on dots.
CALLED, EMPTY = "\0", "\1"


def callee(name: str) -> str:
    """Drop the module qualifier: `library.x25519_pubkey:len` is `len`, and a dotted path keeps
    its last two parts (`ed25519.Ed25519PrivateKey.generate` is `Ed25519PrivateKey.generate`).
    A chained call keeps its calls but not their arguments or line breaks:
    `b.add(x(1),\n  y=2)\n.sign` is `add(...).sign`."""
    name = name.rsplit(":", 1)[-1]
    while (bare := ARGUMENTS.sub(collapse, name)) != name:
        name = bare
    tail = ".".join("".join(name.split()).split(".")[-2:])
    return tail.replace(CALLED, "(...)").replace(EMPTY, "()")


def collapse(match: re.Match) -> str:
    return EMPTY if match.group()[1:-1].strip() == "" else CALLED


class Graph:
    def __init__(self, graph: dict, prefix: str):
        self.nodes = {key: self.node(node, prefix) for key, node in graph.get("nodes", {}).items()}
        self.in_file: dict[str, list[str]] = {}
        for key, node in self.nodes.items():
            if node["path"] and node["kind"] not in WHOLE and isinstance(node["start"], int):
                self.in_file.setdefault(node["path"], []).append(key)
        self.variables: dict[str, list[str]] = {}
        for key, node in self.nodes.items():
            if node["kind"] == "config_variable":
                self.variables.setdefault(node["name"], []).append(key)
        self.links: dict[str, list[tuple[str, str, str]]] = {}
        for edge in graph.get("edges", []):
            source, target, kind = edge["source_id"], edge["target_id"], edge["kind"]
            if kind in LINKS:
                self.links.setdefault(source, []).append((kind, "out", target))
            if kind in LINKS or kind == "calls":
                self.links.setdefault(target, []).append((kind, "in", source))
        self.sites = self.call_sites(graph, prefix)

    @staticmethod
    def node(node: dict, prefix: str) -> dict:
        location = node.get("location") or {}
        path = location.get("file_path") or ""
        return {
            "kind": node["kind"],
            "name": node["name"],
            "path": path.removeprefix(prefix) if path.startswith(prefix) else None,
            "start": location.get("start_line"),
            "end": location.get("end_line"),
        }

    def call_sites(self, graph: dict, prefix: str) -> list[dict]:
        """Each call site as {path, line, callees}, with unqualified callee names."""
        callees: dict[tuple, list[str]] = {}
        for edge in graph.get("edges", []):
            if edge.get("kind") == "calls":
                key = (edge.get("source_id"), json.dumps(edge.get("location"), sort_keys=True))
                target = self.nodes.get(edge["target_id"], {"name": edge["target_id"]})
                callees.setdefault(key, []).append(callee(target["name"]))
        result = []
        for site in graph.get("call_sites", {}).values():
            location = site.get("location") or {}
            key = (site.get("caller_id"), json.dumps(site.get("location"), sort_keys=True))
            result.append(
                {
                    "path": location.get("file_path", "").removeprefix(prefix),
                    "line": location.get("start_line"),
                    "callees": callees.get(key, []),
                }
            )
        return result

    def covering(self, path: str, line: int) -> list[str]:
        """The units whose span holds the line, innermost first."""
        keys = [
            key
            for key in self.in_file.get(path, [])
            if self.nodes[key]["start"] <= line <= (self.nodes[key]["end"] or line)
        ]
        span = {key: (self.nodes[key]["end"] or 0) - self.nodes[key]["start"] for key in keys}
        return sorted(keys, key=lambda key: (span[key], -self.nodes[key]["start"]))

    def enclosing(self, path: str, line: int) -> dict | None:
        """The innermost function, method, class, task, handler or play around the line."""
        for key in self.covering(path, line):
            node = self.nodes[key]
            if node["kind"] in SCOPES:
                return {"kind": node["kind"], "name": node["name"], "line": node["start"]}
        return None

    def related(self, path: str, line: int) -> list[dict]:
        """Neighbours of the units around the line: the tasks that render a template, the
        variables that configure it, the artifacts a task produces or consumes, callers, and
        the other places that define or use a variable of the same name."""
        rows: dict[tuple, dict] = {}
        around = self.covering(path, line)
        for key in around:
            for edge, direction, other in self.links.get(key, []):
                if other not in around:
                    rows.setdefault((edge, direction, other), self.row(edge, direction, other))
            for other in self.namesakes(key):
                rows.setdefault(("same-variable", "", other), self.row("same-variable", "", other))
        return list(rows.values())[:RELATED]

    def namesakes(self, key: str) -> list[str]:
        node = self.nodes[key]
        if node["kind"] != "config_variable":
            return []
        return [other for other in self.variables[node["name"]] if other != key]

    def row(self, edge: str, direction: str, key: str) -> dict:
        node = self.nodes.get(key, {"kind": "unknown", "name": key, "path": None, "start": None})
        return {
            "edge": edge,
            "direction": direction or None,
            "kind": node["kind"],
            "name": node["name"],
            "path": node["path"],
            "line": node["start"] if node["path"] else None,
        }
