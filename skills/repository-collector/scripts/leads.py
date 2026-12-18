"""Find source lines worth a model review: rule matches in text and Trailmark call sites."""

import fnmatch
import json
import re
from pathlib import Path, PurePosixPath

import callgraph

RULES = json.loads((Path(__file__).resolve().parents[1] / "rules.json").read_text())


CAMEL = re.compile(r"([a-z0-9])([A-Z])")
ACRONYM = re.compile(r"([A-Z]+)([A-Z][a-z]{2,})")
KINDS = ("name", "word", "value")
COMPACT = {kind: {term: term.replace(" ", "") for term in RULES[kind]} for kind in KINDS}
IGNORE = [term.replace(" ", "") for term in RULES["ignore"]]
# Every match contains its term in the line's tokens joined together; skip lines without one.
ANY = re.compile("|".join(sorted({t for k in KINDS for t in COMPACT[k].values()}, key=len)[::-1]))


def tokens(value: str) -> list[str]:
    """Lowercase alphanumeric tokens, with camelCase and acronyms (RSAPublicKey) split."""
    value = ACRONYM.sub(r"\1 \2", CAMEL.sub(r"\1 \2", value))
    return re.findall(r"[a-z0-9]+", value.lower())


def joined(words: list[str], start: int, term: str) -> tuple[int, str] | None:
    """Join whole tokens from start until they cover term; return the last index and the join."""
    text = ""
    for end in range(start, len(words)):
        text += words[end]
        if text.startswith(term):
            return end, text
        if not term.startswith(text):
            return None
    return None


def hit(kind: str, words: list[str], start: int, term: str) -> bool:
    """name: starts a token; word: whole tokens, a letter-final term may take a number
    (rsa4096, aes256gcm16); value: inside one token, or exactly whole consecutive tokens."""
    if kind == "value" and term in words[start]:
        return True
    found = joined(words, start, term)
    if found is None:
        return False
    rest = found[1][len(term) :]
    if kind == "name":
        return True
    if kind == "word":
        return not rest or (term[-1].isalpha() and rest[0].isdigit())
    return not rest


def ignored(words: list[str]) -> set[int]:
    """Token positions covered by an ignore phrase (signal, hash table, ansible_ssh_port)."""
    covered: set[int] = set()
    for phrase in IGNORE:
        for start in range(len(words)):
            found = joined(words, start, phrase)
            if found and found[1] == phrase:
                covered.update(range(start, found[0] + 1))
    return covered


def matches(value: str) -> list[str]:
    """Return the rule terms that match value, in rules.json spelling."""
    words = tokens(value)
    if not ANY.search("".join(words)):
        return []
    skip = ignored(words)
    return [
        term
        for kind in KINDS
        for term, compact in COMPACT[kind].items()
        if any(
            hit(kind, words, start, compact)
            for start in range(len(words))
            if kind != "name" or start not in skip
        )
    ]


TEST = re.compile(
    r"(^|/)(tests?|spec|specs|__tests__|testdata|fixtures?)/|(^|/)test_[^/]*$|_test\.\w+$"
    r"|\.(test|spec)\.\w+$|Tests?\.(java|kt|cs|swift)$"
)
DOC = re.compile(
    r"(^|/)(docs?|examples?)/|\.(md|markdown|rst|adoc)$|(^|/)(?!requirements)[^/]*\.txt$"
    r"|(^|/)(README|CHANGELOG|LICENSE)[^/]*$",
    re.IGNORECASE,
)
TEMPLATE = re.compile(r"(^|/)templates/|\.(j2|jinja2?|tmpl|tpl)$")
VARS = re.compile(r"(^|/)(defaults|vars|group_vars|host_vars)/")
TASK = re.compile(r"(^|/)(tasks|handlers)/")
CONFIG = re.compile(
    r"\.(ya?ml|toml|ini|cfg|conf|cnf|json|xml|plist|mobileconfig|properties|env|tf|hcl)$"
    r"|(^|/)(Dockerfile|[^/]*config|requirements[^/]*\.txt)$",
    re.IGNORECASE,
)


CONTEXT = 3
WIDTH = 300


def role(path: str) -> str:
    """The file's role for the reviewer: test, doc, task, template, vars, config or code."""
    for name, pattern in [("test", TEST), ("doc", DOC), ("task", TASK), ("template", TEMPLATE)]:
        if pattern.search(path):
            return name
    if VARS.search(path):
        return "vars"
    return "config" if CONFIG.search(path) else "code"


def lockfile(path: str) -> bool:
    """Lockfiles repeat the manifests with a hash per package; they are never scanned."""
    name = PurePosixPath(path).name
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in RULES["lockfiles"])


def text_leads(files: dict[str, list[str]]) -> dict[tuple[str, int], set[str]]:
    found: dict[tuple[str, int], set[str]] = {}
    for path, lines in files.items():
        if lockfile(path):
            continue
        for number, line in enumerate(lines, 1):
            if terms := matches(line):
                found[(path, number)] = {f"text:{term}" for term in terms}
    return found


def find(files: dict[str, list[str]]) -> tuple[list[dict], callgraph.Graph | None]:
    """Return sorted leads and Trailmark's graph, or None without Trailmark."""
    found = text_leads(files)
    graph = callgraph.build(files)
    for site in graph.sites if graph else []:
        hits = [name for name in site["callees"] if matches(name)]
        path, line = site["path"], site["line"]
        if hits and path in files and not lockfile(path) and isinstance(line, int):
            found.setdefault((path, line), set()).update(f"call:{name}" for name in hits)
    leads = [
        {
            "id": f"L{number}",
            "path": path,
            "line": line,
            "text": files[path][line - 1].strip()[:WIDTH],
            "reasons": sorted(reasons),
            "role": role(path),
            "enclosing": graph.enclosing(path, line) if graph else None,
            "context": context(files[path], line),
        }
        for number, ((path, line), reasons) in enumerate(sorted(found.items()), 1)
    ]
    return leads, graph


def context(lines: list[str], line: int) -> list[dict]:
    """The screened lines within CONTEXT of a lead, without the lead's own line. The window
    always holds the following line, where XML and plists put a `<key>`'s value."""
    numbers = range(max(1, line - CONTEXT), min(len(lines), line + CONTEXT) + 1)
    return [{"line": n, "text": lines[n - 1][:WIDTH]} for n in numbers if n != line]
