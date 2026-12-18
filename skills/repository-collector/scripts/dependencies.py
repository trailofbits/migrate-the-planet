"""List the cryptography libraries that a checkout's dependency manifests declare.

Manifests are parsed from the screened text, never the checkout, and matched against the
curated list in dependencies.json. Lockfiles are not read: they repeat the manifests.
"""

import fnmatch
import json
import re
import tomllib
import xml.etree.ElementTree as ElementTree
from pathlib import Path, PurePosixPath

LIBRARIES = json.loads((Path(__file__).resolve().parents[1] / "dependencies.json").read_text())
# A requirement's name, before any extras, version or marker (PEP 508).
REQUIREMENT = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def requirement(spec: str) -> str | None:
    match = REQUIREMENT.match(spec)
    return match[1] if match else None


def table_names(document: dict, *keys: str) -> list[str]:
    """Names in a dotted TOML table, or in the lists of requirement strings it holds."""
    value: object = document
    for key in keys:
        value = value.get(key, {}) if isinstance(value, dict) else {}
    if isinstance(value, list):
        return [name for spec in value if isinstance(spec, str) if (name := requirement(spec))]
    if isinstance(value, dict):
        groups = [v for v in value.values() if isinstance(v, list)]
        if groups and len(groups) == len(value):
            return [n for group in groups for spec in group if (n := requirement(str(spec)))]
        return list(value)
    return []


def pyproject(text: str) -> list[str]:
    document = tomllib.loads(text)
    tables = [("project", "dependencies"), ("project", "optional-dependencies")]
    tables += [("dependency-groups",), ("tool", "poetry", "dependencies")]
    names = [name for keys in tables for name in table_names(document, *keys)]
    for group in document.get("tool", {}).get("poetry", {}).get("group", {}).values():
        names += list(group.get("dependencies", {}))
    return names


def requirements(text: str) -> list[str]:
    lines = (line.split("#")[0].strip() for line in text.splitlines())
    return [
        name for line in lines if line and not line.startswith("-") if (name := requirement(line))
    ]


def package_json(text: str) -> list[str]:
    document = json.loads(text)
    keys = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
    return [name for key in keys for name in document.get(key, {})]


def composer(text: str) -> list[str]:
    document = json.loads(text)
    return [name for key in ("require", "require-dev") for name in document.get(key, {})]


def go_mod(text: str) -> list[str]:
    names, block = [], False
    for line in text.splitlines():
        words = line.split("//")[0].split()
        if words[:2] == ["require", "("]:
            block = True
        elif block and words[:1] == [")"]:
            block = False
        elif block and words:
            names.append(words[0])
        elif words[:1] == ["require"] and len(words) > 1:
            names.append(words[1])
    return names


def cargo(text: str) -> list[str]:
    document = tomllib.loads(text)
    keys = ("dependencies", "dev-dependencies", "build-dependencies")
    names = [name for key in keys for name in document.get(key, {})]
    names += list(document.get("workspace", {}).get("dependencies", {}))
    for target in document.get("target", {}).values():
        names += [name for key in keys for name in target.get(key, {})]
    return names


def pom(text: str) -> list[str]:
    def local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]

    names = []
    for node in ElementTree.fromstring(text).iter():
        if local(node.tag) == "dependency":
            fields = {local(child.tag): (child.text or "").strip() for child in node}
            names.append(f"{fields.get('groupId', '')}:{fields.get('artifactId', '')}")
    return names


def gradle(text: str) -> list[str]:
    return [
        f"{m[1]}:{m[2]}" for m in re.finditer(r"""["']([\w.-]+):([\w.-]+)(?::[^"']*)?["']""", text)
    ]


def gemfile(text: str) -> list[str]:
    return re.findall(r"""^\s*gem\s+["']([^"']+)["']""", text, re.MULTILINE)


def galaxy(text: str) -> list[str]:
    pattern = r"^\s*-?\s*(?:name:\s*)?['\"]?([a-z0-9_]+\.[a-z0-9_]+)['\"]?\s*$"
    return re.findall(pattern, text, re.MULTILINE)


# (file name pattern, ecosystem, parser)
MANIFESTS = [
    ("pyproject.toml", "pypi", pyproject),
    ("requirements*.txt", "pypi", requirements),
    ("package.json", "npm", package_json),
    ("go.mod", "go", go_mod),
    ("Cargo.toml", "cargo", cargo),
    ("pom.xml", "maven", pom),
    ("build.gradle", "maven", gradle),
    ("build.gradle.kts", "maven", gradle),
    ("Gemfile", "rubygems", gemfile),
    ("composer.json", "composer", composer),
    ("requirements.yml", "ansible-galaxy", galaxy),
]


def curated(ecosystem: str, name: str) -> bool:
    key = name.lower().replace("_", "-") if ecosystem == "pypi" else name
    return any(fnmatch.fnmatchcase(key, pattern) for pattern in LIBRARIES[ecosystem])


def located(lines: list[str], name: str) -> int | None:
    """The first line that names the dependency; the artifact id for Maven coordinates."""
    needle = name.rsplit(":", 1)[-1]
    pattern = re.compile(rf"(?<![\w.-]){re.escape(needle)}(?![\w-])", re.IGNORECASE)
    return next((n for n, line in enumerate(lines, 1) if pattern.search(line)), None)


def manifest_rows(path: str, lines: list[str]) -> list[dict]:
    file = PurePosixPath(path).name
    for pattern, ecosystem, parser in MANIFESTS:
        if fnmatch.fnmatchcase(file, pattern):
            try:
                names = parser("\n".join(lines))
            except (ValueError, ElementTree.ParseError):
                return []
            return [
                {"ecosystem": ecosystem, "name": name, "path": path, "line": located(lines, name)}
                for name in dict.fromkeys(names)
                if curated(ecosystem, name)
            ]
    return []


def find(files: dict[str, list[str]]) -> list[dict]:
    """The curated cryptography libraries declared by the manifests among files."""
    return [row for path in sorted(files) for row in manifest_rows(path, files[path])]
