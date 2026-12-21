"""List research questions for collector findings, or assess their post-quantum migration."""

import argparse
import datetime
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

import progress
import writer
from common import ASSETS, SCHEMAS, fail, load_json, load_text, validate, write_json

SSH_COMPOSITE = "ssh-mldsa44-ed25519"
KEY_EXCHANGE = {"key-agreement", "kem", "public-key-encryption"}
GROUPS = {
    "github-repository": "repositories",
    "local-repository": "repositories",
    "github-user": "github-users",
    "github-organization": "github-users",
    "gitlab-user": "gitlab-users",
    "gitlab-group": "gitlab-users",
    "gitlab-project": "gitlab-users",
    "gcp-os-login-profile": "cloud-ssh",
    "gcp-ssh-directory": "cloud-ssh",
    "aws-ssh-inventory": "cloud-ssh",
    "azure-ssh-inventory": "cloud-ssh",
    "digitalocean-ssh-inventory": "cloud-ssh",
    "ssh-client": "ssh-clients",
    "github-endpoint": "ssh-endpoints",
    "gitlab-endpoint": "ssh-endpoints",
}
GROUP_ORDER = [
    "repositories",
    "github-users",
    "gitlab-users",
    "cloud-ssh",
    "ssh-clients",
    "ssh-endpoints",
]
ACCOUNTS = {
    "github-user": "github",
    "github-organization": "github",
    "gitlab-user": "gitlab",
    "gitlab-group": "gitlab",
    "gitlab-project": "gitlab",
    "gcp-os-login-profile": "gcp",
    "gcp-ssh-directory": "gcp",
    "aws-ssh-inventory": "aws-ssh",
    "azure-ssh-inventory": "azure-ssh",
    "digitalocean-ssh-inventory": "do-ssh",
}
# Cloud collectors record ssh-authentication for every key. The source distinguishes
# standalone registry entries from keys in Azure VM and scale set provisioning models.
CLOUD_INVENTORIES: dict[str, dict[str | None, str]] = {
    "aws-ssh-inventory": {"registry": "instance-provisioning"},
    "azure-ssh-inventory": {"registry": "registered-ssh-key", "provisioning": "vm-provisioning"},
    "digitalocean-ssh-inventory": {"registry": "registered-ssh-key"},
    "gcp-os-login-profile": {None: "os-login-authentication"},
    "gcp-ssh-directory": {None: "os-login-authentication"},
}
USER_INVENTORIES = {"github-user", "gitlab-user"}
KEY_ROLES = {"ssh-authentication": "authentication", "git-commit-signing": "commit-signing"}

# Report order: actionable first. An Unknown use may have a migration verdict from the
# systems it names.
RANK = {
    ("No", "Yes"): 0,
    ("No", "No"): 1,
    ("No", "Unknown"): 2,
    ("Unknown", "Yes"): 3,
    ("Unknown", "No"): 4,
    ("Unknown", "Unknown"): 5,
    ("Yes", "N/A"): 6,
}
LINK = re.compile(r"\[([^\]]+)\]\((https://[^)]+)\)")


@dataclass
class Constraint:
    """A constraining system's basis row plus what the evaluator needs from it."""

    row: dict
    status: str  # supported, unsupported or unknown
    note: str | None = None
    versions: dict = field(default_factory=dict)
    identifiers: dict = field(default_factory=dict)
    watch: dict | None = None  # the research page to follow when unsupported


@dataclass
class Route:
    """The migration path for one vulnerable primitive of a use."""

    primitive: str
    current: str  # the vulnerable algorithm names, joined
    required: int | None
    migration: str = "Unknown"
    constraints: list = field(default_factory=list)
    options: list = field(default_factory=list)
    note: str | None = None
    blocker: Constraint | None = None
    selected: str | None = None
    identifier: str | None = None
    upgrade: dict | None = None
    shortfall: bool = False
    adopted: str | None = None  # a post-quantum algorithm the target already uses instead
    accepted: str | None = None  # post-quantum algorithms a peer-chosen use already accepts

    def basis(self) -> dict:
        return {
            "primitive": self.primitive,
            "requiredBits": self.required,
            "systems": [c.row for c in self.constraints],
            "options": self.options,
            "selected": self.adopted or self.identifier or self.selected,
            "upgrade": self.upgrade,
        }

    def key_target(self) -> str:
        """Format the SSH replacement after a signature path has been confirmed."""
        assert self.selected
        return code(self.identifier or self.selected)

    def display(self) -> str | None:
        """The selected replacement as the report names it."""
        return f"`{self.identifier}`" if self.identifier else self.selected


def code(value: str) -> str:
    """A Markdown inline code span, printed in monospace."""
    return f"`{value}`"


@dataclass
class Judgment:
    """The deterministic verdicts for one use, before any text is written."""

    post_quantum: str
    migration: str
    alternatives: list
    paths: list

    def weak(self) -> list[dict]:
        return [a for a in self.alternatives if a["postQuantum"] == "no"]

    def key_path(self) -> Route | None:
        """Only a confirmed signature path can replace a registered SSH key."""
        for path in self.paths:
            if path.primitive == "signature" and path.migration == "Yes" and path.selected:
                return path
        return None

    def needs_key_review(self) -> bool:
        """Only suggest an interim key when classical strength is established."""
        if self.key_path():
            return False
        return self.post_quantum == "Unknown" or any(a["strengthBits"] is None for a in self.weak())

    def undetermined(self) -> list[str]:
        return [a["name"] for a in self.alternatives if a["postQuantum"] == "unknown"]


def key_role(use: dict) -> str:
    """Require a single registration role, even for keys with no migration path."""
    features = {system["feature"] for system in use["systems"]}
    if len(features) != 1 or not features <= KEY_ROLES.keys():
        fail(
            f"use {use['id']} needs one SSH key feature (ssh-authentication or "
            f"git-commit-signing), got {sorted(features)}"
        )
    return KEY_ROLES[features.pop()]


def inventory_role(use: dict, kind: str) -> str:
    """Resolve the registration's purpose from the collector's structured facts."""
    role = key_role(use)
    source = use["keyRegistration"]["sourceKind"] if "keyRegistration" in use else None
    if kind not in CLOUD_INVENTORIES:
        if source is not None:
            fail(f"use {use['id']} on {kind} has unexpected keyRegistration.sourceKind {source}")
        return role
    if role != "authentication":
        fail(f"use {use['id']} on {kind} requires feature ssh-authentication")
    if source not in CLOUD_INVENTORIES[kind]:
        fail(f"use {use['id']} on {kind} has invalid keyRegistration.sourceKind {source}")
    return CLOUD_INVENTORIES[kind][source]


def load_findings(paths: list[Path]) -> list[dict]:
    documents = []
    for path in paths:
        document = load_json(path)
        validate(document, SCHEMAS / "findings.schema.json", str(path))
        document = cast(dict, document)
        kind = document["target"]["kind"]
        if kind in ACCOUNTS:
            for use in document["uses"]:
                inventory_role(use, kind)
        documents.append(document)
    check_references(documents)
    return documents


def check_references(documents: list[dict]) -> None:
    """Use ids must be unique and observed support must cite the use's own evidence."""
    seen = set()
    for use in (u for d in documents for u in d["uses"]):
        if use["id"] in seen:
            fail(f"use id {use['id']} appears more than once")
        seen.add(use["id"])
        evidence = {e["id"] for e in use["evidence"]}
        for system in use["systems"]:
            missing = set((system["supports"] or {}).get("evidence", [])) - evidence
            if missing:
                fail(f"use {use['id']} cites unknown evidence {sorted(missing)}")


def path_primitive(primitive: str, reference: dict) -> str:
    """The primitive a path is found for; kem joins key-agreement, as system features do."""
    return reference["features"].get(primitive, primitive)


def weak_rows(use: dict, reference: dict) -> list[dict]:
    """The use's algorithm rows whose family is not post-quantum secure."""
    families = reference["families"]
    return [
        a for a in use["algorithms"] if families.get(a["family"], {}).get("postQuantum") == "no"
    ]


def vulnerable(use: dict, reference: dict) -> set[str]:
    """Path primitives of the use's algorithms whose family is not post-quantum secure."""
    return {path_primitive(a["primitive"], reference) for a in weak_rows(use, reference)}


def in_reference(system: dict, reference: dict) -> bool:
    """Whether the reference answers for this protocol; other protocols are researched."""
    return system["kind"] == "protocol" and any(
        (e["name"], e["feature"]) == (system["name"], system["feature"])
        for e in reference["systems"]
    )


def undetermined(use: dict, reference: dict) -> bool:
    """Whether no algorithm of the use has a known post-quantum status."""
    families = reference["families"]
    return not any(
        families.get(a["family"], {}).get("postQuantum") in ("yes", "no") for a in use["algorithms"]
    )


def researched(use: dict, system: dict, reference: dict) -> bool:
    """A system research must answer for even though no vulnerable algorithm is known: the
    algorithm is undetermined, but the system and its feature are named."""
    return (
        system["supports"] is None
        and system["feature"] != "unknown"
        and not in_reference(system, reference)
        and undetermined(use, reference)
    )


def accepted_primitives(use: dict, reference: dict) -> set[str]:
    """For a use whose algorithm the other party picks, the primitives for which the code
    already accepts a post-quantum secure algorithm: those need no research."""
    if use["choice"] != "peer":
        return set()
    families = reference["families"]
    return {
        path_primitive(a["primitive"], reference)
        for a in use["algorithms"]
        if families.get(a["family"], {}).get("postQuantum") == "yes"
    }


def raised(use: dict, system: dict, reference: dict) -> list[dict]:
    """The vulnerable rows a product, service or protocol must replace, when research has to
    say how.

    A system whose feature is `unknown` constrains every vulnerable primitive of its use.
    """
    if in_reference(system, reference) or system["supports"] is not None:
        return []
    primitive = reference["features"].get(system["feature"])
    settled = accepted_primitives(use, reference)
    return [
        a
        for a in weak_rows(use, reference)
        if (
            system["feature"] == "unknown" or path_primitive(a["primitive"], reference) == primitive
        )
        and path_primitive(a["primitive"], reference) not in settled
    ]


def named_primitives(use: dict, reference: dict) -> list[str]:
    """The primitives of named systems when the use's algorithm is undetermined."""
    found = []
    for system in use["systems"]:
        if researched(use, system, reference) or in_reference(system, reference):
            primitive = reference["features"].get(system["feature"])
            if primitive and primitive not in found:
                found.append(primitive)
    return found


def questions(documents: list[dict], reference: dict) -> list[dict]:
    """System features that constrain a vulnerable or named undetermined primitive.

    Each question carries the uses that raised it, so research answers the concrete need.
    """
    found: dict[tuple, list] = {}
    for use in (u for d in documents for u in d["uses"]):
        undetermined_paths = undetermined(use, reference) and bool(named_primitives(use, reference))
        for system in use["systems"]:
            rows = raised(use, system, reference)
            unknown_constraint = (
                undetermined_paths
                and system["feature"] == "unknown"
                and system["supports"] is None
                and not in_reference(system, reference)
            )
            if not rows and not researched(use, system, reference) and not unknown_constraint:
                continue
            context = {
                "title": use["title"],
                "algorithms": list(dict.fromkeys(a["name"] for a in rows)),
                "operations": list(dict.fromkeys(a["operation"] for a in rows)),
            }
            uses = found.setdefault(question_key(system), [])
            if context not in uses:
                uses.append(context)
    return [
        {"kind": kind, "name": name, "feature": feature, "uses": found[kind, name, feature]}
        for kind, name, feature in sorted(found)
    ]


def names(name: str, family: str) -> set[str]:
    """Ways a sentence may name an algorithm: its name, family or a distinctive part."""
    parts = {p for p in re.split(r"[\s-]+", name) if len(p) > 2 and re.search(r"[A-Za-z]", p)}
    return {name, family, *parts}


def question_key(item: dict) -> tuple[str, str, str]:
    return item["kind"], item["name"], item["feature"]


def load_research(path: Path, reference: dict, documents: list[dict]) -> dict:
    research = load_json(path)
    validate(research, SCHEMAS / "research.schema.json", str(path))
    keys = [question_key(a) for a in research["answers"]]
    if len(set(keys)) != len(keys):
        fail(f"{path} answers a question more than once")
    for answer in research["answers"]:
        for option in answer["options"]:
            if option["algorithm"] not in reference["algorithms"]:
                fail(
                    f"{path}: {answer['name']} {answer['feature']} option "
                    f"{option['algorithm']} is not in reference algorithms"
                )
    for question in map(question_key, questions(documents, reference)):
        if question not in keys:
            fail(f"{path} has no answer for {' '.join(question)}")
    return research


def numbers(version: str) -> tuple:
    return tuple(int(n) for n in re.findall(r"\d+", version))


def outdated(current: str | None, minimum: str) -> bool:
    if current in (None, "unknown") or not numbers(current):
        return True
    return numbers(current) < numbers(minimum)


class Assessor:
    def __init__(self, reference: dict, research: dict, text: dict):
        self.ref = reference
        self.answers = research["answers"]
        self.index = {(a["kind"], a["name"], a["feature"]): i for i, a in enumerate(self.answers)}
        self.text = text
        # Post-quantum algorithm rows the target being judged already uses.
        self.adopted: list[dict] = []

    def say(self, key: str, **fields) -> str:
        return self.text[key].format(**fields)

    def join(self, items: list[str]) -> str:
        if len(items) < 2:
            return "".join(items)
        if len(items) == 2:
            return self.say("list-two", first=items[0], last=items[1])
        return self.say("list-more", head=", ".join(items[:-1]), last=items[-1])

    # Classify

    def strength(self, algorithm: dict) -> int | None:
        curves = self.ref["strength"]["curves"]
        parameters = algorithm["parameters"]
        for name in (parameters.get("curve"), algorithm["name"]):
            if name in curves:
                return curves[name]
        bits = parameters.get("keyBits")
        if algorithm["family"].startswith("RSA") and bits:
            rows = self.ref["strength"]["rsaKeyBits"]
            return next((r["bits"] for r in rows if r["keyBits"] <= bits), None)
        return None

    def alternative(self, algorithm: dict) -> dict:
        family = algorithm["family"]
        entry = self.ref["families"].get(family)
        return {
            "name": algorithm["name"],
            "family": family,
            "postQuantum": entry["postQuantum"] if entry else "unknown",
            "reference": f"families/{family}" if entry else None,
            "strengthBits": self.strength(algorithm),
            "primitive": algorithm["primitive"],
        }

    # Find a path

    def system(self, system: dict, primitive: str) -> Constraint:
        row = {k: system[k] for k in ("kind", "name", "feature", "version")}
        if system["supports"] is not None:
            options = [a for a in system["supports"]["algorithms"] if self.serves(a, primitive)]
            note = (
                None
                if options
                else self.say(
                    "note-observed", system=system["name"], support=self.support(primitive)
                )
            )
            status = "supported" if options else "unsupported"
            return Constraint({**row, "source": "observed", "options": options}, status, note)
        if in_reference(system, self.ref):
            return self.protocol(system["name"], system["feature"], system["version"])
        i = self.index[question_key(system)]
        answer = self.answers[i]
        versions = {o["algorithm"]: o["minVersion"] for o in answer["options"]}
        identifiers = {o["algorithm"]: o["identifier"] for o in answer["options"]}
        options = [o for o in versions if self.serves(o, primitive)]
        row |= {"source": f"answers/{i}", "options": options}
        return Constraint(
            row, answer["status"], answer["note"], versions, identifiers, answer["watch"]
        )

    def serves(self, option: str, primitive: str) -> bool:
        """Check each observed or researched option against the primitive it would replace."""
        algorithms, generic = self.ref["algorithms"], self.ref["generic"]
        if option not in algorithms:
            return False
        # The composite SSH key is a signature option only when explicitly supported.
        # It is deliberately absent from the generic signature defaults.
        if algorithms[option]["family"] == "Composite-ML-DSA":
            return primitive == "signature"
        mine, others = set(), set()
        for key, options in generic.items():
            families = {algorithms[o]["family"] for o in options}
            (mine if path_primitive(key, self.ref) == primitive else others).update(families)
        return algorithms[option]["family"] not in others - mine

    def protocol(self, name: str, feature: str, version: str | None = None) -> Constraint:
        row = {"kind": "protocol", "name": name, "feature": feature, "version": version}
        for i, entry in enumerate(self.ref["systems"]):
            if (entry["name"], entry["feature"]) == (name, feature):
                versions = {o["algorithm"]: o["minVersion"] for o in entry["options"]}
                row |= {"source": f"systems/{i}", "options": list(versions)}
                status = "supported" if versions else "unsupported"
                return Constraint(row, status, entry["note"], versions)
        return Constraint({**row, "source": None, "options": None}, "unknown")

    def constraints(self, use: dict, primitive: str) -> list[Constraint]:
        """The systems that constrain `primitive`, plus the use's reference protocol entry."""
        features = self.ref["features"]
        found = [
            self.system(s, primitive)
            for s in use["systems"]
            if s["feature"] == "unknown" or features.get(s["feature"]) == primitive
        ]
        names = {(c.row["kind"], c.row["name"], c.row["feature"]) for c in found}
        if ("protocol", use["protocol"], primitive) not in names:
            entry = self.protocol(use["protocol"], primitive)
            if entry.row["source"]:
                found.append(entry)
        return found

    def generic(self, primitive: str) -> Constraint:
        options = self.ref["generic"].get(primitive)
        row = {"kind": "generic", "name": primitive, "feature": primitive, "version": None}
        source = f"generic/{primitive}" if options is not None else None
        status = "supported" if options else "unknown"
        return Constraint({**row, "source": source, "options": options}, status)

    @staticmethod
    def common(constraints: list[Constraint]) -> list[str]:
        first, *rest = [c.row["options"] for c in constraints]
        return [o for o in first if all(o in r for r in rest)]

    def path(self, use: dict, primitive: str, weak: list[dict]) -> Route:
        """Find, strength-match and upgrade the path for one vulnerable primitive."""
        bits = [a["strengthBits"] for a in weak]
        route = Route(
            primitive,
            self.join(list(dict.fromkeys(a["name"] for a in weak))),
            None if None in bits or not bits else max(bits),
        )
        if accepted := self.accepted(use, primitive):
            # The other party picks among what the code accepts; it already accepts a secure one.
            route.migration, route.options, route.selected = "Yes", accepted, accepted[0]
            route.accepted = self.join(accepted)
            return route
        self.route(route, self.constraints(use, primitive))
        if route.migration == "No":
            return route
        route.selected, route.shortfall = self.select(route.options, route.required)
        if route.migration == "Yes" and route.constraints[0].row["kind"] == "generic":
            self.prefer_adopted(route)
        if route.migration == "Yes":
            route.upgrade = self.upgrade(route.selected, route.constraints)
        route.identifier = next(
            (
                c.identifiers[route.selected]
                for c in route.constraints
                if c.identifiers.get(route.selected)
            ),
            route.selected if route.selected == SSH_COMPOSITE else None,
        )
        return route

    def accepted(self, use: dict, primitive: str) -> list[str]:
        """For a use whose algorithm the other party picks, the post-quantum secure algorithms
        the code already accepts for this primitive."""
        if use["choice"] != "peer":
            return []
        rows = [self.alternative(a) for a in use["algorithms"]]
        return list(
            dict.fromkeys(
                a["name"]
                for a in rows
                if a["postQuantum"] == "yes"
                and path_primitive(a["primitive"], self.ref) == primitive
            )
        )

    def prefer_adopted(self, route: Route) -> None:
        """Choose a replacement the target already uses, when strong enough and nothing else
        constrains it: age's X25519 recipients move to the hybrid it already offers. A hybrid
        that keeps the current algorithm comes first, so P-256 keys move to ML-KEM + P-256."""
        rows = sorted(self.adopted, key=lambda row: route.current not in row["name"])
        for row in rows:
            option = row["parameters"].get("parameterSet") or row["name"]
            if option in route.options and not self.select([option], route.required)[1]:
                route.selected, route.shortfall, route.adopted = option, False, row["name"]
                return

    def route(self, route: Route, found: list[Constraint]) -> None:
        """Set the route's migration, constraints, options and blocking system."""
        route.constraints = found
        blocked = next((c for c in found if c.status == "unsupported"), None)
        pending = any(c.status == "unknown" for c in found)
        if blocked:
            route.migration, route.note, route.blocker = "No", blocked.note, blocked
        elif pending:
            known = [c for c in found if c.status == "supported"]
            generic = self.ref["generic"].get(route.primitive, [])
            route.options = self.common(known) if known else generic
        elif not found:
            generic = self.generic(route.primitive)
            route.constraints, route.options = [generic], generic.row["options"] or []
            if generic.status != "unknown":
                route.migration = "Yes"
        elif options := self.common(found):
            route.migration, route.options = "Yes", options
        else:
            names = self.join([c.row["name"] for c in found])
            route.migration, route.note = "No", self.say("note-intersection", systems=names)

    # Match strength

    def select(self, options: list[str], required: int | None) -> tuple[str | None, bool]:
        """Return the strength-matched option and whether it falls short of `required`."""
        if not options:
            return None, False
        categories = [self.ref["algorithms"][o]["category"] for o in options]
        if None in categories:
            return options[0], False
        bits = {
            o: self.ref["strength"]["categoryBits"][str(c)]
            for o, c in zip(options, categories, strict=True)
        }
        ranked = sorted(options, key=bits.get)
        strongest = next(o for o in ranked if bits[o] == bits[ranked[-1]])
        if required is None:
            return strongest, False
        match = next((o for o in ranked if bits[o] >= required), None)
        return (match, False) if match else (strongest, True)

    @staticmethod
    def upgrade(selected: str, constraints: list[Constraint]) -> dict | None:
        for c in constraints:
            minimum = c.versions.get(selected)
            if c.row["kind"] == "product" and minimum and outdated(c.row["version"], minimum):
                return {"system": c.row["name"], "version": minimum}
        return None

    # Text

    def role(self, primitive: str) -> str:
        """The algorithm's role in words, e.g. key exchange."""
        return self.text.get(f"role-{primitive}") or self.text["role-other"]

    def support(self, primitive: str) -> str:
        """The post-quantum support a path needs, in words, e.g. post-quantum signatures."""
        return self.text.get(f"support-{primitive}") or self.text["support-other"]

    def brief(self, use: dict, judgment: Judgment) -> dict:
        """What the sentence writer needs to say what needs migration in this use."""
        rows = {a["name"]: a for a in use["algorithms"]}
        weak = [
            {"name": a["name"], "family": a["family"], "role": self.role(a["primitive"])}
            for a in judgment.weak()
        ]
        return {
            "id": use["id"],
            "verdict": judgment.post_quantum,
            "prompt": {
                "title": use["title"],
                "description": use["description"],
                "verdict": self.text[f"brief-{judgment.post_quantum.lower()}"],
                "vulnerable": [{k: w[k] for k in ("name", "role")} for w in weak],
                "undetermined": [
                    {"name": n, "role": self.role(rows[n]["primitive"])}
                    for n in judgment.undetermined()
                ],
            },
            "names": sorted({n for w in weak for n in names(w["name"], w["family"])}),
            "fallback": self.fallback(use, judgment),
        }

    def fallback(self, use: dict, judgment: Judgment) -> str:
        """The template sentence used when the writer's sentence fails its checks."""
        if judgment.post_quantum == "No":
            named = list(
                dict.fromkeys(
                    self.say("named", name=a["name"], role=self.role(a["primitive"]))
                    for a in judgment.weak()
                )
            )
            key = "fallback-no" if len(named) == 1 else "fallback-no-plural"
            return self.say(key, algorithms=self.join(named))
        if judgment.post_quantum == "Yes":
            return self.say("fallback-yes", noun=self.text[f"noun-{use['assetType']}"])
        if undetermined := judgment.undetermined():
            return self.say("fallback-unknown-named", algorithms=self.join(undetermined))
        return self.text["fallback-unknown"]

    def describe(self, use: dict, judgment: Judgment, sentence: str) -> str:
        notes = [p.note for p in judgment.paths if p.migration == "No" and p.note]
        return " ".join([use["description"], sentence, *dict.fromkeys(notes)])

    def sponsor(self, path: Route) -> str | None:
        """The sentence naming the system that offers the selected replacement."""
        family = self.ref["algorithms"][path.selected]["family"]
        through = "-through" if path.identifier else ""
        fields = {"family": family, "identifier": path.identifier}
        if path.upgrade:
            return self.say(f"supports{through}", **path.upgrade, **fields)
        for c in path.constraints:
            if c.row["kind"] in ("product", "service"):
                version = c.versions.get(path.selected)
                key = "supports" if version else "supports-unversioned"
                return self.say(key + through, system=c.row["name"], version=version, **fields)
        return None

    def shortfall(self, path: Route) -> str:
        """Explain why a selected option falls short of the current key's strength."""
        return self.say(
            "shortfall",
            requiredBits=path.required,
            current=path.current,
            selected=path.display(),
        )

    def recommend(self, path: Route) -> str:
        message = self.change(path)
        if path.shortfall:
            message += " " + self.shortfall(path)
        return message

    def change(self, path: Route) -> str:
        """Describe the action the user can take for this migration path."""
        if path.accepted:
            return self.say("recommend-reject", current=path.current, accepted=path.accepted)
        if SSH_COMPOSITE in (path.selected, path.identifier):
            for constraint in path.constraints:
                row = constraint.row
                if row["kind"] == "service" and row["feature"] == "ssh-host-key":
                    return self.say("recommend-host-key", service=row["name"])
        if not path.current:
            # The algorithm is undetermined; the researched system offers a replacement.
            fields = {"selected": path.display()}
            return " ".join(
                filter(None, [self.sponsor(path), self.say("recommend-support", **fields)])
            )
        if path.adopted:
            return self.say("recommend-adopted", current=path.current, adopted=path.adopted)
        # Key exchange is configured in a product; code without one replaces the algorithm.
        external = any(c.row["kind"] != "generic" for c in path.constraints)
        kind = "signature" if path.primitive == "signature" else "other"
        kind = "key-exchange" if path.primitive in KEY_EXCHANGE and external else kind
        key = f"recommend-upgrade-{kind}" if path.upgrade else f"recommend-{kind}"
        fields = {"current": path.current, "selected": path.display()}
        parts = [self.sponsor(path), self.say(key, **(path.upgrade or {}), **fields)]
        return " ".join(p for p in parts if p)

    def follow(self, path: Route) -> str | None:
        """The page to follow when research found no support; null for reference blocks."""
        watch = path.blocker.watch if path.blocker else None
        if not watch:
            return None
        return self.say("watch", **watch, support=self.support(path.primitive))

    def inspect(self, use: dict, unknown: list[str]) -> str:
        values = use["location"]["values"]
        if use["location"]["kind"] != "user":
            values = [f"`{v}`" for v in values]
        locations = self.join(values)
        if unknown:
            return self.say("inspect-named", algorithms=self.join(unknown), locations=locations)
        return self.say("inspect", locations=locations)

    # Assess

    def post_quantum_rows(self, uses: list[dict]) -> list[dict]:
        return [
            row
            for use in uses
            for row in use["algorithms"]
            if self.alternative(row)["postQuantum"] == "yes"
            and row["primitive"] in ("kem", "key-agreement", "public-key-encryption", "signature")
        ]

    def judge(self, use: dict) -> Judgment:
        alternatives = [self.alternative(a) for a in use["algorithms"]]
        statuses = {a["postQuantum"] for a in alternatives}
        verdict = "Unknown"
        if "no" in statuses:
            verdict = "No"
        elif statuses == {"yes"}:
            verdict = "Yes"
        weak = {}
        for a in alternatives:
            if a["postQuantum"] == "no":
                weak.setdefault(path_primitive(a["primitive"], self.ref), []).append(a)
        if verdict == "Unknown":
            # The algorithm is undetermined, but research may say whether the named systems
            # support a post-quantum replacement.
            weak = {p: [] for p in named_primitives(use, self.ref)}
        paths = [self.path(use, primitive, rows) for primitive, rows in weak.items()]
        if verdict == "Yes":
            migration = "N/A"
        else:
            migration = self.worst(paths) if paths else "Unknown"
        return Judgment(verdict, migration, alternatives, paths)

    def assess(self, use: dict, target: dict, judgment: Judgment, sentence: str) -> dict:
        return {
            "id": use["id"],
            "title": use["title"],
            "postQuantum": judgment.post_quantum,
            "migration": judgment.migration,
            "algorithms": ", ".join(dict.fromkeys(a["name"] for a in use["algorithms"]))
            or self.text["algorithms-unknown"],
            "target": self.target(target),
            "locationLabel": self.text[f"location-{use['location']['kind']}"],
            "locations": use["location"]["values"],
            "description": self.describe(use, judgment, sentence),
            "recommendation": (
                self.registration_recommendation(use, judgment)
                if target["kind"] in ACCOUNTS
                else self.recommendation(use, judgment)
            ),
            "tables": [],
            "basis": {
                "alternatives": judgment.alternatives,
                "paths": [p.basis() for p in judgment.paths],
            },
            "cbom": self.cbom(use, target),
        }

    @staticmethod
    def worst(paths: list[Route]) -> str:
        migrations = {p.migration for p in paths}
        return next(m for m in ("No", "Unknown", "Yes") if m in migrations)

    def recommendation(self, use: dict, judgment: Judgment) -> str | None:
        """One recommendation per path: the replacement, or the page to follow; else inspect."""
        lines = []
        if judgment.post_quantum == "Unknown":
            lines.append(self.inspect(use, judgment.undetermined()))
        for path in judgment.paths:
            if path.migration == "Yes":
                lines.append(self.recommend(path))
            elif path.migration == "No":
                lines.append(self.follow(path))
        if judgment.post_quantum != "Unknown" and any(
            p.migration == "Unknown" for p in judgment.paths
        ):
            lines.append(self.inspect(use, []))
        return " ".join(dict.fromkeys(line for line in lines if line)) or None

    def key_inventory(self, target: dict, uses: list[dict], judged: dict) -> dict | None:
        """One PDF finding covering every registration on this target."""
        if not uses:
            return None
        kind = target["kind"]
        service = self.target(target)
        judgments = [judged[u["id"]] for u in uses]
        verdicts = {j.post_quantum for j in judgments}
        verdict = next(v for v in ("No", "Unknown", "Yes") if v in verdicts)
        migrations = {j.migration for j in judgments} - {"N/A"}
        migration = (
            "N/A"
            if verdict == "Yes"
            else next(m for m in ("No", "Unknown", "Yes") if m in migrations)
        )
        profile = kind == "gcp-os-login-profile"
        user = kind in USER_INVENTORIES
        tables = self.key_tables(uses, judged, kind=kind)
        registrations = list(zip(uses, judgments, strict=True))
        recommendation = self.key_instructions(kind, service, tables, registrations)
        review = kind not in CLOUD_INVENTORIES and any(j.needs_key_review() for j in judgments)
        if review:
            recommendation = " ".join(filter(None, [self.text["user-review"], recommendation]))
        if user:
            title = self.say("user-title", user=target["name"], service=service)
            description = self.user_description(service, uses, tables, verdict, review=review)
        else:
            cloud = kind in CLOUD_INVENTORIES
            title = self.say(
                "cloud-ssh-title" if cloud else "org-title", org=target["name"], service=service
            )
            intro = self.text[f"cloud-ssh-intro-{kind}"] if cloud else self.text["org-intro"]
            description = intro + "\n\n" + self.key_colors()
        return {
            "id": f"{target['id']}-ssh-keys",
            "title": title,
            "postQuantum": verdict,
            "migration": migration,
            "algorithms": self.say("org-algorithms", service=service),
            "target": service,
            "locationLabel": self.text[
                "location-user" if profile or user else "location-organization"
            ],
            "locations": uses[0]["location"]["values"] if profile else [target["name"]],
            "description": description,
            "recommendation": recommendation,
            "tables": tables,
            "useIds": [use["id"] for use in uses],
        }

    def key_colors(self, *, gray: bool = True) -> str:
        legend = self.say("key-colors", bits=self.ref["classicalFallback"]["ssh"]["maxBits"])
        return legend + " " + self.text["key-gray"] if gray else legend

    def user_description(
        self, service: str, uses: list[dict], tables: list[dict], verdict: str, *, review: bool
    ) -> str:
        """Count registrations before grouping identical rows within each role."""
        counts = Counter(key_role(use) for use in uses)
        keys = [
            self.counted(f"user-{role}", counts[role])
            for role in KEY_ROLES.values()
            if counts[role]
        ]
        lines = [self.say("user-intro", service=service, keys=self.join(keys))]
        if len(tables) > 1:
            lines.append(self.text["user-dual-role"])
        rows = [row for table in tables for row in table["rows"]]
        if len(rows) < len(uses):
            lines.append(self.text["user-grouped"])
        states = {(row[1]["action"], row[1]["postQuantum"]) for row in rows}
        if any(action == "replace" for action, _ in states) or len(states) > 1:
            lines.append(self.key_colors(gray=review))
        elif review:
            lines.append(self.text["user-review-intro"])
        elif verdict == "Yes":
            lines.append(self.text["user-secure"])
        elif verdict == "No":
            bits = self.ref["classicalFallback"]["ssh"]["maxBits"]
            template = "user-vulnerable-one" if len(uses) == 1 else "user-vulnerable-many"
            lines.append(self.say(template, bits=bits))
        return " ".join(lines)

    def key_migrations(self, migrations: list[tuple[dict, Judgment, Route]]) -> list[str]:
        """Combine roles only when the current key type, target and advice match."""
        groups = {}
        for use, judgment, path in migrations:
            current = self.join([self.key_type(a) for a in use["algorithms"]])
            template = "key-verify" if judgment.post_quantum == "Unknown" else "key-migrate"
            groups.setdefault((template, current, path.key_target()), set()).add(key_role(use))
        instructions = []
        for (template, current, target), roles in groups.items():
            labels = [self.text[f"key-{r}"] for r in KEY_ROLES.values() if r in roles]
            instructions.append(
                self.say(template, current=current, target=target, role=self.join(labels))
            )
        return instructions

    def registration_recommendation(self, use: dict, judgment: Judgment) -> str | None:
        """Keep conditional migration advice in the individual registration, too."""
        if judgment.post_quantum == "Unknown" and (path := judgment.key_path()):
            return self.key_migrations([(use, judgment, path)])[0]
        if judgment.needs_key_review():
            return self.inspect(use, judgment.undetermined())
        return self.recommendation(use, judgment)

    def key_instructions(
        self,
        kind: str,
        service: str,
        tables: list[dict],
        registrations: list[tuple[dict, Judgment]],
    ) -> str | None:
        """Scope key migration and generation instructions to the matching rows."""
        replacements = {
            row[2] for table in tables for row in table["rows"] if row[1]["action"] == "replace"
        }
        if not replacements:
            return None
        user = kind in USER_INVENTORIES
        migrations = [
            (use, judgment, path)
            for use, judgment in registrations
            if (path := judgment.key_path())
        ]
        if not user and not migrations:
            return self.say("org-recommendation", service=service, file=service.lower())
        instructions = self.key_migrations(migrations)
        paths = [path for _, _, path in migrations]
        labels = dict.fromkeys(
            p.key_target() for p in paths if SSH_COMPOSITE in (p.selected, p.identifier)
        )
        if labels:
            instructions.append(self.say("org-composite", keys=self.join(list(labels))))
        instructions.extend(self.shortfall(path) for path in paths if path.shortfall)
        fallback = code(self.ref["classicalFallback"]["ssh"]["identifier"])
        if fallback in replacements:
            instructions.append(
                self.say("user-fallback" if user else "org-fallback", file=service.lower())
            )
        instructions.append(self.say("user-register" if user else "org-register", service=service))
        return " ".join(dict.fromkeys(instructions))

    def key_tables(self, uses: list[dict], judged: dict, *, kind: str | None = None) -> list[dict]:
        cloud = kind in CLOUD_INVENTORIES
        rows = {name: [] for name in KEY_ROLES.values()}
        for use in uses:
            table = key_role(use)
            subject = use["location"]["values"][0]
            if kind in ("aws-ssh-inventory", "digitalocean-ssh-inventory") and subject == "unknown":
                subject = use["keyRegistration"]["resourceId"]
            judgment = judged[use["id"]]
            for algorithm in use["algorithms"]:
                target, action = self.migrate_to(algorithm, judgment, kind=kind)
                current = {
                    "text": self.key_type(algorithm),
                    "postQuantum": judgment.post_quantum,
                    "action": action,
                }
                rows[table].append([code(subject), current, target])
        owner_column = "column-username-id" if cloud else "column-username"
        columns = [self.text[field] for field in (owner_column, "column-current", "column-target")]
        return [
            {
                "title": self.text[f"table-{name}"],
                "columns": columns,
                "rows": self.grouped_key_rows(found),
            }
            for name, found in rows.items()
            if found
        ]

    @staticmethod
    def grouped_key_rows(found: list[list]) -> list[list]:
        """Keep each account's keys together and count rows with identical display values."""
        # Keep each user's keys together, in the order users first appear.
        first = {}
        for row in found:
            first.setdefault(row[0], len(first))
        ordered = sorted(found, key=lambda row: first[row[0]])
        grouped = {}
        for row in ordered:
            key = json.dumps(row, sort_keys=True)
            if key in grouped:
                grouped[key][1] += 1
            else:
                grouped[key] = [row, 1]
        return [
            [f"{row[0]} ({count} keys)" if count > 1 else row[0], *row[1:]]
            for row, count in grouped.values()
        ]

    def key_type(self, algorithm: dict) -> str:
        """The key's own name, with the size for RSA keys: `ssh-rsa` (4096 bits)."""
        text = code(algorithm["identifier"] or algorithm["name"])
        bits = algorithm["parameters"].get("keyBits")
        if algorithm["family"].startswith("RSA") and bits:
            text += " " + self.say("key-bits", bits=bits)
        return text

    def migrate_to(
        self, algorithm: dict, judgment: Judgment, *, kind: str | None
    ) -> tuple[str, str]:
        """Return the suggested replacement and the action saved for the reporter."""
        if judgment.post_quantum == "Yes":
            return self.text["no-change"], "no-change"
        if path := judgment.key_path():
            return path.key_target(), "replace"
        fallback = self.ref["classicalFallback"]["ssh"]
        bits = self.strength(algorithm)
        strong = judgment.post_quantum == "No" and bits is not None and bits > fallback["maxBits"]
        if kind in CLOUD_INVENTORIES:
            action = "retain-classical" if strong else "no-change"
            return self.text["unknown-key-replacement"], action
        if judgment.needs_key_review():
            return self.text["review-manually"], "no-change"
        if strong:
            return self.text["no-change"], "retain-classical"
        return code(fallback["identifier"]), "replace"

    def target(self, target: dict) -> str:
        account = ACCOUNTS.get(target["kind"])
        return self.text[f"target-{account}"] if account else target["name"]

    @staticmethod
    def cbom(use: dict, target: dict) -> dict:
        facts = {k: use[k] for k in ("assetType", "protocol")}
        if target["kind"] in ACCOUNTS:
            facts["role"] = inventory_role(use, target["kind"])
        target = {k: target[k] for k in ("id", "kind", "name")}
        return {
            "target": target,
            **facts,
            "algorithms": use["algorithms"],
            "evidence": use["evidence"],
        }

    def targets(self, documents: list[dict]) -> list[dict]:
        groups = {key: [] for key in GROUP_ORDER}
        for document in documents:
            target = document["target"]
            kind = target["kind"]
            entries = groups[GROUPS[kind]]
            # Cloud target names are display labels and may be shared by distinct targets.
            entries += [
                e for e in self.entries(target) if kind in CLOUD_INVENTORIES or e not in entries
            ]
        return [
            {"group": self.text[f"group-{key}"], "entries": entries}
            for key, entries in groups.items()
            if entries
        ]

    def entries(self, target: dict) -> list[dict]:
        if target["members"]:
            return [
                {"name": self.say("member", member=m, group=target["name"]), "revision": None}
                for m in target["members"]
            ]
        return [{"name": target["name"], "revision": target["revision"]}]

    def summary(self, uses: list[dict]) -> list[list[dict]]:
        vulnerable = sum(u["postQuantum"] == "No" for u in uses)
        unidentified = sum(u["postQuantum"] == "Unknown" for u in uses)
        sentences = [self.counted("summary", vulnerable)]
        if unidentified:
            sentences.append(self.counted("unidentified", unidentified))
        summary = [[{"text": " ".join(sentences), "url": None}]]
        if any(
            algorithm["primitive"] == "key-agreement"
            for use in uses
            for algorithm in use["cbom"]["algorithms"]
        ):
            summary.append(self.runs(self.text["guidance"]))
        return summary

    def counted(self, key: str, count: int) -> str:
        suffix = {0: "none", 1: "one"}.get(count, "many")
        return self.say(f"{key}-{suffix}", count=count)

    @staticmethod
    def runs(template: str) -> list[dict]:
        """Split a template's Markdown links into text runs with URLs."""
        runs, start = [], 0
        for link in LINK.finditer(template):
            runs.append({"text": template[start : link.start()], "url": None})
            runs.append({"text": link[1], "url": link[2]})
            start = link.end()
        runs.append({"text": template[start:], "url": None})
        return [r for r in runs if r["text"]]


def assess(documents: list[dict], research_path: Path, date: datetime.date) -> dict:
    reference = load_json(ASSETS / "reference.json")
    validate(reference, SCHEMAS / "reference.schema.json", "reference.json")
    research = load_research(research_path, reference, documents)
    assessor = Assessor(reference, research, load_text())
    judged = {}
    for document in documents:
        assessor.adopted = assessor.post_quantum_rows(document["uses"])
        judged |= {u["id"]: assessor.judge(u) for u in document["uses"]}
    individual = [d for d in documents if d["target"]["kind"] not in ACCOUNTS]
    sentences = writer.write(
        [assessor.brief(u, judged[u["id"]]) for d in individual for u in d["uses"]]
    )
    uses = []
    inventories = []
    for document in sorted(documents, key=lambda d: GROUP_ORDER.index(GROUPS[d["target"]["kind"]])):
        target = document["target"]
        if target["kind"] in ACCOUNTS:
            inventory = assessor.key_inventory(target, document["uses"], judged)
            if inventory:
                inventories.append(inventory)
            for use in document["uses"]:
                judgment = judged[use["id"]]
                sentence = assessor.fallback(use, judgment)
                uses.append(assessor.assess(use, target, judgment, sentence))
            continue
        assessed = [
            (u, assessor.assess(u, target, judged[u["id"]], sentences[u["id"]]))
            for u in document["uses"]
        ]
        assessed.sort(
            key=lambda p: (
                RANK[p[1]["postQuantum"], p[1]["migration"]],
                p[0]["protocol"],
                p[0]["title"],
            )
        )
        uses += [a for _, a in assessed]
    assessment = {
        "schema": "mtp-assessment/1",
        "date": date.isoformat(),
        "dateText": assessor.say("date", date=date),
        "githubSshKeyExchange": github_ssh_key_exchange_guide(documents),
        "targets": assessor.targets(documents),
        "summary": assessor.summary(uses),
        "pdfKeyInventories": inventories,
        "uses": uses,
    }
    validate(assessment, SCHEMAS / "assessment.schema.json", "assessment")
    return assessment


def github_ssh_key_exchange_guide(documents: list[dict]) -> dict[str, str] | None:
    if not any(d["target"]["kind"] in {"github-user", "github-organization"} for d in documents):
        return None
    return {
        "title": "Check hybrid key exchange on each machine",
        "introduction": (
            "Account keys cannot show which key exchange your client negotiates. "
            "Run this on each machine you use for GitHub over SSH."
        ),
        "checkCommand": "ssh -S none -vT git@github.com 2>&1 | grep 'kex: algorithm:'",
        "confirmation": (
            "A name starting with `mlkem768x25519-` or `sntrup761x25519-` "
            "confirms hybrid key exchange for that connection."
        ),
        "configurationIntro": (
            "To require a hybrid method, add this setting to `~/.ssh/config` above "
            "any `Host *` block, then rerun the check."
        ),
        "configuration": "\n".join(
            ["Host github.com", "    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512"]
        ),
    }


def parse_date(value: str) -> datetime.date:
    try:
        return datetime.date.fromisoformat(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"expected YYYY-MM-DD, got {value!r}") from error


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    ask = commands.add_parser("questions", help="list product and service research questions")
    ask.add_argument("findings", nargs="+", type=Path)
    ask.add_argument("--out", type=Path, required=True)
    run = commands.add_parser("assess", help="write assessment.json")
    run.add_argument("findings", nargs="+", type=Path)
    run.add_argument("--research", type=Path, required=True)
    run.add_argument("--date", type=parse_date, required=True)
    run.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    documents = load_findings(args.findings)
    total = sum(len(d["uses"]) for d in documents)
    if args.command == "questions":
        progress.stage(f"Find research questions for {total} uses")
        document = {
            "schema": "mtp-questions/1",
            "questions": questions(documents, load_json(ASSETS / "reference.json")),
        }
        validate(document, SCHEMAS / "questions.schema.json", "questions")
        write_json(args.out, document)
        progress.done(f"{len(document['questions'])} questions in `{args.out}`")
        return
    progress.stage(f"Assess {total} uses")
    document = assess(documents, args.research, args.date)
    write_json(args.out, document)
    report_verdicts(document["uses"])
    progress.done(f"assessment in `{args.out}`")


def report_verdicts(uses: list[dict]) -> None:
    """Summarize post-quantum status against migration path for the person running it."""
    statuses = ("Yes", "No", "Unknown", "N/A")
    rows = []
    for verdict in ("No", "Unknown", "Yes"):
        counts = [
            sum(u["postQuantum"] == verdict and u["migration"] == m for u in uses) for m in statuses
        ]
        if any(counts):
            rows.append([f"Post-quantum {verdict}", *map(str, counts)])
    progress.table(["", *(f"Migration {m}" for m in statuses)], rows)


if __name__ == "__main__":
    main(sys.argv[1:])
