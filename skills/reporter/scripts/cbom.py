"""Project the assessment's `uses[].cbom` facts to a CycloneDX 1.7 CBOM."""

import json
from copy import deepcopy
from functools import cache
from pathlib import Path
from typing import Any
from urllib.parse import quote

from jsonschema import Draft7Validator, FormatChecker
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

ASSETS = Path(__file__).resolve().parents[1] / "assets"
SCHEMAS = Path(__file__).resolve().parents[3] / "schemas"
NO_PROTOCOL = {"none", "unknown"}
SSH_INVENTORIES = {
    "github-user",
    "github-organization",
    "gitlab-user",
    "gitlab-group",
    "gitlab-project",
    "gcp-os-login-profile",
    "gcp-ssh-directory",
    "aws-ssh-inventory",
    "azure-ssh-inventory",
    "digitalocean-ssh-inventory",
}

Record = dict[str, Any]


def algorithm_ref(algorithm: Record) -> str:
    """Identify one algorithm component, including its recorded parameters."""
    parameters = sorted(algorithm["parameters"].items())
    suffix = "".join(f"/{key}={value}" for key, value in parameters)
    return f"algorithm/{algorithm['name']}/{algorithm['family']}/{algorithm['primitive']}{suffix}"


def protocol_ref(name: str) -> str:
    return f"protocol/{name}"


def load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


@cache
def vocabulary() -> tuple[dict[str, str], dict[str, str | None]]:
    """Map findings primitives and operations to their CycloneDX values."""
    data = load(SCHEMAS / "vocabulary.json")
    primitives = {row["name"]: row["cyclonedx"] for row in data["primitives"]}
    # The findings schema allows operation "unknown", which the vocabulary does not list.
    operations = {"unknown": "unknown"} | {
        row["name"]: row["cyclonedx"] for row in data["operations"]
    }
    return primitives, operations


@cache
def registry_values() -> tuple[frozenset[str], tuple[str, ...], frozenset[str]]:
    """Return the CycloneDX algorithm families, elliptic curves and protocol types."""
    defs = load(ASSETS / "schemas/cryptography-defs.schema.json")["definitions"]
    bom = load(ASSETS / "schemas/bom-1.7.schema.json")["definitions"]
    protocol = bom["cryptoProperties"]["properties"]["protocolProperties"]["properties"]["type"]
    return (
        frozenset(defs["algorithmFamiliesEnum"]["enum"]),
        tuple(defs["ellipticCurvesEnum"]["enum"]),
        frozenset(protocol["enum"]),
    )


@cache
def bom_validator() -> Draft7Validator:
    registry = Registry()
    for path in (ASSETS / "schemas").glob("*.schema.json"):
        resource = Resource.from_contents(load(path), default_specification=DRAFT7)
        registry = registry.with_resource("http://cyclonedx.org/schema/" + path.name, resource)
    schema = load(ASSETS / "schemas/bom-1.7.schema.json")
    return Draft7Validator(schema, registry=registry, format_checker=FormatChecker())


def occurrence(evidence: Record) -> Record:
    row = {"location": evidence["location"], "additionalContext": evidence["excerpt"]}
    if evidence["line"] is not None:
        row["line"] = evidence["line"]
    return row


def site_order(site: Record) -> tuple[str, int, str, str]:
    return site["location"], site.get("line", 0), site["additionalContext"], site.get("bom-ref", "")


def curve_fields(curve: str) -> Record:
    """Use the registry curve name when exactly one entry matches, else the free-text field."""
    matches = [name for name in registry_values()[1] if name.split("/", 1)[1] == curve]
    return {"ellipticCurve": matches[0]} if len(matches) == 1 else {"curve": curve}


def algorithm_properties(algorithm: Record) -> Record:
    families = registry_values()[0]
    parameters = algorithm["parameters"]
    props: Record = {"primitive": vocabulary()[0][algorithm["primitive"]]}
    if algorithm["family"] in families:
        props["algorithmFamily"] = algorithm["family"]
    if "parameterSet" in parameters:
        props["parameterSetIdentifier"] = parameters["parameterSet"]
    if "curve" in parameters:
        props |= curve_fields(parameters["curve"])
    return props


class Assets:
    """Collect one component per distinct algorithm and per named protocol."""

    def __init__(self) -> None:
        self.items: dict[str, Record] = {}
        self.sites: dict[str, dict[tuple[str, int, str, str], Record]] = {}
        self.functions: dict[str, set[str]] = {}
        self.refs: dict[str, set[str]] = {}

    def add(self, ref: str, item: Record, use: Record) -> None:
        if self.items.setdefault(ref, item) != item:
            raise ValueError(f"{ref}: conflicting algorithm parameters across uses")
        sites = self.sites.setdefault(ref, {})
        cbom = use["cbom"]
        for index, evidence in enumerate(cbom["evidence"]):
            site = occurrence(evidence)
            if cbom["target"]["kind"] in SSH_INVENTORIES:
                # A key used for both roles can have identical location and excerpt.
                registration = quote(use["id"], safe="")
                site["bom-ref"] = f"occurrence/{registration}/{index}/{ref}"
            sites[site_order(site)] = site

    def add_use(self, use: Record) -> None:
        cbom = use["cbom"]
        algorithm_refs = set()
        for algorithm in cbom["algorithms"]:
            # Each distinct family, primitive and parameter set is its own component.
            name = algorithm["name"]
            ref = algorithm_ref(algorithm)
            function = vocabulary()[1][algorithm["operation"]]
            properties = algorithm_properties(algorithm)
            item = component(ref, name, "algorithm", "algorithmProperties", properties)
            self.add(ref, item, use)
            self.functions.setdefault(ref, set()).update([function] if function else [])
            algorithm_refs.add(ref)
        if cbom["protocol"] not in NO_PROTOCOL:
            ref = self.add_protocol(cbom["protocol"], use)
            self.refs[ref] |= algorithm_refs

    def add_protocol(self, name: str, use: Record) -> str:
        ref = protocol_ref(name)
        kind = name if name in registry_values()[2] else "other"
        self.add(ref, component(ref, name, "protocol", "protocolProperties", {"type": kind}), use)
        self.refs.setdefault(ref, set())
        return ref

    def components(self) -> list[Record]:
        rows = []
        for ref in sorted(self.items):
            item = deepcopy(self.items[ref])
            crypto = item["cryptoProperties"]
            if self.functions.get(ref):
                crypto["algorithmProperties"]["cryptoFunctions"] = sorted(self.functions[ref])
            if self.refs.get(ref):
                crypto["protocolProperties"]["cryptoRefArray"] = sorted(self.refs[ref])
            sites = self.sites[ref]
            item["evidence"] = {"occurrences": [sites[key] for key in sorted(sites)]}
            rows.append(item)
        return rows


def component(ref: str, name: str, asset_type: str, group: str, properties: Record) -> Record:
    return {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": name,
        "cryptoProperties": {"assetType": asset_type, group: properties},
    }


def project(assessment: Record) -> bytes:
    """Return the validated CBOM bytes; the output depends only on the assessment."""
    assets = Assets()
    for use in assessment["uses"]:
        assets.add_use(use)
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "metadata": {"timestamp": assessment["date"] + "T00:00:00Z"},
        "components": assets.components(),
    }
    error = next(iter(bom_validator().iter_errors(bom)), None)
    if error is not None:
        path = "/".join(map(str, error.absolute_path))
        raise ValueError(f"cbom.cdx.json /{path}: {error.message}")
    return (json.dumps(bom, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode()
