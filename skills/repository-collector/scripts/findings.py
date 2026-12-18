"""Turn reviewed answers into findings uses: map vocabulary, check citations, record gaps."""

import json
import re
from pathlib import Path

SCHEMAS = Path(__file__).resolve().parents[3] / "schemas"
DEFS = json.loads((SCHEMAS / "findings.schema.json").read_text())["$defs"]
VOCABULARY = json.loads((SCHEMAS / "vocabulary.json").read_text())


CODE_SPAN = re.compile(r"(`[^`]+`)")
LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
EMPHASIS = re.compile(r"\*\*|__|(?<!\w)[*_](?=\S)|(?<=\S)[*_](?!\w)")


def inline_code_only(text: str) -> str:
    """Keep Markdown inline code spans; reduce links to their text and drop emphasis markers."""
    parts = CODE_SPAN.split(text)
    plain = [EMPHASIS.sub("", LINK.sub(r"\1", part)) for part in parts[0::2]]
    parts[0::2] = plain
    return "".join(parts).strip()


def plain_title(text: str) -> str:
    """Titles are printed as headings, so they carry no Markdown at all."""
    return inline_code_only(text).replace("`", "")


def key(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def table(names: list[str], aliases: dict[str, str]) -> dict[str, str]:
    result = {key(alias): name for alias, name in aliases.items()}
    result.update({key(name): name for name in names})
    return result


def spellings(rows: list[dict], aliases: dict[str, str]) -> dict[str, str]:
    """Vocabulary names win over their CycloneDX spellings, which win over local aliases."""
    result = table([row["name"] for row in rows], aliases)
    for row in rows:
        if row.get("cyclonedx"):
            result.setdefault(key(row["cyclonedx"]), row["name"])
    return result


USE = DEFS["use"]["properties"]
PRIMITIVES = spellings(
    VOCABULARY["primitives"],
    {"signing": "signature", "key-exchange": "key-agreement", "kex": "key-agreement"},
)
OPERATIONS = spellings(VOCABULARY["operations"], {"generation": "generate-key"})
PROTOCOLS = table(
    USE["protocol"]["enum"],
    {"ikev1": "ike", "ikev2": "ike", "pgp": "openpgp", "gpg": "openpgp", "gnupg": "openpgp"},
)
ASSET_TYPES = table(
    USE["assetType"]["enum"],
    {"key": "related-crypto-material", "private-key": "related-crypto-material"},
)
FAMILIES = table(DEFS["algorithm"]["properties"]["family"]["enum"], {"sha2": "SHA-2"})

# Families recognised from a display name, tried in order.
NAMED_FAMILIES = [
    # Hybrid names such as X25519MLKEM768 or mlkem768x25519-sha256 belong to their PQ part.
    (r"(mlkem|kyber|xwing)", "ML-KEM"),
    (r"(mldsa|dilithium)", "ML-DSA"),
    (r"^ed(25519|448)", "EdDSA"),
    (r"^(x25519|x448|curve25519|ecp\d+|ecdh)", "ECDH"),
    (r"^ecdsa", "ECDSA"),
    (r"^(modp|ffdhe|dh\d|dh$)", "FFDH"),
    (
        r"^(cryptorand|devurandom|urandom|osurandom|getrandom|getentropy|arc4random|securerandom"
        r"|secretstoken|randbytes|csprng)",
        "CSPRNG",
    ),
    (r"^(kyber|mlkem)", "ML-KEM"),
    (r"^(dilithium|mldsa)", "ML-DSA"),
    (r"^rsa", "RSA"),
    (r"^aes", "AES"),
    (r"^(chacha)", "ChaCha20"),
    (r"^hmac", "HMAC"),
    (r"^sha(2|224|256|384|512)", "SHA-2"),
    (r"^sha3", "SHA-3"),
    (r"^sha1?$", "SHA-1"),
    (r"^md5", "MD5"),
    (r"^(3des|tripledes|desede)", "3DES"),
]
CURVE = r"^(secp\d+[rk]1|prime\d+v1|p\d{3}|nistp\d+|brainpool)"


def lookup(spelling: str, names: dict[str, str]) -> str:
    """Map a spelling to a vocabulary value, trying it without a version suffix too."""
    value = key(spelling)
    return names.get(value) or names.get(re.sub(r"v?\d+$", "", value)) or "unknown"


def family(row: dict, primitive: str) -> str:
    stated = lookup(row["family"], FAMILIES)
    if stated != "unknown":
        return stated
    name = key(row["name"])
    for pattern, value in NAMED_FAMILIES:
        if re.search(pattern, name):
            return value
    if re.search(CURVE, name):
        return {"signature": "ECDSA", "key-agreement": "ECDH"}.get(primitive, "unknown")
    return "unknown"


CURVE_ALIAS = r"(nistp|secp|prime|ecp|p)-?(192|224|256|384|521)(r1|v1)?"
STANDALONE = {"x25519": "X25519", "curve25519": "X25519", "x448": "X448", "curve448": "X448",
              "ed25519": "Ed25519", "ed448": "Ed448"}  # fmt: skip
PARAMETER_SETS = [
    (r"(mlkem|kyber)(512|768|1024)", "ML-KEM-{}"),
    (r"mldsa(44|65|87)", "ML-DSA-{}"),
]


def curve(text: str) -> str | None:
    """Return the SECG name of a NIST prime curve alias in text (P-384, nistp384, ECP384)."""
    match = re.search(rf"(?<![a-z0-9]){CURVE_ALIAS}\b", text.lower())
    return f"secp{match[2]}r1" if match else None


def part(spelled: str) -> str:
    """One part of a hybrid: a curve is its ECDH group, other names as on their own."""
    found = curve(spelled)
    if found and key(spelled) not in STANDALONE:
        return f"ECDH {found}"
    family_ = family({"family": "unknown", "name": spelled}, "key-agreement")
    return name({"name": spelled}, family_, {})


def name(row: dict, family: str, parameters: dict) -> str:
    """Spell an algorithm name in the shared naming scheme; keep names it does not cover."""
    spelled, compact = row["name"], key(row["name"])
    if "+" in spelled:
        # A hybrid: spell each part, so `ML-KEM-768 + P-256` and `mlkem768 + secp256r1` agree.
        return " + ".join(part(p.strip()) for p in spelled.split("+"))
    found = curve(spelled) or curve(parameters.get("curve", ""))
    if compact in STANDALONE:
        return STANDALONE[compact]
    if family in ("ECDSA", "ECDH") and found:
        return f"{family} {found}"
    if re.fullmatch(CURVE_ALIAS, spelled.lower()):
        return found
    if family.startswith("RSA") and (bits := re.fullmatch(r"rsa(\d*)", compact)):
        size = bits[1] or parameters.get("keyBits")
        return f"RSA-{size}" if size else spelled
    for pattern, template in PARAMETER_SETS:
        if match := re.fullmatch(pattern, compact):
            return template.format(match[match.lastindex])
    return re.sub(r"sha(?=(224|256|384|512)(?!\d))", r"\g<0>-", spelled, flags=re.I)


def algorithm(row: dict) -> dict:
    primitive = lookup(row["primitive"], PRIMITIVES)
    value = family(row, primitive)
    parameters = dict(row["parameters"])
    found = curve(row["name"]) or curve(parameters.get("curve", ""))
    if found and value in ("ECDSA", "ECDH"):
        parameters["curve"] = found
    return {
        # Every OS or library random generator has one name, so a use lists it once.
        "name": "CSPRNG" if value == "CSPRNG" else name(row, value, parameters),
        "identifier": None,
        "family": value,
        "primitive": primitive,
        "operation": lookup(row["operation"], OPERATIONS),
        "parameters": parameters,
        "condition": row["condition"],
    }


def locations(chosen: list[str], cited: list[str]) -> list[str]:
    """The chosen paths that are cited, at most two; else the operative citation's path."""
    valid = [path for path in dict.fromkeys(chosen) if path in cited]
    return valid[:2] or cited[:1]


def normalized(text: str) -> str:
    return " ".join(text.split())


def cited(citation: dict, files: dict[str, list[str]]) -> bool:
    lines = files.get(citation["path"])
    line = citation["line"]
    return (
        lines is not None
        and line <= len(lines)
        and normalized(citation["excerpt"]) in normalized(lines[line - 1])
    )


class Builder:
    """Accumulate uses and gaps across review batches with document-wide ids."""

    def __init__(self, target_id: str, files: dict[str, list[str]]):
        self.target_id = target_id
        self.files = files
        self.uses: list[dict] = []
        self.gaps: list[dict] = []
        self.seen: set[tuple] = set()
        self.evidence = 0

    def gap(self, path: str, line: int | None, reason: str) -> None:
        self.gaps.append({"location": f"{path}:{line}" if line else path, "reason": reason})

    def add_batch(self, leads: list[dict], answer: dict | str) -> None:
        if isinstance(answer, str):
            for lead in leads:
                self.gap(lead["path"], lead["line"], f"lead not reviewed: {answer}")
            return
        statuses = {row["id"]: row for row in answer["leads"]}
        for lead in leads:
            row = statuses.get(lead["id"])
            if row is None:
                self.gap(lead["path"], lead["line"], "lead not reviewed: no decision returned")
            elif row["status"] == "unresolved":
                self.gap(lead["path"], lead["line"], row["reason"])
        for use in answer["uses"]:
            self.add_use(use)

    def add_use(self, use: dict) -> None:
        valid = []
        for citation in use["evidence"]:
            if cited(citation, self.files):
                valid.append(citation)
            else:
                reason = f"citation does not match the file ({use['title']}): {citation['excerpt']}"
                self.gap(citation["path"], citation["line"], reason)
        if not valid:
            first = use["evidence"][0]
            reason = f"use dropped, no citation matches the file: {use['title']}"
            self.gap(first["path"], first["line"], reason)
            return
        identity = (use["title"], valid[0]["path"], valid[0]["line"])
        if identity in self.seen:
            return
        self.seen.add(identity)
        self.uses.append(self.finding(use, valid))

    def finding(self, use: dict, valid: list[dict]) -> dict:
        ids = {}
        evidence = []
        for citation in valid:
            self.evidence += 1
            ids[citation["id"]] = f"e{self.evidence}"
            evidence.append(
                {
                    "id": f"e{self.evidence}",
                    "location": citation["path"],
                    "line": citation["line"],
                    "excerpt": citation["excerpt"],
                }
            )
        return {
            "id": f"{self.target_id}-{len(self.uses) + 1}",
            "title": plain_title(use["title"]),
            "description": inline_code_only(use["description"]),
            "assetType": lookup(use["assetType"], ASSET_TYPES),
            "protocol": lookup(use["protocol"], PROTOCOLS),
            "choice": use["choice"],
            "algorithms": unique([algorithm(row) for row in use["algorithms"]]),
            "systems": one_kind([self.system(row, ids, valid[0]) for row in use["systems"]]),
            "location": {
                "kind": "path",
                "values": locations(use["locations"], [c["path"] for c in valid]),
            },
            "evidence": evidence,
        }

    def system(self, row: dict, ids: dict[str, str], operative: dict) -> dict:
        supports = row["supports"]
        if supports is not None:
            refs = [ids[ref] for ref in supports["evidence"] if ref in ids]
            supports = {"algorithms": supports["algorithms"], "evidence": refs} if refs else None
            if supports is None:
                reason = f"{row['name']} support list dropped: none of its citations match"
                self.gap(operative["path"], operative["line"], reason)
        return {**row, "supports": supports}


def unique(rows: list[dict]) -> list[dict]:
    """The rows without repeats, in their first order. Rows that differ only in how their
    condition is worded are one algorithm; the first wording is kept."""
    seen: dict[str, dict] = {}
    for row in rows:
        facts = {k: v for k, v in row.items() if k != "condition"}
        seen.setdefault(json.dumps(facts, sort_keys=True), row)
    return list(seen.values())


def one_kind(systems: list[dict]) -> list[dict]:
    """One row per (name, feature): a format is a product or a protocol, never both."""
    seen: dict[tuple, dict] = {}
    for row in systems:
        seen.setdefault((row["name"], row["feature"]), row)
    return list(seen.values())
