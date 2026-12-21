"""Build findings uses from account registrations, endpoint probes and client settings."""

from collections import Counter

import mtp_ssh as algorithms
from accounts import Listing, Registration
from probe import ClientConfig, Endpoint

ROLES = {
    "signing": ("signing key", "git-commit-signing"),
    "auth": ("authentication key", "ssh-authentication"),
}
RSA_SIGNATURES = {"rsa-sha2-256", "rsa-sha2-512"}


class Ids:
    """Evidence ids that are unique within one findings file."""

    def __init__(self) -> None:
        self.counts: Counter[str] = Counter()

    def __call__(self, prefix: str) -> str:
        self.counts[prefix] += 1
        return f"{prefix}{self.counts[prefix]}"


def evidence(evidence_id: str, location: str, excerpt: str) -> dict:
    return {"id": evidence_id, "location": location, "line": None, "excerpt": excerpt}


def service(name: str, feature: str, supports: dict | None = None) -> dict:
    return {
        "kind": "service",
        "name": name,
        "feature": feature,
        "version": None,
        "supports": supports,
    }


def use(use_id: str, title: str, description: str, **fields: object) -> dict:
    # Registered keys, endpoint offers and client settings are all chosen by configuration.
    return {
        "id": use_id,
        "title": title,
        "description": description,
        "protocol": "ssh",
        "choice": "configuration",
        **fields,
    }


def code(names: list[str]) -> str:
    return ", ".join(f"`{name}`" for name in names)


def sized(row: dict, label: str) -> str:
    bits = row["parameters"].get("keyBits")
    return f"{bits}-bit {label}" if bits else label


def article(text: str) -> str:
    return "an" if text[0] in "AEIOU8" else "a"


def key_description(subject: str, role: str, row: dict, label: str) -> str:
    described = sized(row, label.replace(" security-key", " security-key-backed"))
    if role == "signing":
        return f"{subject} has configured {article(described)} {described} Git commit signing key."
    return f"{subject} has registered {article(described)} {described} key for SSH authentication."


def interoperable(key_type: str, advertised: list[str]) -> bool:
    if key_type == "ssh-rsa":
        return bool(RSA_SIGNATURES.intersection(advertised))
    return key_type in advertised


class AccountUses:
    """Uses for one account or member listing: one per registered key and role."""

    def __init__(self, target_id: str, listing: Listing, ids: Ids, interop: dict | None) -> None:
        self.target_id, self.listing, self.ids, self.interop = target_id, listing, ids, interop
        self.numbers: Counter[tuple[str, str]] = Counter()
        self.uses: list[dict] = []
        self.gaps: list[dict] = []

    def build(self) -> tuple[list[dict], list[dict]]:
        order = {"signing": 0, "auth": 1}
        users = sorted({r.user for r in self.listing.registrations}, key=str.casefold)
        for user in users:
            mine = [r for r in self.listing.registrations if r.user == user]
            for registration in sorted(mine, key=lambda r: order[r.role]):
                self.add(registration)
        return self.uses, self.gaps

    def add(self, registration: Registration) -> None:
        try:
            row, label = algorithms.public_key(registration.key)
        except ValueError as error:
            reason = f"A key of {registration.user} could not be read: {error}."
            self.gaps.append({"location": registration.url, "reason": reason})
            return
        user, role, owner = registration.user, registration.role, self.listing.owner
        self.numbers[user, role] += 1
        number = self.numbers[user, role]
        noun, feature = ROLES[role]
        service_name = self.listing.service
        use_id = f"{self.target_id}-{role}-{number}"
        subject = f"The {service_name} user `{user}`"
        location = user
        if owner is not None:
            use_id = f"{self.target_id}-{user}-{role}-{number}"
            subject = f"The `{owner}` member `{user}`"
        items = [evidence(self.ids("k"), registration.url, registration.key)]
        if role == "auth":
            items += self.interop_evidence(registration)
        self.uses.append(
            use(
                use_id,
                f"{service_name} {label} {noun}",
                key_description(subject, role, row, label),
                assetType="related-crypto-material",
                algorithms=[row],
                systems=[service(service_name, feature)],
                location={"kind": "user", "values": [location]},
                evidence=items,
            )
        )

    def interop_evidence(self, registration: Registration) -> list[dict]:
        if self.interop is None:
            return []
        key_type, _ = algorithms.decode(registration.key)
        if interoperable(key_type, self.interop["advertised"]):
            return [self.interop["evidence"]]
        reason = f"The endpoint does not advertise {key_type} for user authentication."
        gap = {"location": self.interop["evidence"]["location"], "reason": reason}
        if gap not in self.gaps:
            self.gaps.append(gap)
        return []


def interop_record(endpoint: Endpoint, ids: Ids) -> dict | None:
    """The endpoint's server-sig-algs advertisement as reusable evidence."""
    advertised = endpoint.default.user_signatures
    if advertised is None:
        return None
    item = evidence(ids("p"), f"{endpoint.name} server-sig-algs", ",".join(advertised))
    return {"advertised": advertised, "evidence": item}


def kex_rows(names: list[str]) -> list[dict]:
    rows = [algorithms.kex(name) for name in algorithms.offered_kex(names)]
    return list({row["name"]: row for row in rows}.values())


def kex_supports(endpoint: Endpoint, evidence_id: str) -> dict:
    names = [row["name"] for row in kex_rows(endpoint.default.kex_offers or [])]
    return {"algorithms": names, "evidence": [evidence_id]}


def kexinit_evidence(endpoint: Endpoint, ids: Ids) -> dict:
    offers = ",".join(endpoint.default.kex_offers or [])
    return evidence(ids("p"), f"{endpoint.name} KEXINIT", offers)


def service_name(host: str) -> str:
    return "GitHub" if host == "github.com" else "GitLab"


def endpoint_uses(target_id: str, endpoint: Endpoint, ids: Ids) -> list[dict]:
    kexinit = kexinit_evidence(endpoint, ids)
    rows = kex_rows(endpoint.default.kex_offers or [])
    location = {"kind": "endpoint", "values": [endpoint.name]}
    name = service_name(endpoint.host)
    kex_use = use(
        f"{target_id}-kex",
        f"{endpoint.name} key exchange",
        f"The SSH endpoint `{endpoint.name}` offers the key exchange methods "
        f"{code([r['name'] for r in rows])}.",
        assetType="algorithm",
        algorithms=rows,
        systems=[service(name, "ssh-key-exchange", kex_supports(endpoint, kexinit["id"]))],
        location=location,
        evidence=[kexinit],
    )
    return [kex_use, *host_key_uses(target_id, endpoint, ids, location)]


def rsa_bits(endpoint: Endpoint) -> int | None:
    for key in endpoint.pinned_keys:
        if key.startswith("ssh-rsa "):
            return algorithms.public_key(key)[0]["parameters"]["keyBits"]
    return None


def host_key_uses(target_id: str, endpoint: Endpoint, ids: Ids, location: dict) -> list[dict]:
    offers = evidence(
        ids("p"),
        f"{endpoint.name} KEXINIT host key algorithms",
        ",".join(endpoint.default.host_key_offers or []),
    )
    confirmed = [name for name, _ in endpoint.signatures]
    # A missing composite signature in a partial result cannot rule out a migration path.
    unconfirmed = set(endpoint.default.host_key_offers or []) - set(confirmed)
    supports = None
    if endpoint.default.host_key_offers and algorithms.MLDSA44_ED25519 not in unconfirmed:
        supports = {"algorithms": confirmed, "evidence": [offers["id"]]}
    bits = rsa_bits(endpoint)
    uses = []
    for name, fingerprint in endpoint.signatures:
        row = algorithms.host_signature(name, bits)
        pinned = next(
            k for k in endpoint.pinned_keys if k.split()[0] == algorithms.host_key_type(name)
        )
        label = sized(row, algorithms.public_key(pinned)[1])
        uses.append(
            use(
                f"{target_id}-host-key-{name}",
                f"{endpoint.name} host key signature",
                f"The SSH endpoint `{endpoint.name}` signs the key exchange with its {label} "
                f"host key using `{name}`.",
                assetType="related-crypto-material",
                algorithms=[row],
                systems=[service(service_name(endpoint.host), "ssh-host-key", supports)],
                location=location,
                evidence=[
                    offers,
                    evidence(ids("p"), f"{endpoint.name} host key", f"{name} {fingerprint}"),
                    evidence(ids("p"), endpoint.pinned_source, pinned),
                ],
            )
        )
    return uses


def client_use(target_id: str, config: ClientConfig, endpoint: Endpoint | None, ids: Ids) -> dict:
    """One use for a host's client KEX list, negotiated against the endpoint when probed."""
    configured = evidence(ids("p"), config.command, f"kexalgorithms {','.join(config.kex)}")
    systems = [
        {
            "kind": "product",
            "name": "OpenSSH",
            "feature": "key-agreement",
            "version": config.version,
            "supports": None,
        }
    ]
    items = [configured]
    negotiated = endpoint.session.kex if endpoint and endpoint.session else None
    rows = kex_rows(config.kex)
    description = (
        f"The OpenSSH client configuration for `{config.host}` enables the key "
        f"exchange methods {code([r['name'] for r in rows])}."
    )
    if endpoint is not None:
        kexinit = kexinit_evidence(endpoint, ids)
        items.append(kexinit)
        name = service_name(endpoint.host)
        systems.append(service(name, "ssh-key-exchange", kex_supports(endpoint, kexinit["id"])))
    if negotiated:
        rows = [algorithms.kex(negotiated)]
        description = f"The OpenSSH client negotiated `{rows[0]['name']}` with `{endpoint.name}`."
    return use(
        f"{target_id}-kex-{config.host}",
        f"Client key exchange for {config.host}",
        description,
        assetType="algorithm",
        algorithms=rows,
        systems=systems,
        location={"kind": "host", "values": [config.host]},
        evidence=items,
    )
