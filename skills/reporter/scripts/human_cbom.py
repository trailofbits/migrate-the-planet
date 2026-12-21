"""Present the assessment's recorded CBOM components and their finding references."""

from typing import Any

from cbom import NO_PROTOCOL, SSH_INVENTORIES, algorithm_ref, protocol_ref

Record = dict[str, Any]
INVENTORY_ROLES = {
    "authentication": "Authentication",
    "commit-signing": "Commit signing",
    "os-login-authentication": "OS Login authentication",
    "instance-provisioning": "Instance provisioning",
    "vm-provisioning": "VM provisioning",
    "registered-ssh-key": "Registered SSH key",
}
PROTOCOL_LABELS = {
    "ike": "IKE",
    "ipsec": "IPsec",
    "openpgp": "OpenPGP",
    "ssh": "SSH",
    "wireguard": "WireGuard",
    "x509": "X.509",
}


def component_name(cbom: Record, algorithm: Record) -> str:
    """Show the provider's SSH key identifier when the collector recorded one."""
    if cbom["target"]["kind"] in SSH_INVENTORIES and algorithm["identifier"]:
        return algorithm["identifier"]
    return algorithm["name"]


def algorithm_role(algorithm: Record) -> str:
    primitive, operation = algorithm["primitive"], algorithm["operation"]
    return primitive if primitive == operation else f"{primitive} · {operation}"


def rows(assessment: Record, finding_numbers: dict[int, int] | None = None) -> list[Record]:
    """Group all CBOM identities; link only findings present in the PDF."""
    indexed: dict[tuple[str, str, str], Record] = {}
    for source_number, use in enumerate(assessment["uses"], 1):
        number = source_number if finding_numbers is None else finding_numbers.get(source_number)
        cbom = use["cbom"]
        inventory = cbom["target"]["kind"] in SSH_INVENTORIES
        role = INVENTORY_ROLES[cbom["role"]] if inventory else ""
        for algorithm in cbom["algorithms"]:
            ref = algorithm_ref(algorithm)
            name = component_name(cbom, algorithm)
            row = indexed.setdefault(
                (ref, name, role),
                {
                    "ref": ref,
                    "name": name,
                    "roles": set(),
                    "findings": set(),
                },
            )
            row["roles"].add(role if inventory else algorithm_role(algorithm))
            if number is not None:
                row["findings"].add(number)
        protocol = cbom["protocol"]
        if protocol not in NO_PROTOCOL:
            ref = protocol_ref(protocol)
            name = PROTOCOL_LABELS.get(protocol, protocol)
            row = indexed.setdefault(
                (ref, name, ""),
                {
                    "ref": ref,
                    "name": name,
                    "roles": {"protocol"},
                    "findings": set(),
                },
            )
            if number is not None:
                row["findings"].add(number)
    return [
        {**row, "roles": ", ".join(sorted(row["roles"])), "findings": sorted(row["findings"])}
        for _, row in sorted(indexed.items())
    ]
