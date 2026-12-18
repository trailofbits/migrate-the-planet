"""Present the assessment's recorded CBOM components and their finding references."""

from typing import Any

from cbom import NO_PROTOCOL, algorithm_ref, protocol_ref

Record = dict[str, Any]
PROTOCOL_LABELS = {
    "ike": "IKE",
    "ipsec": "IPsec",
    "openpgp": "OpenPGP",
    "ssh": "SSH",
    "wireguard": "WireGuard",
    "x509": "X.509",
}
PARAMETER_LABELS = {
    "curve": "Curve",
    "hash": "Hash",
    "keyBits": "Key bits",
    "parameterSet": "Parameter set",
}


def rows(assessment: Record, finding_numbers: dict[int, int] | None = None) -> list[Record]:
    """Group all CBOM identities; link only findings present in the PDF."""
    indexed: dict[str, Record] = {}
    for source_number, use in enumerate(assessment["uses"], 1):
        number = source_number if finding_numbers is None else finding_numbers.get(source_number)
        cbom = use["cbom"]
        for algorithm in cbom["algorithms"]:
            ref = algorithm_ref(algorithm)
            parameters = (
                f"{PARAMETER_LABELS[key]}: {value}"
                for key, value in sorted(algorithm["parameters"].items())
            )
            row = indexed.setdefault(
                ref,
                {
                    "ref": ref,
                    "name": algorithm["name"],
                    "kind": "Algorithm",
                    "parameters": " · ".join(parameters),
                    "roles": set(),
                    "findings": set(),
                },
            )
            primitive, operation = algorithm["primitive"], algorithm["operation"]
            role = primitive if primitive == operation else f"{primitive} · {operation}"
            row["roles"].add(role)
            if number is not None:
                row["findings"].add(number)
        protocol = cbom["protocol"]
        if protocol not in NO_PROTOCOL:
            ref = protocol_ref(protocol)
            row = indexed.setdefault(
                ref,
                {
                    "ref": ref,
                    "name": PROTOCOL_LABELS.get(protocol, protocol),
                    "kind": "Protocol",
                    "parameters": "",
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
