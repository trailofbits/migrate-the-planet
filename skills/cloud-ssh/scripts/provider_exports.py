"""Read provider registries and Azure VM provisioning evidence from saved list responses."""

from collections import defaultdict
from pathlib import Path

from mtp_ssh import SIGN, row
from sources import Registration, read_export

AWS = "aws-ec2-key-pairs"
AZURE_KEYS = "azure-ssh-public-keys"
AZURE_VM = "azure-virtual-machines"
AZURE_SCALE = "azure-vm-scale-sets"
DO = "digitalocean-ssh-keys"
REGISTRY = "registry"
PROVISIONING = "provisioning"


def fields(source: str, data: dict, *names: str) -> tuple[tuple[str, str, str], ...]:
    """Return exact source locations and values for fields present in an export."""
    return tuple((name, f"{source}/{name}", str(data[name])) for name in names if name in data)


def context(scope: str, resource: str, resource_id: str, source_kind: str) -> dict:
    return {
        "scope": scope,
        "name": resource,
        "resourceId": resource_id,
        "sourceKind": source_kind,
    }


def aws_keys(data: dict, path: Path, scope: str) -> list[Registration]:
    result = []
    for index, item in enumerate(data["KeyPairs"]):
        source = f"{path}#/KeyPairs/{index}"
        registration = context(scope, item["KeyName"], item["KeyPairId"], REGISTRY)
        if item.get("KeyFingerprint"):
            registration["providerFingerprint"] = item["KeyFingerprint"]
        result.append(
            Registration(
                "unknown",
                item.get("PublicKey"),
                f"{source}/PublicKey",
                fields(source, item, "KeyName", "KeyPairId", "KeyType", "KeyFingerprint"),
                registration,
                aws_algorithm(item.get("KeyType")),
                registry_name=item["KeyName"],
            )
        )
    return result


def aws_algorithm(key_type: str | None) -> dict:
    """Use EC2's reported key type when the export lacks public material."""
    if key_type == "ed25519":
        return row("Ed25519", "EdDSA", SIGN, "ssh-ed25519", curve="Ed25519")
    if key_type == "rsa":
        return row("RSA", "RSA", SIGN, "ssh-rsa")
    return row("unknown", "unknown", SIGN, None)


def digitalocean_keys(data: dict, path: Path, scope: str) -> list[Registration]:
    result = []
    for index, item in enumerate(data["ssh_keys"]):
        source = f"{path}#/ssh_keys/{index}"
        result.append(
            Registration(
                "unknown",
                item["public_key"],
                f"{source}/public_key",
                fields(source, item, "name", "id"),
                context(scope, item["name"], str(item["id"]), REGISTRY),
                registry_name=item["name"],
            )
        )
    return result


def azure_keys(data: dict, path: Path, scope: str) -> list[Registration]:
    result = []
    for index, item in enumerate(data["value"]):
        source = f"{path}#/value/{index}"
        result.append(
            Registration(
                "unknown",
                item.get("properties", {}).get("publicKey"),
                f"{source}/properties/publicKey",
                fields(source, item, "name", "id"),
                context(scope, item["name"], item["id"], REGISTRY),
                registry_name=item["name"],
            )
        )
    return result


def azure_vm_keys(data: dict, path: Path, scope: str, *, scale_set: bool) -> list[Registration]:
    result = []
    for index, item in enumerate(data["value"]):
        source = f"{path}#/value/{index}"
        properties = item.get("properties", {})
        os = properties.get("virtualMachineProfile", {}) if scale_set else properties
        os_source = f"{source}/properties"
        if scale_set:
            os_source += "/virtualMachineProfile"
        os_profile = os.get("osProfile", {})
        os_source += "/osProfile"
        keys = os_profile.get("linuxConfiguration", {}).get("ssh", {}).get("publicKeys", [])
        for key_index, key in enumerate(keys):
            key_source = f"{os_source}/linuxConfiguration/ssh/publicKeys/{key_index}"
            admin = os_profile.get("adminUsername")
            owner = (
                admin
                if admin and key.get("path") == f"/home/{admin}/.ssh/authorized_keys"
                else "unknown"
            )
            evidence = fields(source, item, "name", "id") + fields(key_source, key, "path")
            if owner != "unknown":
                evidence += fields(os_source, os_profile, "adminUsername")
            registration = context(scope, item["name"], item["id"], PROVISIONING)
            registration["destination"] = key.get("path", "unknown")
            result.append(
                Registration(
                    owner,
                    key.get("keyData"),
                    f"{key_source}/keyData",
                    evidence,
                    registration,
                    registry_name="unknown",
                )
            )
    return result


def digitalocean_next_page(data: dict) -> str | None:
    return data.get("links", {}).get("pages", {}).get("next")


def read_page(export: dict) -> tuple[list[Registration], str | None, str]:
    path, kind, scope = Path(export["path"]), export["format"], export["scope"]
    data = read_export(path, kind)
    if kind == AWS:
        return aws_keys(data, path, scope), data.get("NextToken"), f"{path}#/NextToken"
    if kind == DO:
        token = digitalocean_next_page(data)
        return digitalocean_keys(data, path, scope), token, f"{path}#/links/pages/next"
    records = (
        azure_keys(data, path, scope)
        if kind == AZURE_KEYS
        else azure_vm_keys(data, path, scope, scale_set=kind == AZURE_SCALE)
    )
    return records, data.get("nextLink"), f"{path}#/nextLink"


def registrations(exports: list[dict]) -> tuple[list[Registration], list[dict]]:
    """Keep continuations scoped to a single account, subscription or team and API."""
    found = []
    previous = {}
    seen_tokens = defaultdict(set)
    for export in exports:
        stream = (export["format"], export["scope"])
        if stream in previous and previous[stream][0] is None:
            raise ValueError(
                f"{export['path']}: received another page after the final {stream[0]} page"
            )
        records, token, location = read_page(export)
        if token is not None:
            if token in seen_tokens[stream]:
                raise ValueError(f"{location}: repeated continuation")
            seen_tokens[stream].add(token)
        previous[stream] = (token, location)
        found.extend(records)
    gaps = [
        {"location": location, "reason": "Export the remaining pages for this scope."}
        for token, location in previous.values()
        if token is not None
    ]
    return found, gaps
