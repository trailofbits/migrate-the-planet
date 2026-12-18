"""Read cloud SSH public-key evidence and write collector findings."""

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

import digitalocean_live
import live_capture
import mtp_ssh
import progress
import provider_exports
from sources import SKILL, Registration, pointer_token, read, read_export, validate

TARGET_SCHEMA = SKILL / "schemas/targets.json"
FINDINGS_SCHEMA = SKILL.parents[1] / "schemas/findings.schema.json"
PROFILE = live_capture.PROFILE
DIRECTORY = "gcp-ssh-directory"
SERVICES = {
    PROFILE: ("GCP", "Google Cloud OS Login"),
    DIRECTORY: ("GCP", "Google Cloud OS Login"),
    "aws-ssh-inventory": ("AWS", "Amazon EC2"),
    "azure-ssh-inventory": ("Azure", "Azure Virtual Machines"),
    "digitalocean-ssh-inventory": ("DigitalOcean", "DigitalOcean Droplets"),
}


def gcp_registration(owner: str, data: dict, source: str, *, registry_name: str) -> Registration:
    evidence = ()
    if "expirationTimeUsec" in data:
        evidence = (
            ("expiration", f"{source}/expirationTimeUsec", str(data["expirationTimeUsec"])),
        )
    if registry_name != "unknown":
        evidence += (("registry-name", f"{source}/name", registry_name),)
    return Registration(owner, data["key"], f"{source}/key", evidence, registry_name=registry_name)


def profile_registrations(path: Path) -> list[Registration]:
    data = read_export(path, PROFILE)
    return [
        gcp_registration(
            data["name"],
            row,
            f"{path}#/sshPublicKeys/{pointer_token(handle)}",
            registry_name=row.get("name", "unknown"),
        )
        for handle, row in data.get("sshPublicKeys", {}).items()
    ]


def directory_registrations(
    paths: list[Path],
) -> tuple[list[Registration], list[str], list[dict]]:
    registrations = []
    members = set()
    page_tokens = set()
    token = None
    for page, path in enumerate(paths):
        data = read_export(path, "gcp-ssh-directory")
        token = data.get("nextPageToken")
        if token is None and page < len(paths) - 1:
            raise ValueError(f"{path}: a final Directory page must be the last export")
        if token in page_tokens:
            raise ValueError(f"{path}: repeated Directory nextPageToken")
        if token is not None:
            page_tokens.add(token)
        for user_index, user in enumerate(data.get("users", [])):
            owner = user["primaryEmail"]
            members.add(owner)
            registrations.extend(
                gcp_registration(
                    owner,
                    row,
                    f"{path}#/users/{user_index}/sshPublicKeys/{key_index}",
                    registry_name="unknown",
                )
                for key_index, row in enumerate(user.get("sshPublicKeys", []))
            )
    gaps = []
    if token is not None:
        gaps.append(
            {
                "location": f"{paths[-1]}#/nextPageToken",
                "reason": "Export the remaining Directory pages.",
            }
        )
    return registrations, sorted(members, key=lambda name: (name.casefold(), name)), gaps


def fingerprint(blob: bytes) -> str:
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return f"SHA256:{digest}"


def identify(registration: Registration) -> tuple[dict, str, str]:
    if registration.key is not None:
        key_type, blob = mtp_ssh.decode(registration.key)
        algorithm, label = mtp_ssh.key_algorithm(key_type, blob)
        return algorithm, label, fingerprint(blob)
    if registration.algorithm is not None:
        return registration.algorithm, registration.algorithm["name"], "unknown"
    raise ValueError("The export contains no public key material for this entry.")


def finding(use_id: str, kind: str, registration: Registration, details: tuple) -> dict:
    algorithm, label, digest = details
    excerpts = list(registration.evidence)
    if registration.key is not None:
        excerpts.insert(0, ("public", registration.key_location, registration.key))
    evidence = [
        {"id": f"{use_id}-{name}", "location": location, "line": None, "excerpt": excerpt}
        for name, location, excerpt in excerpts
    ]
    provider, service = SERVICES[kind]
    description = "The export records an SSH public key for OS Login authentication."
    if registration.context:
        source = registration.context["sourceKind"]
        description = {
            "registry": "The provider registry lists this key for SSH authentication.",
            "provisioning": "The Azure provisioning model specifies this SSH authentication key.",
        }[source]
    title = f"{provider} {label} SSH authentication key"
    if kind == "aws-ssh-inventory":
        title = f"AWS {label} EC2 key pair"
        description = "The export records an EC2 key pair available for instance provisioning."
    if digest != "unknown":
        description += f" Its fingerprint is `{digest}`."
    use = {
        "id": use_id,
        "title": title,
        "description": description,
        "keyRegistryName": registration.registry_name,
        "keyFingerprint": digest,
        "assetType": "related-crypto-material",
        "protocol": "ssh",
        "choice": "configuration",
        "algorithms": [algorithm],
        "systems": [
            {
                "kind": "service",
                "name": service,
                "feature": "ssh-authentication",
                "version": None,
                "supports": None,
            }
        ],
        "location": {"kind": "user", "values": [registration.owner]},
        "evidence": evidence,
    }
    if registration.context:
        use["keyRegistration"] = registration.context
    return use


def registration_identity(registration: Registration, digest: str) -> tuple:
    if context := registration.context:
        return (
            context["scope"],
            context["sourceKind"],
            context["resourceId"],
            context.get("destination"),
            registration.owner,
            digest,
        )
    return (registration.owner.casefold(), digest)


def key_findings(target: dict, registrations: list[Registration], gaps: list[dict]) -> list[dict]:
    uses = []
    seen = set()
    for registration in registrations:
        try:
            details = identify(registration)
        except ValueError:
            reason = (
                "The export contains no public key material for this entry."
                if registration.key is None
                else "The SSH public key could not be parsed."
            )
            gaps.append(
                {
                    "location": registration.key_location,
                    "reason": reason,
                }
            )
            continue
        identity = registration_identity(registration, details[2])
        if identity not in seen:
            seen.add(identity)
            use_id = f"{target['id']}-ssh-key-{len(uses) + 1}"
            uses.append(finding(use_id, target["kind"], registration, details))
    return uses


def collect(target: dict) -> dict:
    target_schema = read(TARGET_SCHEMA)
    validate(target, target_schema, "Cloud SSH target")
    if "capture" in target:
        target = live_capture.capture(target, target_schema)
    progress.stage(f"Read SSH key exports for {target['name']}", target=target["id"])
    kind, exports = target["kind"], target["exports"]
    members = None
    if kind == PROFILE:
        registrations, gaps = profile_registrations(Path(exports[0])), []
    elif kind == DIRECTORY:
        registrations, members, gaps = directory_registrations([Path(path) for path in exports])
    else:
        registrations, gaps = provider_exports.registrations(exports)
    uses = key_findings(target, registrations, gaps)
    name = target["name"]
    if gaps:
        name += " (incomplete SSH key evidence)"
    elif not uses:
        name += " (no SSH keys in export)"
    findings = {
        "schema": "mtp-findings/1",
        "collector": "gcp-ssh" if kind in (PROFILE, DIRECTORY) else "cloud-ssh",
        "target": {
            "id": target["id"],
            "kind": kind,
            "name": name,
            "revision": None,
            "members": members,
        },
        "uses": uses,
        "gaps": gaps,
    }
    validate(findings, read(FINDINGS_SCHEMA), "Cloud SSH findings")
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, type=Path, help="target JSON object")
    parser.add_argument("--out", required=True, type=Path, help="findings.json to write")
    args = parser.parse_args(argv)
    try:
        findings = collect(read(args.target))
        args.out.write_text(json.dumps(findings, indent=2) + "\n", encoding="utf-8")
    except digitalocean_live.CredentialsError as error:
        progress.error(f"cloud-ssh: {error}")
        return 3
    except (OSError, ValueError) as error:
        progress.error(f"cloud-ssh: {error}")
        return 1
    progress.done(f"{len(findings['uses'])} uses and {len(findings['gaps'])} gaps in `{args.out}`")
    return 0


if __name__ == "__main__":
    sys.exit(main())
