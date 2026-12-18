#!/usr/bin/env python3
"""Collect SSH key, key exchange and host key uses for one target and write findings.json."""

import argparse
import json
import sys
from pathlib import Path

import accounts
import probe
import progress
import uses
from jsonschema import Draft202012Validator, ValidationError

SKILL = Path(__file__).resolve().parents[1]
FINDINGS_SCHEMA = Path(__file__).resolve().parents[3] / "schemas/findings.schema.json"
TARGET_SCHEMA = SKILL / "schemas/targets.json"
SERVICE_HOSTS = {"github": "github.com", "gitlab": "gitlab.com"}
SUBJECTS = {
    "github-user": ("GitHub user", "username"),
    "github-organization": ("GitHub organization", "organization"),
    "gitlab-user": ("GitLab user", "username"),
    "gitlab-group": ("GitLab group", "group"),
    "gitlab-project": ("GitLab project", "project"),
    "github-endpoint": ("SSH endpoint", "endpoint"),
    "gitlab-endpoint": ("SSH endpoint", "endpoint"),
}


def subject(target: dict) -> str:
    if target["kind"] == "ssh-client":
        return f"SSH client for {', '.join(target['hosts'])}"
    label, field = SUBJECTS[target["kind"]]
    return f"{label} {target[field]}"


def validate(document: dict, schema_path: Path) -> None:
    schema = json.loads(schema_path.read_text())
    Draft202012Validator(schema).validate(document)


def account_interop(host: str, ids: uses.Ids, gaps: list[dict]) -> dict | None:
    try:
        record = uses.interop_record(probe.probe(host), ids)
    except (OSError, ValueError, KeyError) as error:
        gaps.append({"location": f"{host}:22", "reason": f"The SSH probe failed: {error}."})
        return None
    if record is None:
        reason = "The endpoint did not advertise user signature algorithms."
        gaps.append({"location": f"{host}:22", "reason": reason})
    return record


def account_findings(target: dict, ids: uses.Ids) -> tuple[str, list | None, list, list]:
    provider = target["kind"].split("-")[0]
    progress.step(f"Listing registered SSH keys on {SERVICE_HOSTS[provider]}")
    listing = accounts.github(target) if provider == "github" else accounts.gitlab(target)
    progress.step(f"Found {len(listing.registrations)} key registrations")
    gaps = list(listing.gaps)
    interop = None
    if any(r.role == "auth" for r in listing.registrations):
        progress.step(f"Checking which key types `{SERVICE_HOSTS[provider]}:22` accepts")
        interop = account_interop(SERVICE_HOSTS[provider], ids, gaps)
    found, key_gaps = uses.AccountUses(target["id"], listing, ids, interop).build()
    name = listing.owner or target["username"]
    return name, listing.members, found, gaps + key_gaps


def endpoint_findings(target: dict, ids: uses.Ids) -> tuple[str, None, list, list]:
    host = target["endpoint"].removesuffix(":22")
    progress.step(f"Probing `{target['endpoint']}` for its key exchange and host keys")
    endpoint = probe.probe(host, host_keys=True)
    return target["endpoint"], None, uses.endpoint_uses(target["id"], endpoint, ids), endpoint.gaps


def client_endpoint(config: probe.ClientConfig, gaps: list[dict]) -> probe.Endpoint | None:
    service_host = probe.PINNED_ENDPOINTS.get((config.hostname, config.port))
    if service_host is None:
        reason = (
            f"{config.host} resolves to {config.hostname}:{config.port}, which has no "
            "published host keys; the negotiated key exchange was not observed."
        )
        gaps.append({"location": config.host, "reason": reason})
        return None
    try:
        endpoint = probe.probe(
            service_host, hostname=config.hostname, port=config.port, client_kex=config.kex
        )
    except (OSError, ValueError, KeyError) as error:
        gaps.append({"location": config.host, "reason": f"The SSH probe failed: {error}."})
        return None
    if endpoint.session is None or not endpoint.session.completed:
        error = endpoint.session.error if endpoint.session else "no client key exchange list"
        reason = f"The handshake with the client key exchange list failed: {error}."
        gaps.append({"location": config.host, "reason": reason})
    return endpoint


def client_findings(target: dict, ids: uses.Ids) -> tuple[str, None, list, list]:
    gaps: list[dict] = []
    found = []
    for host in target["hosts"]:
        config = probe.client_config(host, target.get("path"))
        progress.step(f"Testing the client's key exchange list against `{host}`")
        found.append(uses.client_use(target["id"], config, client_endpoint(config, gaps), ids))
    directory = target.get("path", "~/.ssh").rstrip("/")
    return f"{directory}/config ({', '.join(target['hosts'])})", None, found, gaps


def collect(target: dict) -> dict:
    validate(target, TARGET_SCHEMA)
    progress.stage(f"Collect {subject(target)}", target=target["id"])
    ids = uses.Ids()
    kind = target["kind"]
    if kind == "ssh-client":
        name, members, found, gaps = client_findings(target, ids)
    elif kind.endswith("-endpoint"):
        name, members, found, gaps = endpoint_findings(target, ids)
    else:
        name, members, found, gaps = account_findings(target, ids)
    findings = {
        "schema": "mtp-findings/1",
        "collector": "github-ssh",
        "target": {
            "id": target["id"],
            "kind": kind,
            "name": name,
            "revision": None,
            "members": members,
        },
        "uses": found,
        "gaps": gaps,
    }
    validate(findings, FINDINGS_SCHEMA)
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, required=True, help="target JSON object")
    parser.add_argument("--out", type=Path, required=True, help="findings.json to write")
    args = parser.parse_args(argv)
    try:
        findings = collect(json.loads(args.target.read_text()))
    except (OSError, ValueError, KeyError, ValidationError) as error:
        progress.error(f"github-ssh: {error}")
        return 1
    args.out.write_text(json.dumps(findings, indent=2) + "\n")
    found, gaps = len(findings["uses"]), len(findings["gaps"])
    progress.done(f"{found} uses and {gaps} gaps in `{args.out}`")
    return 0


if __name__ == "__main__":
    sys.exit(main())
