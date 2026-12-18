"""Probe github.com and gitlab.com over SSH and read local OpenSSH client settings."""

import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import accounts
from mtp_ssh import host_key_type

TIMEOUT = 10
GITHUB_META = f"{accounts.GITHUB_API}/meta"
GITLAB_HOST_KEYS = "https://docs.gitlab.com/user/gitlab_com/#ssh-known_hosts-entries"
# Endpoints that serve the service's published host keys, keyed by (hostname, port).
PINNED_ENDPOINTS = {
    ("github.com", "22"): "github.com",
    ("ssh.github.com", "443"): "github.com",
    ("gitlab.com", "22"): "gitlab.com",
    ("altssh.gitlab.com", "443"): "gitlab.com",
}


@dataclass(frozen=True)
class Handshake:
    address: str | None
    kex_offers: list[str] | None
    host_key_offers: list[str] | None
    user_signatures: list[str] | None
    kex: str | None
    host_signature: str | None
    fingerprint: str | None
    completed: bool
    error: str


@dataclass
class Endpoint:
    host: str
    pinned_source: str
    pinned_keys: list[str]
    default: Handshake
    signatures: list[tuple[str, str]] = field(default_factory=list)
    gaps: list[dict] = field(default_factory=list)
    session: Handshake | None = None
    hostname: str = ""
    port: str = "22"

    @property
    def name(self) -> str:
        return f"{self.hostname or self.host}:{self.port}"


@dataclass(frozen=True)
class ClientConfig:
    host: str
    command: str
    kex: list[str]
    hostname: str
    port: str
    version: str


def run(command: list[str]) -> tuple[int, str, str]:
    """Run a command and return its exit code, stdout and stderr."""
    try:
        result = subprocess.run(
            command,
            env={**os.environ, "LC_ALL": "C"},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=TIMEOUT + 2,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        stderr = error.stderr.decode(errors="replace") if error.stderr else ""
        return 124, "", stderr + "\nSSH timed out"
    return result.returncode, result.stdout, result.stderr


def debug_value(log: str, pattern: str) -> str | None:
    match = re.search(r"^debug[1-3]: " + pattern, log, flags=re.MULTILINE)
    return match[1] if match else None


def names(value: str | None) -> list[str] | None:
    return None if value is None else [name for name in value.split(",") if name]


def handshake(log: str, returncode: int) -> Handshake:
    """Read the facts of one `ssh -vvv` connection attempt from its debug log."""
    before, connected, _ = log.partition("debug1: Connection established.\n")
    attempts = re.findall(r"^debug1: Connecting to .+ \[([^\]]+)\] port \d+\.$", before, re.M)
    _, marker, proposal = log.partition("debug2: peer server KEXINIT proposal\n")
    proposal = proposal.split("\ndebug1: kex: ", 1)[0] if marker else ""
    completed = "debug1: SSH2_MSG_NEWKEYS received" in log
    diagnostics = [line for line in log.splitlines() if line and not line.startswith("debug")]
    return Handshake(
        address=attempts[-1] if connected and attempts else None,
        kex_offers=names(debug_value(proposal, r"KEX algorithms: (.*)$")),
        host_key_offers=names(debug_value(proposal, r"host key algorithms: (.*)$")),
        user_signatures=names(debug_value(log, r".*server-sig-algs=<([^>]*)>")),
        kex=debug_value(log, r"kex: algorithm: (.+)$"),
        host_signature=debug_value(log, r"kex: host key algorithm: (.+)$"),
        fingerprint=debug_value(log, r"Server host key: \S+ (SHA256:\S+)$"),
        completed=completed,
        error="" if completed else "; ".join(diagnostics) or f"ssh exited {returncode}",
    )


def connect(known_hosts: Path, host: str, port: str = "22", **overrides: str) -> Handshake:
    options = {
        "BatchMode": "yes",
        "PreferredAuthentications": "none",
        "IdentityAgent": "none",
        "IdentityFile": "none",
        "StrictHostKeyChecking": "yes",
        "UserKnownHostsFile": f'"{known_hosts}"',
        "GlobalKnownHostsFile": "/dev/null",
        "UpdateHostKeys": "no",
        "HostKeyAlias": host,
        "ConnectTimeout": str(TIMEOUT),
        **overrides,
    }
    command = ["ssh", "-F", "/dev/null", "-vvvNT", "-p", port]
    for name, value in options.items():
        command += ["-o", f"{name}={value}"]
    returncode, _, stderr = run([*command, f"git@{host}"])
    return handshake(stderr, returncode)


def pinned_keys(host: str) -> tuple[str, list[str]]:
    """Return the source and `type base64` lines of the service's published host keys."""
    if host == "github.com":
        meta, _ = accounts.fetch(GITHUB_META, accounts.github_headers(""))
        keys = meta["ssh_keys"]
        source = GITHUB_META
    else:
        lines = Path(__file__).with_name("gitlab_known_hosts").read_text().splitlines()
        keys = [line.removeprefix(f"{host} ") for line in lines if line]
        source = GITLAB_HOST_KEYS
    if not keys or not all(re.fullmatch(r"[\w.@+-]+ [A-Za-z0-9+/]+={0,2}", k) for k in keys):
        raise ValueError(f"No usable published host keys for {host}")
    return source, keys


def testable_host_keys() -> set[str]:
    _, stdout, _ = run(["ssh", "-Q", "HostKeyAlgorithms"])
    return set(stdout.split())


def confirm_host_keys(endpoint: Endpoint, known_hosts: Path) -> None:
    """Confirm each offered host-key algorithm with its own pinned connection."""
    default = endpoint.default
    endpoint.signatures.append((default.host_signature, default.fingerprint))
    pinned = {key.split()[0] for key in endpoint.pinned_keys}
    testable = testable_host_keys()
    for algorithm in dict.fromkeys(default.host_key_offers or []):
        if algorithm == default.host_signature:
            continue
        reason = None
        if host_key_type(algorithm) not in pinned:
            reason = "no published host key for this offer"
        elif algorithm not in testable:
            reason = "the local OpenSSH client cannot test this offer"
        else:
            result = connect(
                known_hosts,
                endpoint.host,
                endpoint.port,
                HostName=default.address,
                HostKeyAlgorithms=algorithm,
            )
            if result.completed and result.host_signature == algorithm:
                endpoint.signatures.append((algorithm, result.fingerprint))
                continue
            reason = result.error or "the handshake did not use this offer"
        endpoint.gaps.append(
            {"location": endpoint.name, "reason": f"Host key {algorithm} not confirmed: {reason}."}
        )


def probe(
    host: str,
    *,
    hostname: str | None = None,
    port: str = "22",
    host_keys: bool = False,
    client_kex: list[str] | None = None,
) -> Endpoint:
    """Connect without authenticating, verifying the server against `host`'s published keys."""
    source, keys = pinned_keys(host)
    endpoint_name = f"{hostname or host}:{port}"
    with tempfile.TemporaryDirectory(prefix="github-ssh-") as temporary:
        known_hosts = Path(temporary) / "known_hosts"
        known_hosts.write_text("".join(f"{host} {key}\n" for key in keys), encoding="ascii")
        default = connect(known_hosts, host, port, HostName=hostname or host)
        if not default.completed or not default.address or not default.kex_offers:
            raise ValueError(f"SSH handshake with {endpoint_name} failed: {default.error}")
        endpoint = Endpoint(host, source, keys, default, hostname=hostname or host, port=port)
        if host_keys:
            confirm_host_keys(endpoint, known_hosts)
        if client_kex:
            endpoint.session = connect(
                known_hosts,
                host,
                port,
                HostName=default.address,
                KexAlgorithms=",".join(client_kex),
            )
    return endpoint


def openssh_version() -> str:
    _, stdout, stderr = run(["ssh", "-V"])
    match = re.search(r"OpenSSH_(\d+\.\d+)", stderr + stdout)
    return match[1] if match else "unknown"


def client_config(host: str, path: str | None) -> ClientConfig:
    """Read the effective client settings for one host with `ssh -G`."""
    command = ["ssh", *(["-F", str(Path(path) / "config")] if path else []), "-G", host]
    returncode, stdout, stderr = run(command)
    if returncode:
        raise ValueError(f"{' '.join(command)} failed: {stderr.strip()}")
    settings = dict(line.split(" ", 1) for line in stdout.splitlines() if " " in line)
    return ClientConfig(
        host=host,
        command=" ".join(command),
        kex=settings["kexalgorithms"].split(","),
        hostname=settings["hostname"],
        port=settings["port"],
        version=openssh_version(),
    )
