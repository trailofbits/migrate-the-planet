"""Offline fakes for the GitHub/GitLab REST APIs and the OpenSSH client."""

import base64
import json
from pathlib import Path
from urllib.error import URLError

import accounts
import probe
import pytest
from jsonschema import Draft202012Validator

FINDINGS_SCHEMA = Path(__file__).resolve().parents[3] / "schemas/findings.schema.json"
SERVER_KEX = [
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "curve25519-sha256",
    "ecdh-sha2-nistp256",
    "ext-info-s",
    "kex-strict-s-v00@openssh.com",
]
SERVER_HOST_KEYS = ["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "ssh-dss"]
SERVER_SIGS = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "rsa-sha2-512",
    "rsa-sha2-256",
    "sk-ssh-ed25519@openssh.com",
]


def ssh_string(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def mpint(value: int) -> bytes:
    return ssh_string(value.to_bytes(value.bit_length() // 8 + 1, "big"))


def key_line(key_type: str, *fields: bytes) -> str:
    blob = ssh_string(key_type.encode()) + b"".join(fields)
    return f"{key_type} {base64.b64encode(blob).decode()}"


def ed25519() -> str:
    return key_line("ssh-ed25519", ssh_string(bytes(range(32))))


def ecdsa(curve: str = "nistp256") -> str:
    return key_line(f"ecdsa-sha2-{curve}", ssh_string(curve.encode()), ssh_string(b"\x04" * 65))


def rsa(bits: int) -> str:
    return key_line("ssh-rsa", mpint(65537), mpint((1 << (bits - 1)) | 1))


def assert_valid(findings: dict) -> None:
    schema = json.loads(FINDINGS_SCHEMA.read_text())
    Draft202012Validator(schema).validate(findings)


@pytest.fixture
def http(monkeypatch):
    """Map URL prefixes (without query) to JSON pages; a value may be an exception."""
    routes: dict[str, list] = {}

    def fetch(url, headers):
        base, _, query = url.partition("?")
        if base not in routes:
            raise URLError(f"HTTP Error 404: {base}")
        page = int(query.rsplit("page=", 1)[1]) if "page=" in query else 1
        listing = routes[base]
        value = listing[page - 1] if isinstance(listing, list) else listing
        if isinstance(value, Exception):
            raise value
        more = isinstance(listing, list) and page < len(listing)
        return value, '<next>; rel="next"' if more else ""

    monkeypatch.setattr(accounts, "fetch", fetch)
    routes[probe.GITHUB_META] = {"ssh_keys": [ed25519(), ecdsa(), rsa(3072)]}
    return routes


def handshake_log(host: str, port: str, kex: str, host_signature: str) -> str:
    key_type = "ssh-rsa" if host_signature.startswith("rsa-") else host_signature
    return "\n".join(
        [
            f"debug1: Connecting to {host} [192.0.2.1] port {port}.",
            "debug1: Connection established.",
            "debug2: local client KEXINIT proposal",
            f"debug2: KEX algorithms: {kex}",
            "debug2: peer server KEXINIT proposal",
            f"debug2: KEX algorithms: {','.join(SERVER_KEX)}",
            f"debug2: host key algorithms: {','.join(SERVER_HOST_KEYS)}",
            f"debug1: kex: algorithm: {kex}",
            f"debug1: kex: host key algorithm: {host_signature}",
            f"debug1: Server host key: {key_type} SHA256:fp-{host_signature}",
            "debug1: SSH2_MSG_NEWKEYS received",
            f"debug1: kex_input_ext_info: server-sig-algs=<{','.join(SERVER_SIGS)}>",
            "",
        ]
    )


@pytest.fixture
def ssh(monkeypatch):
    """Fake `ssh`: -G prints `config`, -V the version, otherwise a handshake log."""
    state = {"config": {}, "version": "OpenSSH_9.6p1, LibreSSL 3.3.6", "commands": []}

    def run(command):
        state["commands"].append(command)
        if command[1] == "-V":
            return 0, "", state["version"]
        if command[1] == "-Q":
            return 0, "\n".join(state.get("testable", SERVER_HOST_KEYS[:3])), ""
        if "-G" in command:
            return 0, state["config"][command[-1]], ""
        options = dict(arg.split("=", 1) for arg in command if "=" in arg)
        host = command[-1].removeprefix("git@")
        client_kex = options.get("KexAlgorithms", "curve25519-sha256").split(",")
        kex = next((name for name in client_kex if name in SERVER_KEX), None)
        if kex is None:
            return 255, "", "Unable to negotiate with 192.0.2.1 port 22: no matching key exchange"
        port = command[command.index("-p") + 1]
        signature = options.get("HostKeyAlgorithms", "ssh-ed25519")
        if signature == state.get("failed"):
            return 255, "", "Host key verification failed."
        return 0, "", handshake_log(host, port, kex, signature)

    monkeypatch.setattr(probe, "run", run)
    return state
