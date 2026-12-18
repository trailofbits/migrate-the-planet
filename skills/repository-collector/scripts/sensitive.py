"""Keep secrets out of everything the collector reads, the model sees and the report cites.

Files that hold secret material are skipped by name. Every other file is screened line by line:
private-key blocks, credentials with a known format (AKIA..., ghp_..., ...) and secret-looking
literal values of secret-named settings are replaced with [redacted]. Placeholders
(YOUR_TOKEN, {{ var }}, ${VAR}), paths, references and code are kept: they are evidence.
"""

import fnmatch
import re
from pathlib import PurePosixPath

REDACTED = "[redacted]"

# Secret material by file name. Public halves (id_rsa.pub, *.crt) are not listed.
SECRET_FILES = (
    "*.pem", "*.key", "*.p12", "*.pfx", "*.p8", "*.jks", "*.keystore", "*.kdbx",
    ".env", ".env.*", "*.env",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk",
    ".netrc", ".npmrc", ".pypirc", ".git-credentials", "credentials",
    "ipsec.secrets", "*.tfvars", "*.tfstate", "*.tfstate.backup",
)  # fmt: skip

BEGIN_KEY = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----")
END_KEY = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----")
SECRET_NAME = (
    r"[\w.-]*(?:password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key"
    r"|private[_-]?key|psk)[\w.-]*"
)
# name = value, name: value, "name": "value", NAME=value (shell, .ini, YAML, JSON, HCL)
ASSIGNMENT = re.compile(
    rf"""(?P<name>["']?{SECRET_NAME}["']?\s*[:=]\s*)(?P<value>"[^"]*"|'[^']*'|[^\s,;#}}]+)""",
    re.IGNORECASE,
)
PSK = re.compile(r"""(?P<name>\bPSK\s+)(?P<value>"[^"]*"|'[^']*'|\S+)""")
# Credentials with a recognizable format are redacted wherever they appear.
TOKENS = re.compile(
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bghp_[A-Za-z0-9]{36}\b|\bgithub_pat_\w{40,}"
    r"|\bglpat-[\w-]{20,}|\bxox[abposr]-[\w-]{10,}|\bsk-[A-Za-z0-9_-]{20,}"
)
# Placeholders, references and code rather than secrets.
NOT_SECRET = re.compile(
    r"^(?:your|my|example|changeme|change_me|placeholder|replace|dummy|redacted|xxx|todo)"
    r"|\.\.\.|[\s/\\()\[\]{}<>$%@*]|^~|^\.|^https?:|^[>|!&]",
    re.IGNORECASE,
)


def is_secret_file(path: str) -> bool:
    name = PurePosixPath(path).name
    return any(fnmatch.fnmatch(name, pattern) for pattern in SECRET_FILES)


def literal(value: str) -> bool:
    """A value that looks like a secret, not a placeholder, reference, path or code."""
    inner = value.strip("\"'")
    if len(inner) < 8 or NOT_SECRET.search(inner):
        return False
    # An unquoted word of letters, "_" and "." is an identifier (PRIVATE_KEY, args.token).
    if inner == value and re.fullmatch(r"[A-Za-z_][\w.]*", inner) and not re.search(r"\d", inner):
        return False
    classes = sum(bool(re.search(c, inner)) for c in ("[a-z]", "[A-Z]", "[0-9]", r"[^A-Za-z0-9]"))
    return classes >= 2 or len(inner) >= 20


def redact_line(line: str) -> tuple[str, int]:
    count = 0

    def replace(match: re.Match) -> str:
        nonlocal count
        if not literal(match["value"]):
            return match[0]
        count += 1
        quote = match["value"][0] if match["value"][0] in "\"'" else ""
        return f"{match['name']}{quote}{REDACTED}{quote}"

    line = ASSIGNMENT.sub(replace, line)
    line = PSK.sub(replace, line)
    line, tokens = TOKENS.subn(REDACTED, line)
    return line, count + tokens


def screen(lines: list[str]) -> tuple[list[str], int]:
    """Return the lines with private-key blocks and secret literals redacted, and the count."""
    out, count, in_key = [], 0, False
    for line in lines:
        if in_key or BEGIN_KEY.search(line):
            in_key = not END_KEY.search(line)
            if not out or out[-1] != REDACTED:
                count += 1
            out.append(REDACTED)
            continue
        line, found = redact_line(line)
        count += found
        out.append(line)
    return out, count
