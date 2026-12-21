"""Map SSH key types, key exchanges and host signatures to findings algorithm rows."""

import base64
import re

LENGTH_SIZE = 4
MLDSA44_ED25519 = "ssh-mldsa44-ed25519"
# draft-ietf-sshm-composite-sigs-01, section 4.1.1.1. Both keys occupy one SSH string.
MLDSA44_ED25519_BYTES = 1312 + 32
CURVES = {"nistp256": "secp256r1", "nistp384": "secp384r1", "nistp521": "secp521r1"}
CURVE_LABELS = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}
FFDH_BITS = {"1": 1024, "14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192}
SIGNATURE_HASHES = {"rsa-sha2-256": "SHA-256", "rsa-sha2-512": "SHA-512", "ssh-rsa": "SHA-1"}
ALIASES = {
    "curve25519-sha256@libssh.org": "curve25519-sha256",
    "sntrup761x25519-sha512@openssh.com": "sntrup761x25519-sha512",
}
PSEUDO_KEX = ("ext-info-", "kex-strict-")
TYPE_NAME = re.compile(rb"[A-Za-z0-9][A-Za-z0-9_.+-]*(?:@[A-Za-z0-9.-]+)?")
SIGN = ("signature", "sign")
AGREE = ("key-agreement", "configure")


def row(
    name: str,
    family: str,
    purpose: tuple[str, str],
    identifier: str | None,
    **parameters: str | int,
) -> dict:
    """An algorithm row; `identifier` is SSH's own name (ssh-ed25519, curve25519-sha256)."""
    primitive, operation = purpose
    return {
        "name": name,
        "identifier": identifier,
        "family": family,
        "primitive": primitive,
        "operation": operation,
        "parameters": parameters,
        "condition": None,
    }


def read_string(blob: bytes, offset: int) -> tuple[bytes, int]:
    start = offset + LENGTH_SIZE
    end = start + int.from_bytes(blob[offset:start], "big")
    if start > len(blob) or end > len(blob):
        raise ValueError("truncated SSH key blob")
    return blob[start:end], end


def integer_bits(blob: bytes, offset: int) -> int:
    value, _ = read_string(blob, offset)
    bits = int.from_bytes(value, "big", signed=True).bit_length()
    if bits == 0:
        raise ValueError("invalid SSH key integer")
    return bits


def decode(line: str) -> tuple[str, bytes]:
    """Return the encoded key type and blob of `type base64 [comment]` or a bare blob."""
    fields = line.split()
    encoded = fields[1] if len(fields) >= 2 else fields[0] if fields else ""
    try:
        blob = base64.b64decode(encoded + "=" * (-len(encoded) % 4), validate=True)
        key_type, _ = read_string(blob, 0)
    except ValueError as error:
        raise ValueError("invalid SSH public key encoding") from error
    if not TYPE_NAME.fullmatch(key_type):
        raise ValueError("invalid SSH public key type")
    name = key_type.decode("ascii")
    if len(fields) >= 2 and fields[0] != name:
        raise ValueError(f"declared key type {fields[0]} differs from encoded type {name}")
    return name, blob


def key_bits(key_type: str, blob: bytes) -> int:
    """Modulus bits for ssh-rsa (after e) or prime bits for ssh-dss (p)."""
    _, offset = read_string(blob, 0)
    if key_type == "ssh-rsa":
        _, offset = read_string(blob, offset)
    return integer_bits(blob, offset)


def public_key(line: str) -> tuple[dict, str]:
    """Return the algorithm row and display label for an SSH public key line."""
    return key_algorithm(*decode(line))


def key_algorithm(key_type: str, blob: bytes) -> tuple[dict, str]:
    """Describe a decoded SSH public key."""
    if key_type == MLDSA44_ED25519:
        material, end = read_string(blob, LENGTH_SIZE + len(key_type))
        if len(material) != MLDSA44_ED25519_BYTES or end != len(blob):
            raise ValueError(f"invalid {key_type} public key payload")
        return host_signature(key_type, None), "ML-DSA-44 + Ed25519"
    base = key_type.removeprefix("sk-").removesuffix("@openssh.com")
    security = " security-key" if key_type.startswith("sk-") else ""
    if base == "ssh-ed25519":
        material, end = read_string(blob, LENGTH_SIZE + len(key_type))
        if len(material) != 32 or (key_type == base and end != len(blob)):
            raise ValueError("invalid Ed25519 public key payload")
        return row("Ed25519", "EdDSA", SIGN, key_type, curve="Ed25519"), "Ed25519" + security
    if base.startswith("ecdsa-sha2-") and base[11:] in CURVES:
        curve = CURVES[base[11:]]
        return row(f"ECDSA {curve}", "ECDSA", SIGN, key_type, curve=curve), CURVE_LABELS[
            curve
        ] + security
    if key_type in ("ssh-rsa", "ssh-dss"):
        family = "RSA" if key_type == "ssh-rsa" else "DSA"
        bits = key_bits(key_type, blob)
        return row(f"{family}-{bits}", family, SIGN, key_type, keyBits=bits), family
    return row(key_type, "unknown", SIGN, key_type), key_type


def kex(name: str) -> dict:
    """Return the algorithm row for an SSH key exchange method name."""
    name = ALIASES.get(name, name)
    if name == "curve25519-sha256":
        return row("curve25519-sha256", "ECDH", AGREE, name, curve="X25519")
    if name.startswith("ecdh-sha2-") and name[10:] in CURVES:
        return row(name, "ECDH", AGREE, name, curve=CURVES[name[10:]])
    if match := re.fullmatch(r"mlkem(512|768|1024)\w*-sha\d+", name):
        return row(name, "ML-KEM", AGREE, name, parameterSet=f"ML-KEM-{match[1]}")
    if match := re.fullmatch(r"diffie-hellman-group(\d+)-sha\d+", name):
        if match[1] in FFDH_BITS:
            return row(name, "FFDH", AGREE, name, keyBits=FFDH_BITS[match[1]])
    if name.startswith("diffie-hellman-group"):
        return row(name, "FFDH", AGREE, name)
    return row(name, "unknown", AGREE, name)


def offered_kex(names: list[str]) -> list[str]:
    """Drop the extension pseudo-algorithms that SSH lists among key exchanges."""
    return [name for name in names if not name.startswith(PSEUDO_KEX)]


def host_signature(name: str, rsa_bits: int | None) -> dict:
    """Return the algorithm row for a host key signature algorithm."""
    if name == MLDSA44_ED25519:
        return row(name, "Composite-ML-DSA", SIGN, name, parameterSet="ML-DSA-44", curve="Ed25519")
    if name == "ssh-ed25519":
        return row("Ed25519", "EdDSA", SIGN, name, curve="Ed25519")
    if name.startswith("ecdsa-sha2-") and name[11:] in CURVES:
        curve = CURVES[name[11:]]
        return row(f"ECDSA {curve}", "ECDSA", SIGN, name, curve=curve)
    if name in SIGNATURE_HASHES:
        hashed = SIGNATURE_HASHES[name]
        if rsa_bits:
            return row(f"RSA-{rsa_bits}", "RSASSA-PKCS1", SIGN, name, hash=hashed, keyBits=rsa_bits)
        return row("RSA", "RSASSA-PKCS1", SIGN, name, hash=hashed)
    return row(name, "unknown", SIGN, name)


def host_key_type(signature: str) -> str:
    """Key type that produces a host signature algorithm."""
    return "ssh-rsa" if signature in SIGNATURE_HASHES else signature
