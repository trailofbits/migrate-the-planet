import mtp_ssh as algorithms
import pytest
from conftest import ecdsa, ed25519, key_line, rsa, ssh_string


@pytest.mark.parametrize("bits", [1024, 2048, 3072, 4096])
def test_rsa_key_bits_come_from_the_modulus(bits):
    row, label = algorithms.public_key(rsa(bits))
    assert row == {
        "name": f"RSA-{bits}",
        "identifier": "ssh-rsa",
        "family": "RSA",
        "primitive": "signature",
        "operation": "sign",
        "parameters": {"keyBits": bits},
        "condition": None,
    }
    assert label == "RSA"


def test_curves_and_ed25519():
    assert algorithms.public_key(ed25519())[0]["parameters"] == {"curve": "Ed25519"}
    for curve, name, label in [
        ("nistp256", "secp256r1", "P-256"),
        ("nistp384", "secp384r1", "P-384"),
        ("nistp521", "secp521r1", "P-521"),
    ]:
        row, shown = algorithms.public_key(ecdsa(curve))
        assert (row["name"], row["family"], row["parameters"], shown) == (
            f"ECDSA {name}",
            "ECDSA",
            {"curve": name},
            label,
        )


def test_security_keys_map_to_their_underlying_family():
    application = ssh_string(b"ssh:")
    sk_ed = key_line("sk-ssh-ed25519@openssh.com", ssh_string(bytes(32)), application)
    sk_ec = key_line(
        "sk-ecdsa-sha2-nistp256@openssh.com",
        ssh_string(b"nistp256"),
        ssh_string(b"\x04" * 65),
        application,
    )
    assert algorithms.public_key(sk_ed) == (
        algorithms.row(
            "Ed25519", "EdDSA", algorithms.SIGN, "sk-ssh-ed25519@openssh.com", curve="Ed25519"
        ),
        "Ed25519 security-key",
    )
    assert algorithms.public_key(sk_ec) == (
        algorithms.row(
            "ECDSA secp256r1",
            "ECDSA",
            algorithms.SIGN,
            "sk-ecdsa-sha2-nistp256@openssh.com",
            curve="secp256r1",
        ),
        "P-256 security-key",
    )


def test_unknown_type_has_unknown_family():
    row, label = algorithms.public_key(key_line("ssh-future@example.com", ssh_string(b"x")))
    assert row["family"] == "unknown" and row["parameters"] == {}
    assert label == "ssh-future@example.com"


def test_declared_type_must_match_encoded_type():
    line = ed25519().replace("ssh-ed25519 ", "ssh-rsa ", 1)
    with pytest.raises(ValueError, match="differs"):
        algorithms.public_key(line)


def test_bare_blob_and_garbage():
    assert algorithms.public_key(ed25519().split()[1])[1] == "Ed25519"
    with pytest.raises(ValueError):
        algorithms.public_key("ssh-ed25519 !!!")


def test_kex_table():
    assert algorithms.kex("curve25519-sha256@libssh.org")["name"] == "curve25519-sha256"
    assert algorithms.kex("ecdh-sha2-nistp384")["parameters"] == {"curve": "secp384r1"}
    assert algorithms.kex("ecdh-sha2-nistp384")["primitive"] == "key-agreement"
    assert algorithms.kex("ecdh-sha2-nistp384")["operation"] == "configure"
    assert algorithms.kex("mlkem768x25519-sha256")["parameters"] == {"parameterSet": "ML-KEM-768"}
    assert algorithms.kex("mlkem768x25519-sha256")["family"] == "ML-KEM"
    assert algorithms.kex("diffie-hellman-group14-sha256")["parameters"] == {"keyBits": 2048}
    assert algorithms.kex("diffie-hellman-group-exchange-sha256")["family"] == "FFDH"
    assert algorithms.kex("sntrup761x25519-sha512")["family"] == "unknown"
    assert algorithms.kex("sntrup761x25519-sha512@openssh.com")["name"] == (
        "sntrup761x25519-sha512"
    )
    assert algorithms.offered_kex(["curve25519-sha256", "ext-info-c", "kex-strict-c-v00"]) == [
        "curve25519-sha256"
    ]


def test_host_signatures():
    assert algorithms.host_signature("rsa-sha2-512", 3072) == algorithms.row(
        "RSA-3072", "RSASSA-PKCS1", algorithms.SIGN, "rsa-sha2-512", hash="SHA-512", keyBits=3072
    )
    assert algorithms.host_signature("rsa-sha2-256", None)["name"] == "RSA"
    assert algorithms.host_signature("ecdsa-sha2-nistp256", None)["name"] == "ECDSA secp256r1"
    assert algorithms.host_key_type("rsa-sha2-256") == "ssh-rsa"


def test_rows_carry_the_ssh_identifier():
    assert algorithms.public_key(ed25519())[0]["identifier"] == "ssh-ed25519"
    assert algorithms.public_key(ecdsa("nistp384"))[0]["identifier"] == "ecdsa-sha2-nistp384"
    assert algorithms.kex("curve25519-sha256@libssh.org")["identifier"] == "curve25519-sha256"
    assert algorithms.host_signature("ssh-ed25519", None)["identifier"] == "ssh-ed25519"


def test_composite_public_key_and_host_signature():
    name = "ssh-mldsa44-ed25519"
    line = key_line(name, ssh_string(bytes(1344)))
    row, label = algorithms.public_key(line)
    assert row == algorithms.host_signature(name, None)
    assert row == {
        "name": name,
        "identifier": name,
        "family": "Composite-ML-DSA",
        "primitive": "signature",
        "operation": "sign",
        "parameters": {"parameterSet": "ML-DSA-44", "curve": "Ed25519"},
        "condition": None,
    }
    assert label == "ML-DSA-44 + Ed25519"


@pytest.mark.parametrize(
    "payload",
    [
        ssh_string(bytes(1343)),
        ssh_string(bytes(1345)),
        ssh_string(bytes(1344))[:-1],
        ssh_string(bytes(1344)) + b"x",
        ssh_string(bytes(1312)) + ssh_string(bytes(32)),
    ],
)
def test_invalid_composite_public_key(payload):
    with pytest.raises(ValueError):
        algorithms.public_key(key_line("ssh-mldsa44-ed25519", payload))


def test_experimental_composite_is_not_the_standard_type():
    name = "ssh-mldsa44-ed25519@openssh.com"
    row, _ = algorithms.public_key(key_line(name, ssh_string(bytes(1344))))
    assert row["family"] == algorithms.host_signature(name, None)["family"] == "unknown"
    assert row["identifier"] == name
