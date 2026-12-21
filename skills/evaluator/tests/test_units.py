"""Classification, path finding and strength matching rules."""

import json

import evaluate
import pytest
import writer
from common import ASSETS, load_text

REFERENCE = json.loads((ASSETS / "reference.json").read_text())


def assessor(answers=()):
    return evaluate.Assessor(REFERENCE, {"answers": list(answers)}, load_text())


def run(a, row, target=None):
    """Assess one use with its template sentence."""
    judgment = a.judge(row)
    return a.assess(row, target or TARGET, judgment, a.fallback(row, judgment))


def algorithm(name, family, primitive="signature", **parameters):
    return {
        "name": name,
        "family": family,
        "primitive": primitive,
        "operation": "sign" if primitive == "signature" else "configure",
        "parameters": parameters,
        "condition": None,
    }


def use(
    algorithms,
    systems=(),
    protocol="none",
    asset="related-crypto-material",
    kind="path",
    choice="code",
):
    return {
        "id": "u1",
        "title": "Test use",
        "description": "A test use.",
        "assetType": asset,
        "protocol": protocol,
        "choice": choice,
        "algorithms": algorithms,
        "systems": list(systems),
        "location": {"kind": kind, "values": ["a.py"]},
        "evidence": [{"id": "e1", "location": "a.py", "line": 1, "excerpt": "x"}],
    }


def product(name, feature, version="unknown", supports=None):
    return {
        "kind": "product",
        "name": name,
        "feature": feature,
        "version": version,
        "supports": supports,
    }


def answer(name, feature, status, options=(), note=None, identifiers=None, watch=None):
    identifiers = identifiers or {}
    return {
        "kind": "product",
        "name": name,
        "feature": feature,
        "status": status,
        "options": [
            {"algorithm": a, "identifier": identifiers.get(a), "minVersion": v} for a, v in options
        ],
        "note": note,
        "watch": watch,
        "sources": [],
    }


TARGET = {"id": "t", "kind": "github-repository", "name": "org/repo"}


def test_local_repository_appears_in_repository_targets():
    document = {
        "target": {
            "id": "local",
            "kind": "local-repository",
            "name": "My App",
            "revision": "abc123",
            "members": None,
        }
    }
    assert assessor().targets([document])[0]["entries"] == [
        {"name": "My App", "revision": "abc123"}
    ]


def test_cloud_targets_with_the_same_name_both_appear_in_reviewed_targets():
    documents = [
        {"target": {"kind": kind, "name": "Sandbox", "revision": None, "members": None}}
        for kind in ("gcp-os-login-profile", "aws-ssh-inventory")
    ]
    assert assessor().targets(documents) == [
        {"group": "Cloud SSH key exports", "entries": [{"name": "Sandbox", "revision": None}] * 2}
    ]


@pytest.mark.parametrize(
    ("row", "bits"),
    [
        (algorithm("ECP384", "ECDH", "key-agreement", curve="secp384r1"), 192),
        (algorithm("Ed25519", "EdDSA"), 128),
        (algorithm("RSA", "RSA", keyBits=4096), 128),
        (algorithm("RSA", "RSASSA-PSS", keyBits=2048), 112),
        (algorithm("RSA", "RSA"), None),
        (algorithm("mystery", "ECDSA", curve="brainpoolP256r1"), None),
    ],
)
def test_strength(row, bits):
    assert assessor().strength(row) == bits


def test_observed_supports_intersect_with_research():
    observed = {"algorithms": ["ML-KEM-1024", "ML-KEM-768", "x25519"], "evidence": ["e1"]}
    systems = [
        product("Server", "key-agreement"),
        {**product("Peer", "key-agreement", supports=observed), "kind": "service"},
    ]
    research = [
        answer(
            "Server", "key-agreement", "supported", [("ML-KEM-512", "1.0"), ("ML-KEM-768", "2.0")]
        )
    ]
    row = algorithm("X25519", "ECDH", "key-agreement", curve="X25519")
    result = run(assessor(research), use([row], systems), TARGET)
    assert result["migration"] == "Yes"
    assert result["basis"]["paths"][0]["options"] == ["ML-KEM-768"]
    assert result["basis"]["paths"][0]["upgrade"] == {"system": "Server", "version": "2.0"}


def test_protocol_without_reference_entry_is_researched():
    row = algorithm("ECDH secp384r1", "ECDH", "key-agreement", curve="secp384r1")
    systems = [{**product("ike", "key-agreement"), "kind": "protocol"}]
    finding = use([row], systems)
    (question,) = evaluate.questions([{"uses": [finding]}], REFERENCE)
    assert (question["kind"], question["name"]) == ("protocol", "ike")
    researched = {
        **answer("ike", "key-agreement", "supported", [("ML-KEM-768", "2")]),
        "kind": "protocol",
    }
    result = run(assessor([researched]), finding)
    assert result["migration"] == "Yes"


def test_missing_answer_is_an_error(examples):
    findings, research = examples
    document = json.loads(research.read_text())
    document["answers"] = document["answers"][1:]
    research.write_text(json.dumps(document))
    with pytest.raises(SystemExit, match="no answer"):
        evaluate.main(
            [
                "assess",
                *map(str, findings),
                "--research",
                str(research),
                "--date",
                "2026-12-10",
                "--out",
                str(research.parent / "a.json"),
            ]
        )


def test_option_outside_reference_is_an_error(examples):
    findings, research = examples
    document = json.loads(research.read_text())
    document["answers"][0]["options"][0]["algorithm"] = "Kyber512"
    research.write_text(json.dumps(document))
    with pytest.raises(SystemExit, match="Kyber512"):
        evaluate.main(
            [
                "assess",
                *map(str, findings),
                "--research",
                str(research),
                "--date",
                "2026-12-10",
                "--out",
                str(research.parent / "a.json"),
            ]
        )


def test_generic_options_without_systems():
    row = algorithm("secp384r1", "ECDSA", curve="secp384r1")
    result = run(assessor(), use([row]), TARGET)
    path = result["basis"]["paths"][0]
    assert path["systems"][0]["source"] == "generic/signature"
    assert path["options"] == REFERENCE["generic"]["signature"]
    assert path["selected"] == "ML-DSA-65"
    assert result["recommendation"] == ("Replace the secp384r1 key with an ML-DSA-65 key.")


def test_strength_shortfall():
    research = [answer("Box", "key-agreement", "supported", [("ML-KEM-768", None)])]
    row = algorithm("P-521", "ECDH", "key-agreement", curve="secp521r1")
    systems = [product("Box", "key-agreement")]
    result = run(assessor(research), use([row], systems), TARGET)
    assert result["basis"]["paths"][0]["requiredBits"] == 256
    assert result["basis"]["paths"][0]["selected"] == "ML-KEM-768"
    assert "256-bit" in result["recommendation"] and "strongest" in result["recommendation"]


def test_questions_only_for_uses_that_need_a_path():
    secure = use([algorithm("AES-256-GCM", "AES", "aead")], [product("Amazon EBS", "aead")])
    # An undetermined algorithm with a named system and feature is researched for that system.
    unknown = use([], [product("curl", "tls-key-exchange")])
    unresolved = use([algorithm("secp384r1", "ECDSA")], [product("strongSwan", "unknown")])
    weak = use([algorithm("secp384r1", "ECDSA")], [product("strongSwan", "signature")])
    documents = [{"uses": [secure, unknown, unresolved, weak]}]
    context = [{"title": "Test use", "algorithms": ["secp384r1"], "operations": ["sign"]}]
    blank = [{"title": "Test use", "algorithms": [], "operations": []}]
    assert evaluate.questions(documents, REFERENCE) == [
        {"kind": "product", "name": "curl", "feature": "tls-key-exchange", "uses": blank},
        {"kind": "product", "name": "strongSwan", "feature": "signature", "uses": context},
        {"kind": "product", "name": "strongSwan", "feature": "unknown", "uses": context},
    ]


def test_questions_carry_the_uses_that_raised_them():
    ike = {**use([AES, ECP384], [product("strongSwan", "ike-key-exchange")]), "title": "ESP"}
    group = {**use([ECP384], [product("strongSwan", "ike-key-exchange")]), "title": "IKE group"}
    (question,) = evaluate.questions([{"uses": [ike, group, ike]}], REFERENCE)
    assert question["uses"] == [
        {"title": "ESP", "algorithms": ["ECP384"], "operations": ["configure"]},
        {"title": "IKE group", "algorithms": ["ECP384"], "operations": ["configure"]},
    ]


def test_unknown_feature_is_researched_for_each_primitive():
    systems = [product("Apple iOS and macOS", "unknown", version="17")]
    research = [
        answer(
            "Apple iOS and macOS",
            "unknown",
            "supported",
            [("ML-KEM-768", "26"), ("ML-DSA-65", "26")],
        )
    ]
    signing = algorithm("ECDSA secp256r1", "ECDSA", curve="secp256r1")
    result = run(assessor(research), use([ECP384, signing], systems))
    assert [p["options"] for p in result["basis"]["paths"]] == [["ML-KEM-768"], ["ML-DSA-65"]]
    assert result["migration"] == "Yes"
    assert "Upgrade Apple iOS and macOS to version 26" in result["recommendation"]


def test_observed_support_without_replacement_blocks_the_path():
    observed = {"algorithms": ["curve25519-sha256", "ecdh-sha2-nistp256"], "evidence": ["e1"]}
    systems = [{**product("Peer", "ssh-key-exchange", supports=observed), "kind": "service"}]
    row = algorithm("X25519", "ECDH", "key-agreement", curve="X25519")
    result = run(assessor(), use([row], systems), TARGET)
    assert result["migration"] == "No"
    assert result["description"].endswith("Peer offers no post-quantum key exchange.")
    assert result["recommendation"] is None


ECP384 = algorithm("ECP384", "ECDH", "key-agreement", curve="secp384r1")
AES = algorithm("AES-256-GCM", "AES", "aead")
IKE = answer(
    "strongSwan",
    "ike-key-exchange",
    "supported",
    [("ML-KEM-768", "6.0.0")],
    identifiers={"ML-KEM-768": "mlkem768"},
)


def test_mixed_proposal_ignores_the_secure_algorithm_and_its_system():
    systems = [product("strongSwan", "ike-key-exchange"), product("strongSwan", "aead")]
    proposal = use([AES, ECP384], systems, protocol="ipsec", asset="protocol")
    questions = evaluate.questions([{"uses": [proposal]}], REFERENCE)
    assert [evaluate.question_key(q) for q in questions] == [
        ("product", "strongSwan", "ike-key-exchange")
    ]
    result = run(assessor([IKE]), proposal, TARGET)
    (path,) = result["basis"]["paths"]
    assert path["primitive"] == "key-agreement"
    assert [s["feature"] for s in path["systems"]] == ["ike-key-exchange"]
    assert path["requiredBits"] == 192
    assert path["selected"] == "mlkem768"
    assert [a["primitive"] for a in result["basis"]["alternatives"]] == ["aead", "key-agreement"]
    assert result["description"].endswith(
        "The ECP384 key exchange is not post-quantum secure and needs to be migrated."
    )


def test_features_route_systems_to_the_primitive_they_constrain():
    systems = [
        product("OpenSSH", "ssh-host-key"),
        product("OpenSSH", "ssh-key-exchange"),
        product("Mystery", "unknown"),
    ]
    research = [
        answer("OpenSSH", "ssh-host-key", "supported", [("ML-DSA-65", None)]),
        answer("Mystery", "unknown", "supported", [("ML-DSA-65", None)]),
    ]
    row = algorithm("Ed25519", "EdDSA")
    questions = evaluate.questions([{"uses": [use([row], systems)]}], REFERENCE)
    assert [evaluate.question_key(q) for q in questions] == [
        ("product", "Mystery", "unknown"),
        ("product", "OpenSSH", "ssh-host-key"),
    ]
    (path,) = run(assessor(research), use([row], systems), TARGET)["basis"]["paths"]
    assert [s["feature"] for s in path["systems"]] == ["ssh-host-key", "unknown"]


def test_undetermined_use_researches_unknown_system_on_named_path(tmp_path):
    """An unknown-feature system needs an answer when another system names the path."""
    systems = [product("GnuPG", "unknown"), product("APT", "signature")]
    finding = use([], systems)
    questions = evaluate.questions([{"uses": [finding]}], REFERENCE)
    assert [evaluate.question_key(q) for q in questions] == [
        ("product", "APT", "signature"),
        ("product", "GnuPG", "unknown"),
    ]
    old_research = tmp_path / "research.json"
    apt_answer = answer("APT", "signature", "supported", [("ML-DSA-65", None)])
    apt_answer["sources"] = [
        {"title": "Fixture", "url": "https://example.test", "quote": "Fixture source text"}
    ]
    old_research.write_text(
        json.dumps(
            {
                "schema": "mtp-research/1",
                "date": "2026-12-10",
                "answers": [apt_answer],
            }
        )
    )
    with pytest.raises(SystemExit, match="has no answer for product GnuPG unknown"):
        evaluate.load_research(old_research, REFERENCE, [{"uses": [finding]}])
    research = [
        answer("APT", "signature", "supported", [("ML-DSA-65", None)]),
        answer("GnuPG", "unknown", "unsupported", note="No documented support."),
    ]
    result = run(assessor(research), finding)
    (path,) = result["basis"]["paths"]
    assert path["primitive"] == "signature"
    assert [s["source"] for s in path["systems"]] == ["answers/1", "answers/0"]
    assert result["migration"] == "No"
    assert evaluate.questions([{"uses": [use([], systems[:1])]}], REFERENCE) == []


def test_recommendation_names_the_identifier():
    research = [
        answer(
            "OpenSSH",
            "ssh-authentication",
            "supported",
            [("ML-DSA-44", "10.6")],
            identifiers={"ML-DSA-44": "ssh-mldsa44-ed25519"},
        )
    ]
    row = algorithm("RSA-4096", "RSA", keyBits=4096)
    result = run(assessor(research), use([row], [product("OpenSSH", "ssh-authentication")]), TARGET)
    assert result["basis"]["paths"][0]["selected"] == "ssh-mldsa44-ed25519"
    assert result["recommendation"] == (
        "OpenSSH 10.6 supports ML-DSA through `ssh-mldsa44-ed25519`. Upgrade OpenSSH to version "
        "10.6 and replace the RSA-4096 key with an `ssh-mldsa44-ed25519` key."
    )


@pytest.mark.parametrize(
    ("rows", "asset", "sentence"),
    [
        ([ECP384], "protocol", "The ECP384 key exchange is not post-quantum secure and needs"),
        ([AES, ECP384], "algorithm", "The ECP384 key exchange is not post-quantum secure"),
        (
            [ECP384, algorithm("Ed25519", "EdDSA")],
            "protocol",
            "The ECP384 key exchange and Ed25519 signature are not post-quantum secure and need",
        ),
        ([AES], "algorithm", "This algorithm is already post-quantum secure"),
        ([], "related-crypto-material", "The algorithm could not be determined"),
        (
            [algorithm("Mystery", "Mystery")],
            "algorithm",
            "The post-quantum status of Mystery could not be determined",
        ),
    ],
)
def test_fallback_names_the_algorithm_and_its_role(rows, asset, sentence):
    a = assessor()
    row = use(rows, asset=asset)
    fallback = a.fallback(row, a.judge(row))
    assert fallback.startswith(sentence)
    assert writer.problems(fallback, a.brief(row, a.judge(row))) == []


@pytest.mark.parametrize(("kind", "shown"), [("path", "`a.py`"), ("user", "a.py")])
def test_locations_are_monospace_except_accounts(kind, shown):
    result = run(assessor(), use([], kind=kind), TARGET)
    assert result["recommendation"].startswith(f"Manually review {shown} to determine")


WATCH = {"title": "strongSwan's documentation on IKEv2 authentication", "url": "https://x.org/a"}


def test_two_vulnerable_primitives_get_one_path_each():
    signing = algorithm("secp384r1", "ECDSA", curve="secp384r1")
    systems = [
        product("strongSwan", "ike-key-exchange"),
        product("strongSwan", "ike-authentication"),
    ]
    note = "strongSwan documents ECDSA and RSA for IKEv2 authentication."
    blocked = answer("strongSwan", "ike-authentication", "unsupported", note=note, watch=WATCH)
    supported = answer("strongSwan", "ike-authentication", "supported", [("ML-DSA-65", "6.2.0")])

    result = run(assessor([IKE, blocked]), use([ECP384, signing], systems, "ike"))
    assert [p["primitive"] for p in result["basis"]["paths"]] == ["key-agreement", "signature"]
    assert result["migration"] == "No"
    assert result["description"].endswith(f"need to be migrated. {note}")
    assert result["recommendation"] == (
        "strongSwan 6.0.0 supports ML-KEM through `mlkem768`. Upgrade strongSwan to version "
        "6.0.0 and configure `mlkem768` key exchange. Stay up to date on [strongSwan's "
        "documentation on IKEv2 authentication](https://x.org/a) to see if support for "
        "post-quantum signatures becomes available."
    )

    result = run(assessor([IKE, supported]), use([ECP384, signing], systems, "ike"))
    assert result["migration"] == "Yes"
    assert [p["selected"] for p in result["basis"]["paths"]] == ["mlkem768", "ML-DSA-65"]
    assert result["recommendation"] == (
        "strongSwan 6.0.0 supports ML-KEM through `mlkem768`. Upgrade strongSwan to version "
        "6.0.0 and configure `mlkem768` key exchange. strongSwan 6.2.0 supports ML-DSA. Upgrade "
        "strongSwan to version 6.2.0 and replace the secp384r1 key with an ML-DSA-65 key."
    )


def test_reference_block_has_no_recommendation():
    row = algorithm("X25519", "ECDH", "key-agreement", curve="X25519")
    result = run(assessor(), use([row], protocol="wireguard"))
    assert result["migration"] == "No"
    assert result["recommendation"] is None
    assert result["description"].endswith(REFERENCE["systems"][1]["note"])


def test_kem_row_joins_the_key_agreement_path():
    row = {**algorithm("ECDH secp384r1", "ECDH", curve="secp384r1"), "primitive": "kem"}
    systems = [product("Server", "ike-key-exchange")]
    research = [answer("Server", "ike-key-exchange", "supported", [("ML-KEM-768", "2.0")])]
    result = run(assessor(research), use([row], systems, "kem"), TARGET)
    assert [p["primitive"] for p in result["basis"]["paths"]] == ["key-agreement"]
    assert result["migration"] == "Yes"


def test_organization_replacement_column():
    rsa = {**algorithm("RSA-4096", "RSA", keyBits=4096), "identifier": "ssh-rsa"}
    p384 = {
        **algorithm("ECDSA secp384r1", "ECDSA", curve="secp384r1"),
        "identifier": "ecdsa-sha2-nistp384",
    }
    mldsa = {
        **algorithm("ML-DSA-65", "ML-DSA", parameterSet="ML-DSA-65"),
        "identifier": "ssh-mldsa65",
    }
    blocked = [answer("GitHub", "ssh-authentication", "unsupported", note="No PQ keys.")]
    a = assessor(blocked)
    for row in (rsa, p384, mldsa):
        row["primitive"], row["operation"] = "signature", "sign"
    system = product("GitHub", "ssh-authentication", version=None)
    keys = [
        use([row], [system], protocol="ssh") | {"id": f"k{i}"}
        for i, row in enumerate((rsa, p384, mldsa))
    ]
    judged = {u["id"]: a.judge(u) for u in keys}
    target = {"id": "org", "kind": "github-organization", "name": "example"}
    org = a.key_inventory(target, keys, judged)
    assert org["title"] == "example SSH keys registered with GitHub"
    [table] = org["tables"]
    assert table["title"] == "Authentication keys"
    assert [row[1:] for row in table["rows"]] == [
        [
            {"text": "`ssh-rsa` (4096 bits)", "postQuantum": "No", "action": "replace"},
            "`ecdsa-sha2-nistp521`",
        ],
        [
            {"text": "`ecdsa-sha2-nistp384`", "postQuantum": "No", "action": "retain-classical"},
            "No change",
        ],
        [
            {"text": "`ssh-mldsa65`", "postQuantum": "Yes", "action": "no-change"},
            "No change",
        ],
    ]
    assert (org["postQuantum"], org["migration"]) == ("No", "No")
    assert org["recommendation"] == (
        "For keys marked for replacement, generate an interim classical key using "
        "`ssh-keygen -t ecdsa -b 521 -f ~/.ssh/github_p521`, then register the public key "
        "with GitHub for the corresponding role (authentication or commit signing). "
        "After confirming the replacement works for that role, remove the obsolete key "
        "registration from GitHub where appropriate."
    )


def test_organization_groups_identical_key_rows():
    rsa = {**algorithm("RSA-4096", "RSA", keyBits=4096), "identifier": "ssh-rsa"}
    system = product("GitHub", "ssh-authentication", version=None)
    keys = [use([rsa], [system], protocol="ssh") | {"id": f"key-{i}"} for i in range(3)]
    a = assessor([answer("GitHub", "ssh-authentication", "unsupported")])
    judged = {key["id"]: a.judge(key) for key in keys}
    table = a.key_tables(keys, judged)[0]
    assert table["rows"] == [
        [
            "`a.py` (3 keys)",
            {"text": "`ssh-rsa` (4096 bits)", "postQuantum": "No", "action": "replace"},
            "`ecdsa-sha2-nistp521`",
        ]
    ]


def test_p521_key_keeps_pq_verdict_and_retains_classical_key():
    p521 = {
        **algorithm("ECDSA secp521r1", "ECDSA", curve="secp521r1"),
        "identifier": "ecdsa-sha2-nistp521",
    }
    system = product("GitHub", "ssh-authentication", version=None)
    key = use([p521], [system], protocol="ssh")
    a = assessor([answer("GitHub", "ssh-authentication", "unsupported")])
    row = a.key_tables([key], {key["id"]: a.judge(key)})[0]["rows"][0]
    assert row[1] == {
        "text": "`ecdsa-sha2-nistp521`",
        "postQuantum": "No",
        "action": "retain-classical",
    }
    assert row[2] == "No change"


def test_organization_without_weak_keys_has_no_recommendation():
    a = assessor([answer("GitLab", "ssh-authentication", "unsupported", note="No PQ keys.")])
    p384 = {
        **algorithm("ECDSA secp384r1", "ECDSA", curve="secp384r1"),
        "identifier": "ecdsa-sha2-nistp384",
        "primitive": "signature",
        "operation": "sign",
    }
    system = product("GitLab", "ssh-authentication", version=None)
    keys = [use([p384], [system], protocol="ssh") | {"id": "k0"}]
    judged = {u["id"]: a.judge(u) for u in keys}
    target = {"id": "org", "kind": "gitlab-group", "name": "example"}
    assert a.key_inventory(target, keys, judged)["recommendation"] is None


def test_organization_rows_keep_each_users_keys_together():
    a = assessor([answer("GitHub", "ssh-authentication", "unsupported", note="No PQ keys.")])
    system = product("GitHub", "ssh-authentication", version=None)
    rows = []
    for i, user in enumerate(["bob", "alice", "bob"]):
        row = {**algorithm("Ed25519", "EdDSA", curve="Ed25519"), "identifier": "ssh-ed25519"}
        key = use([row], [system], protocol="ssh") | {"id": f"k{i}"}
        key["location"] = {"kind": "user", "values": [user]}
        rows.append(key)
    judged = {u["id"]: a.judge(u) for u in rows}
    target = {"id": "org", "kind": "github-organization", "name": "example"}
    [table] = a.key_inventory(target, rows, judged)["tables"]
    assert [row[0] for row in table["rows"]] == ["`bob` (2 keys)", "`alice`"]


def test_hybrid_row_is_post_quantum():
    a = assessor([])
    hybrid = {
        **algorithm("ML-KEM-768 + X25519", "ML-KEM", parameterSet="ML-KEM-768", curve="X25519"),
        "primitive": "kem",
        "operation": "encapsulate",
    }
    judgment = a.judge(use([hybrid], [], protocol="none"))
    assert (judgment.post_quantum, judgment.migration) == ("Yes", "N/A")


def test_own_code_without_systems_migrates_to_ml_kem():
    a = assessor([])
    x25519 = {
        **algorithm("X25519", "ECDH", curve="X25519"),
        "primitive": "key-agreement",
        "operation": "encapsulate",
    }
    judgment = a.judge(use([x25519], [], protocol="none"))
    assert (judgment.post_quantum, judgment.migration) == ("No", "Yes")
    assert judgment.paths[0].selected.startswith("ML-KEM")


def test_own_code_moves_to_a_post_quantum_algorithm_it_already_uses():
    a = assessor([])
    x25519 = {
        **algorithm("X25519", "ECDH", curve="X25519"),
        "primitive": "key-agreement",
        "operation": "encapsulate",
    }
    hybrid = {
        **algorithm("ML-KEM-768 + X25519", "ML-KEM", parameterSet="ML-KEM-768", curve="X25519"),
        "primitive": "kem",
        "operation": "encapsulate",
    }
    classic = use([x25519], [], protocol="none")
    assert a.recommendation(classic, a.judge(classic)) == "Replace X25519 with ML-KEM-512."
    a.adopted = a.post_quantum_rows([use([hybrid], [], protocol="none")])
    judgment = a.judge(classic)
    assert a.recommendation(classic, judgment) == (
        "Replace X25519 with ML-KEM-768 + X25519, as the code already does elsewhere."
    )
    assert judgment.paths[0].basis()["selected"] == "ML-KEM-768 + X25519"


def test_a_hybrid_keeping_the_current_curve_is_preferred():
    a = assessor([])
    p256 = {
        **algorithm("ECDH secp256r1", "ECDH", curve="secp256r1"),
        "primitive": "key-agreement",
        "operation": "derive-key",
    }
    kem = {**p256, "primitive": "kem", "operation": "encapsulate"}

    def hybrid(name, curve):
        row = algorithm(name, "ML-KEM", parameterSet="ML-KEM-768", curve=curve)
        return {**row, "primitive": "kem", "operation": "encapsulate"}

    rows = [hybrid("ML-KEM-768 + X25519", "X25519"),
            hybrid("ML-KEM-768 + ECDH secp256r1", "secp256r1")]  # fmt: skip
    a.adopted = a.post_quantum_rows([use(rows, [], protocol="none")])
    classic = use([p256, kem], [], protocol="none")
    recommendation = a.recommendation(classic, a.judge(classic))
    assert recommendation == (
        "Replace ECDH secp256r1 with ML-KEM-768 + ECDH secp256r1, as the code already does "
        "elsewhere."
    )


def test_a_peer_chosen_use_stops_accepting_weak_algorithms():
    md5 = algorithm("MD5", "MD5", "hash")
    sha1 = algorithm("SHA-1", "SHA-1", "hash")
    sha256 = algorithm("SHA-256", "SHA-2", "hash")
    finding = use([md5, sha1, sha256], [product("Microsoft Authenticode", "hash")], choice="peer")
    assert evaluate.questions([{"uses": [finding]}], REFERENCE) == []  # nothing to research
    result = run(assessor(), finding)
    assert (result["postQuantum"], result["migration"]) == ("No", "Yes")
    assert result["recommendation"] == "Stop accepting MD5 and SHA-1 and keep accepting SHA-256."


def test_an_undetermined_algorithm_is_researched_for_its_named_system():
    finding = use([], [product("Microsoft Authenticode", "signature")], choice="peer")
    (question,) = evaluate.questions([{"uses": [finding]}], REFERENCE)
    assert (question["name"], question["feature"]) == ("Microsoft Authenticode", "signature")
    watch = {"title": "Authenticode news", "url": "https://example.com/authenticode"}
    blocked = answer("Microsoft Authenticode", "signature", "unsupported", watch=watch)
    result = run(assessor([blocked]), finding)
    assert (result["postQuantum"], result["migration"]) == ("Unknown", "No")
    assert result["recommendation"].startswith("Manually review `a.py`")
    assert "[Authenticode news](https://example.com/authenticode)" in result["recommendation"]
    supported = answer("Microsoft Authenticode", "signature", "supported", [("ML-DSA-65", None)])
    result = run(assessor([supported]), finding)
    assert result["migration"] == "Yes"
    assert result["recommendation"].endswith("Add support for ML-DSA-65.")


def test_every_verdict_pair_has_a_report_rank():
    for verdict in ("No", "Unknown"):
        for migration in ("Yes", "No", "Unknown"):
            assert (verdict, migration) in evaluate.RANK
    assert ("Yes", "N/A") in evaluate.RANK


COMPOSITE = "ssh-mldsa44-ed25519"


def gitlab_service(feature, supports=None):
    return {**product("GitLab", feature, version=None, supports=supports), "kind": "service"}


def test_gitlab_composite_host_key_path_from_observed_support():
    observed = {"algorithms": ["ssh-ed25519", COMPOSITE], "evidence": ["e1"]}
    service = gitlab_service("ssh-host-key", observed)
    row = algorithm("Ed25519", "EdDSA", curve="Ed25519")
    finding = use([row], [service], "ssh")
    assert evaluate.questions([{"uses": [finding]}], REFERENCE) == []
    result = run(assessor(), finding)
    assert (result["postQuantum"], result["migration"]) == ("No", "Yes")
    assert result["basis"]["paths"][0]["selected"] == COMPOSITE
    message = result["recommendation"]
    assert f"`{COMPOSITE}`" in message
    assert "HostKeyAlgorithms ^ssh-mldsa44-ed25519" in message
    assert "OpenSSH 10.6" in message
    assert "fingerprint" in message and "`~/.ssh/known_hosts`" in message
    assert "Replace the Ed25519 key" not in message and "ssh-keygen" not in message


def test_researched_host_key_preference_preserves_strength_warning():
    service = gitlab_service("ssh-host-key")
    research = answer(
        "GitLab",
        "ssh-host-key",
        "supported",
        [("ML-DSA-44", None)],
        identifiers={"ML-DSA-44": COMPOSITE},
    )
    row = algorithm("ECDSA secp384r1", "ECDSA", curve="secp384r1")
    finding = use([row], [service], "ssh")
    result = run(assessor([{**research, "kind": "service"}]), finding)
    message = result["recommendation"]
    assert "HostKeyAlgorithms" in message and "192-bit" in message


def test_gitlab_research_distinguishes_ssh_roles_and_excludes_composite_keys():
    row = algorithm("Ed25519", "EdDSA", curve="Ed25519")
    composite = algorithm(COMPOSITE, "Composite-ML-DSA", curve="Ed25519", parameterSet="ML-DSA-44")
    roles = ["git-commit-signing", "ssh-authentication", "ssh-host-key"]
    uses = [use([row], [gitlab_service(role)], "ssh") for role in roles]
    findings = [use([composite], [gitlab_service(role)], "ssh") for role in roles]
    assert evaluate.questions([{"uses": findings}], REFERENCE) == []
    assert [q["feature"] for q in evaluate.questions([{"uses": uses}], REFERENCE)] == roles
    for finding in findings:
        result = run(assessor(), finding)
        assert (result["postQuantum"], result["migration"]) == ("Yes", "N/A")
        assert result["recommendation"] is None


@pytest.mark.parametrize("kind", ["gitlab-group", "gitlab-project", "gitlab-user"])
@pytest.mark.parametrize("signing_supported", [True, False])
def test_gitlab_inventory_matches_instructions_to_replacements(kind, signing_supported):
    auth = answer("GitLab", "ssh-authentication", "supported", [(COMPOSITE, None)])
    if kind == "gitlab-project":
        auth = answer(
            "GitLab",
            "ssh-authentication",
            "supported",
            [("ML-DSA-44", None)],
            identifiers={"ML-DSA-44": COMPOSITE},
        )
    signing = {**auth, "feature": "git-commit-signing"}
    if not signing_supported:
        signing = answer("GitLab", "git-commit-signing", "unsupported")
    a = assessor([{**row, "kind": "service"} for row in (auth, signing)])
    classical = algorithm("Ed25519", "EdDSA", curve="Ed25519")
    strong = algorithm("ECDSA secp384r1", "ECDSA", curve="secp384r1")
    pq = algorithm(COMPOSITE, "Composite-ML-DSA", parameterSet="ML-DSA-44", curve="Ed25519")
    classical["identifier"] = "ssh-ed25519"
    strong["identifier"] = "ecdsa-sha2-nistp384"
    pq["identifier"] = COMPOSITE
    keys = [
        use([row], [gitlab_service(feature)], "ssh") | {"id": key}
        for key, row, feature in [
            ("auth", classical, "ssh-authentication"),
            ("strong", strong, "ssh-authentication"),
            ("pq", pq, "ssh-authentication"),
            ("sign", classical, "git-commit-signing"),
        ]
    ]
    target = {"id": "gl", "kind": kind, "name": "example"}
    result = a.key_inventory(target, keys, {u["id"]: a.judge(u) for u in keys})
    auth_table, signing_table = result["tables"]
    assert [r[2] for r in auth_table["rows"]] == [f"`{COMPOSITE}`", f"`{COMPOSITE}`", "No change"]
    assert [r[1]["action"] for r in auth_table["rows"]] == ["replace", "replace", "no-change"]
    assert auth_table["rows"][2][1]["postQuantum"] == "Yes"
    assert "Green" in result["description"] and "Red" in result["description"]
    replacement = COMPOSITE if signing_supported else "ecdsa-sha2-nistp521"
    assert signing_table["rows"][0][2] == f"`{replacement}`"
    message = result["recommendation"]
    roles = "SSH authentication and commit signing" if signing_supported else "SSH authentication"
    assert f"Migrate `ssh-ed25519` keys to `{COMPOSITE}` for {roles}." in message
    assert message.count("Migrate `ssh-ed25519`") == 1
    assert f"Migrate `ecdsa-sha2-nistp384` keys to `{COMPOSITE}` for SSH authentication." in message
    if kind == "gitlab-user":
        assert "Gray" not in result["description"]
    assert "OpenSSH 10.6" in message and "ssh-keygen -t mldsa44-ed25519" in message
    assert "192-bit" in message and "secp384r1" in message
    assert ("ssh-keygen -t ecdsa" in message) is not signing_supported
    if not signing_supported:
        assert "`ecdsa-sha2-nistp521`" in message
        assert "For keys marked for replacement" not in message
        if kind == "gitlab-user":
            assert "~/.ssh/gitlab_p521" not in message
            assert "every role" in message


def test_documented_composite_identifier_takes_precedence():
    service = gitlab_service("ssh-authentication")
    option = answer(
        "GitLab",
        "ssh-authentication",
        "supported",
        [(COMPOSITE, None)],
        identifiers={COMPOSITE: "MLDSA44_ED25519"},
    )
    row = algorithm("Ed25519", "EdDSA", curve="Ed25519")
    finding = use([row], [service], "ssh")
    result = run(assessor([{**option, "kind": "service"}]), finding)
    assert result["basis"]["paths"][0]["selected"] == "MLDSA44_ED25519"
    assert "Replace the Ed25519 key" in result["recommendation"]
    assert "HostKeyAlgorithms" not in result["recommendation"]


@pytest.mark.parametrize("observed", [True, False])
@pytest.mark.parametrize("feature", ["unknown", "ssh-key-exchange", "ssh-authentication"])
def test_mixed_ssh_support_keeps_composite_keys_on_signature_paths(observed, feature):
    exchange = "mlkem768x25519-sha256"
    options = [exchange, COMPOSITE]
    supports = {"algorithms": options, "evidence": ["e1"]} if observed else None
    service = gitlab_service(feature, supports)
    research = answer("GitLab", feature, "supported", [(name, None) for name in options])
    a = assessor([] if observed else [{**research, "kind": "service"}])
    ecdh = algorithm("X25519", "ECDH", "key-agreement", curve="X25519")
    finding = use([ecdh], [service], "unknown")
    signing = use([algorithm("Ed25519", "EdDSA")], [service], "unknown")
    if feature == "unknown":
        questions = evaluate.questions([{"uses": [finding, signing]}], REFERENCE)
        assert len(questions) == (0 if observed else 1)
    if feature != "ssh-authentication":
        path = run(a, finding)["basis"]["paths"][0]
        assert path["selected"] == exchange
        assert path["options"] == [exchange]
    if feature != "ssh-key-exchange":
        path = run(a, signing)["basis"]["paths"][0]
        assert path["selected"] == COMPOSITE
        assert path["options"] == [COMPOSITE]


@pytest.mark.parametrize(
    ("name", "family", "curve", "expected", "explanation"),
    [
        ("ecdsa-sha2-nistp384", "ECDSA", "secp384r1", ("No", "No"), "vulnerable"),
        (COMPOSITE, "Composite-ML-DSA", "Ed25519", ("Yes", "N/A"), "post-quantum secure"),
    ],
)
def test_user_no_change_is_distinct_from_pq_status(name, family, curve, expected, explanation):
    service = gitlab_service("ssh-authentication")
    system = answer("GitLab", "ssh-authentication", "unsupported")
    a = assessor([{**system, "kind": "service"}])
    row = {**algorithm(name, family, curve=curve), "identifier": name}
    key = use([row], [service], "ssh")
    key["location"] = {"kind": "user", "values": ["alice"]}
    target = {"id": "gl", "kind": "gitlab-user", "name": "alice"}
    finding = a.key_inventory(target, [key], {key["id"]: a.judge(key)})
    assert (finding["postQuantum"], finding["migration"]) == expected
    assert finding["recommendation"] is None
    assert "one SSH authentication key" in finding["description"]
    assert explanation in finding["description"]
    if expected[0] == "No":
        assert "This key remains vulnerable" in finding["description"]
        assert "no post-quantum replacement was identified" in finding["description"]
        assert "yellow" in finding["description"]
        assert "128-bit classical security threshold" in finding["description"]
    assert ("Green" in finding["description"]) == (expected[0] == "Yes")
    assert "signing" not in finding["description"]
    action = "retain-classical" if expected[0] == "No" else "no-change"
    assert finding["tables"][0]["rows"][0][1:] == [
        {"text": f"`{name}`", "postQuantum": expected[0], "action": action},
        "No change",
    ]


@pytest.mark.parametrize("supports_pq", [False, True])
@pytest.mark.parametrize("mixed", [False, True])
def test_unclassified_user_key_verifies_before_any_confirmed_migration(supports_pq, mixed):
    auth = gitlab_service("ssh-authentication")
    unknown = algorithm("ssh-future@example.com", "unknown")
    unknown["identifier"] = unknown["name"]
    keys = [use([unknown], [auth], "ssh")]
    if mixed:
        ed = algorithm("Ed25519", "EdDSA", curve="Ed25519")
        ed["identifier"] = "ssh-ed25519"
        keys.append(use([ed], [gitlab_service("git-commit-signing")], "ssh") | {"id": "sign"})
    research = answer("GitLab", "ssh-authentication", "unsupported")
    if supports_pq:
        research = answer("GitLab", "ssh-authentication", "supported", [(COMPOSITE, None)])
    signing = answer("GitLab", "git-commit-signing", "unsupported")
    a = assessor([{**row, "kind": "service"} for row in (research, signing)])
    target = {"id": "gl", "kind": "gitlab-user", "name": "alice"}
    finding = a.key_inventory(target, keys, {key["id"]: a.judge(key) for key in keys})
    action = "replace" if supports_pq else "no-change"
    assert finding["tables"][0]["rows"][0][1:] == [
        {"text": "`ssh-future@example.com`", "postQuantum": "Unknown", "action": action},
        f"`{COMPOSITE}`" if supports_pq else "Review manually",
    ]
    assert "vulnerable" not in finding["description"]
    assert ("Gray" in finding["description"]) is not supports_pq
    message = finding["recommendation"]
    assert ("Review manually" in message) is not supports_pq
    individual = run(a, keys[0], target)
    assert "Verify the post-quantum status" in individual["recommendation"]
    for text in (message, individual["recommendation"]):
        assert (COMPOSITE in text) is supports_pq
        if supports_pq:
            expected = f"If migration is needed, migrate to `{COMPOSITE}` for SSH authentication"
            assert expected in text
    assert ("ssh-keygen -t mldsa44-ed25519" in message) is supports_pq
    assert ("ssh-keygen -t ecdsa" in message) is mixed
    assert ("ecdsa-sha2-nistp521" in message) is mixed


@pytest.mark.parametrize(
    ("curve", "supported", "expected"),
    [
        ("other", False, "Review manually"),
        ("other", True, "`ML-DSA-44`"),
        ("secp384r1", True, "`ML-DSA-44`"),
    ],
)
def test_user_strength_controls_fallback_and_warnings(curve, supported, expected):
    system = answer("GitLab", "ssh-authentication", "unsupported")
    if supported:
        system = answer("GitLab", "ssh-authentication", "supported", [("ML-DSA-44", None)])
    a = assessor([{**system, "kind": "service"}])
    row = algorithm(f"ECDSA {curve}", "ECDSA", curve=curve)
    row["identifier"] = f"ecdsa-{curve}"
    key = use([row], [gitlab_service("ssh-authentication")], "ssh")
    target = {"id": "gl", "kind": "gitlab-user", "name": "alice"}
    finding = a.key_inventory(target, [key], {key["id"]: a.judge(key)})
    assert finding["tables"][0]["rows"][0][2] == expected
    assert "ssh-keygen" not in finding["recommendation"]
    assert ("192-bit" in finding["recommendation"]) == (curve == "secp384r1")
    assert "exceeds" not in finding["description"]


@pytest.mark.parametrize(
    ("kind", "service"),
    [
        ("github-user", "GitHub"),
        ("github-organization", "GitHub"),
        ("gitlab-group", "GitLab"),
        ("aws-ssh-inventory", "Amazon EC2"),
        ("gcp-ssh-directory", "Google Cloud OS Login"),
    ],
)
def test_noncomposite_migration_names_the_target_and_preserves_shortfall(kind, service):
    role = "ssh-authentication"
    auth = answer(service, role, "supported", [("ML-DSA-44", None)])
    a = assessor([auth])
    current = algorithm("ECDSA secp384r1", "ECDSA", curve="secp384r1")
    current["identifier"] = "ecdsa-sha2-nistp384"
    key = use([current], [product(service, role)], "ssh")
    target = {"id": "inventory", "kind": kind, "name": "example"}
    finding = a.key_inventory(target, [key], {key["id"]: a.judge(key)})
    row = finding["tables"][0]["rows"][0]
    assert row[1]["action"] == "replace" and row[2] == "`ML-DSA-44`"
    message = finding["recommendation"]
    assert "Migrate `ecdsa-sha2-nistp384` keys to `ML-DSA-44` for SSH authentication." in message
    assert "192-bit" in message
    assert "ssh-keygen" not in message and "commit signing" not in message


def test_distinct_signature_targets_for_authentication_and_signing():
    roles = [("ssh-authentication", "ML-DSA-44"), ("git-commit-signing", "ML-DSA-65")]
    a = assessor([answer("GitLab", role, "supported", [(name, None)]) for role, name in roles])
    current = algorithm("Ed25519", "EdDSA", curve="Ed25519")
    current["identifier"] = "ssh-ed25519"
    keys = [use([current], [product("GitLab", role)], "ssh") | {"id": role} for role, _ in roles]
    target = {"id": "gitlab", "kind": "gitlab-project", "name": "example"}
    finding = a.key_inventory(target, keys, {key["id"]: a.judge(key) for key in keys})
    assert [t["rows"][0][2] for t in finding["tables"]] == ["`ML-DSA-44`", "`ML-DSA-65`"]
    message = finding["recommendation"]
    assert "Migrate `ssh-ed25519` keys to `ML-DSA-44` for SSH authentication." in message
    assert "Migrate `ssh-ed25519` keys to `ML-DSA-65` for commit signing." in message


@pytest.mark.parametrize(
    ("family", "curve", "action"),
    [
        ("ECDSA", "secp256r1", "no-change"),
        ("ECDSA", "secp384r1", "retain-classical"),
        ("ECDSA", "unlisted", "no-change"),
        ("unknown", "secp384r1", "no-change"),
    ],
)
def test_cloud_without_replacement_reserves_yellow_for_strong_classical(family, curve, action):
    role = "ssh-authentication"
    a = assessor([answer("Amazon EC2", role, "unsupported")])
    current = algorithm("example", family, curve=curve)
    current["identifier"] = "example"
    key = use([current], [product("Amazon EC2", role)], "ssh")
    target = {"id": "aws", "kind": "aws-ssh-inventory", "name": "example"}
    finding = a.key_inventory(target, [key], {key["id"]: a.judge(key)})
    row = finding["tables"][0]["rows"][0]
    assert row[1]["action"] == action
    assert row[2] == "No documented replacement"
    assert finding["recommendation"] is None
    assert "Gray" in finding["description"] and "128" in finding["description"]


@pytest.mark.parametrize(
    ("kind", "feature", "source"),
    [
        ("aws-ssh-inventory", "ssh-authentication", "provisioning"),
        ("digitalocean-ssh-inventory", "ssh-authentication", "provisioning"),
        ("azure-ssh-inventory", "git-commit-signing", "registry"),
        ("azure-ssh-inventory", "ssh-authentication", None),
        ("gcp-ssh-directory", "git-commit-signing", None),
        ("gcp-os-login-profile", "ssh-authentication", "registry"),
        ("gitlab-project", "ssh-authentication", "provisioning"),
    ],
)
def test_inventory_rejects_conflicting_registration(kind, feature, source):
    key = use([], [product("service", feature)], "ssh")
    if source:
        key["keyRegistration"] = {"sourceKind": source}
    with pytest.raises(SystemExit, match=f"u1.*{kind}.*(feature|sourceKind)"):
        assessor().cbom(key, TARGET | {"kind": kind})
