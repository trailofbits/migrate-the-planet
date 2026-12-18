import json

import findings
import pytest
import reconcile

DEFAULTS = "roles/strongswan/defaults/main.yml"
ECDH = {"name": "ECDH secp384r1", "family": "ECDH", "primitive": "key-agreement", "operation":
        "configure", "parameters": {"curve": "secp384r1"}, "condition": None}  # fmt: skip
AES = {"name": "AES-256-GCM", "family": "AES", "primitive": "aead", "operation": "encrypt",
       "parameters": {"keyBits": 256}, "condition": None}  # fmt: skip
RSA = {"name": "RSA-4096", "family": "RSA", "primitive": "signature", "operation": "generate-key",
       "parameters": {"keyBits": 4096}, "condition": None}  # fmt: skip


def system(name: str, feature: str = "ike-key-exchange", supports: dict | None = None) -> dict:
    return {"kind": "product", "name": name, "feature": feature, "version": "unknown",
            "supports": supports}  # fmt: skip


def evidence(id: str, location: str, line: int, excerpt: str) -> dict:
    return {"id": id, "location": location, "line": line, "excerpt": excerpt}


def use(id: str, title: str, algorithms: list, systems: list, rows: list) -> dict:
    return {
        "id": id,
        "title": title,
        "description": f"{title} as reviewed in `{rows[0]['location']}`.",
        "assetType": "protocol",
        "protocol": "ike",
        "choice": "configuration",
        "algorithms": algorithms,
        "systems": systems,
        "location": {"kind": "path", "values": list(dict.fromkeys(r["location"] for r in rows))},
        "evidence": rows,
    }


def algo_uses() -> list[dict]:
    """The IKE proposal as three per-file reviews reported it, plus unrelated neighbours."""
    proposal = "ike: aes256gcm16-prfsha512-ecp384!"
    return [
        use("algo-1", "Server IKE SA proposal", [AES, ECDH], [system("strongSwan")], [
            evidence("e1", DEFAULTS, 12, proposal),
            evidence("e2", "roles/strongswan/templates/ipsec.conf.j2", 5, "ike={{ ike }}"),
        ]),
        use("algo-2", "IKE proposal (server and clients)", [ECDH], [
            system("strongSwan", supports={"algorithms": ["ECP384"], "evidence": ["e4"]}),
        ], [
            evidence("e3", "roles/strongswan/templates/client_ipsec.conf.j2", 7, "ike={{ ike }}"),
            evidence("e4", DEFAULTS, 12, proposal),
        ]),
        use("algo-3", "Apple client IKE parameters", [ECDH], [
            system("Apple iOS/macOS IKEv2 client"),
        ], [
            evidence("e5", "roles/mobileconfig/templates/mobileconfig.j2", 40, "<string>ECP384"),
            evidence("e6", "roles/strongswan/templates/client_ipsec.conf.j2", 7, "ike={{ ike }}"),
        ]),
        use("algo-4", "CA key generation", [RSA], [system("strongSwan", "certificate-signature")], [
            evidence("e7", DEFAULTS, 12, proposal),
        ]),
        use("algo-5", "Plugin selection A", [], [], [evidence("e8", "openssl.yml", 3, "load")]),
        use("algo-6", "Plugin selection B", [], [], [evidence("e9", "openssl.yml", 3, "load")]),
        use("algo-7", "Unknown key", [], [], [evidence("e10", DEFAULTS, 12, proposal)]),
    ]  # fmt: skip


def titles(groups: list[list[dict]]) -> list[list[str]]:
    return [[use["id"] for use in group] for group in groups]


def test_clusters_share_a_line_and_an_algorithm():
    assert titles(reconcile.clusters(algo_uses())) == [
        ["algo-1", "algo-2", "algo-3", "algo-7"],
        ["algo-4"],
        ["algo-5", "algo-6"],
    ]


def input_of(prompt: bytes) -> dict:
    return json.loads(prompt.split(b"Input (JSON):\n", 1)[1])


def merge_host(answer):
    def host(prompt: bytes) -> object:
        data = input_of(prompt)
        if "names" in data:
            return {"names": {name: name for name in data["names"]}}
        assert {row["id"] for row in data["evidence"]} == {"e1", "e2", "e3", "e5"}
        return answer(data) if callable(answer) else answer

    return host


def answer(
    sources: list[str],
    title: str,
    evidence: list[str],
    locations: list[str] | None = None,
    systems: list[int] | None = None,
) -> dict:
    return {
        "sources": sources,
        "title": title,
        "description": f"{title}.",
        "evidence": evidence,
        "locations": locations or [DEFAULTS],
        "systems": [0] if systems is None else systems,
    }


def ike_cluster() -> list[dict]:
    return algo_uses()[:3]


APPLE = "roles/mobileconfig/templates/mobileconfig.j2"


def test_merge_input_lists_candidate_systems_by_index():
    seen = {}

    def answer_for(data):
        seen.update(data)
        return {"uses": [answer(["algo-1", "algo-2", "algo-3"], "T", ["e1"])]}

    reconcile.merge(ike_cluster(), merge_host(answer_for))
    assert seen["systems"] == [
        {"index": 0, "kind": "product", "name": "strongSwan", "feature": "ike-key-exchange"},
        {"index": 1, "kind": "product", "name": "Apple iOS/macOS IKEv2 client",
         "feature": "ike-key-exchange"},
    ]  # fmt: skip
    assert [use["systems"] for use in seen["uses"]] == [[0], [0], [1]]


def test_merge_maps_different_kinds_of_the_same_system_to_one_candidate():
    path = "roles/dns/templates/dnscrypt-proxy/sources.toml.j2"
    product = system("Minisign", "signature")
    support = {"algorithms": ["Ed25519"], "evidence": ["e2"]}
    protocol = {**product, "kind": "protocol", "supports": support}
    cluster = [
        use("algo-1", "Resolver key", [], [product], [evidence("e1", path, 12, "minisign_key")]),
        use("algo-2", "List signature", [], [protocol], [evidence("e2", path, 12, "minisign_key")]),
    ]

    def host(prompt: bytes) -> dict:
        data = input_of(prompt)
        assert len(data["systems"]) == 1
        assert [row["systems"] for row in data["uses"]] == [[0], [0]]
        return {"uses": [answer(["algo-1", "algo-2"], "Resolver list", ["e1"], [path])]}

    [merged] = reconcile.merge(cluster, host)
    assert merged["systems"] == [{**protocol, "supports": {**support, "evidence": ["e1"]}}]


def test_merge_combines_systems_evidence_and_supports():
    reply = {
        "uses": [
            answer(
                ["algo-1", "algo-2", "algo-3"],
                "IKE SA proposal",
                ["e1", "e5"],
                locations=[DEFAULTS, APPLE],
                systems=[0, 1],
            )  # fmt: skip
        ]
    }
    [merged] = reconcile.merge(ike_cluster(), merge_host(reply))
    assert merged["title"] == "IKE SA proposal"
    assert merged["algorithms"] == [AES, ECDH]
    assert merged["systems"] == [
        system("strongSwan", supports={"algorithms": ["ECP384"], "evidence": ["e1"]}),
        system("Apple iOS/macOS IKEv2 client"),
    ]
    assert [row["id"] for row in merged["evidence"]] == ["e1", "e5"]
    assert merged["location"]["values"] == [DEFAULTS, APPLE]


def test_merge_picks_systems_per_use():
    """The model's choice wins over the union of the sources' systems."""
    reply = {"uses": [answer(["algo-1", "algo-2", "algo-3"], "IKE", ["e1"], systems=[1])]}
    [merged] = reconcile.merge(ike_cluster(), merge_host(reply))
    assert merged["systems"] == [system("Apple iOS/macOS IKEv2 client")]


@pytest.mark.parametrize("systems", [[], [2]], ids=["none", "out-of-range"])
def test_invalid_systems_choice_falls_back_to_the_union(systems):
    reply = {"uses": [answer(["algo-1", "algo-3"], "IKE", ["e2"], systems=systems),
                      answer(["algo-2"], "Client IKE", ["e3"])]}  # fmt: skip
    merged, _ = reconcile.merge(ike_cluster(), merge_host(reply))
    assert merged["systems"] == [system("strongSwan"), system("Apple iOS/macOS IKEv2 client")]


def test_location_must_be_cited_by_the_merged_use():
    reply = {"uses": [answer(["algo-1", "algo-2", "algo-3"], "IKE", ["e2"], locations=[APPLE])]}
    [merged] = reconcile.merge(ike_cluster(), merge_host(reply))
    assert merged["location"]["values"] == ["roles/strongswan/templates/ipsec.conf.j2"]


def test_overlong_merge_description_gets_feedback():
    prompts = []

    def host(prompt: bytes) -> object:
        data = input_of(prompt)
        prompts.append(data)
        row = answer(["algo-1", "algo-2", "algo-3"], "IKE", ["e1"])
        if len(prompts) == 1:
            row["description"] = "word " * 70
        return {"uses": [row]}

    [merged] = reconcile.merge(ike_cluster(), host)
    assert merged["description"] == "IKE."
    assert "is too long" in prompts[1]["feedback"]


def test_merge_may_split_a_cluster():
    reply = {
        "uses": [
            answer(["algo-1", "algo-2"], "Server", ["e2"]),
            answer(["algo-3"], "Apple", ["e5"], locations=[APPLE], systems=[1]),
        ]
    }
    server, apple = reconcile.merge(ike_cluster(), merge_host(reply))
    assert [row["id"] for row in server["evidence"]] == ["e2", "e1"]  # e1 backs `supports`
    assert apple["systems"] == [system("Apple iOS/macOS IKEv2 client")]


def raises(error):
    def host(prompt: bytes):
        raise error

    return host


@pytest.mark.parametrize(
    "host",
    [
        merge_host({"uses": [answer(["algo-1", "algo-2", "algo-3"], "T", ["e99"])]}),
        merge_host({"uses": [answer(["algo-1"], "T", ["e1"])]}),
        raises(ValueError("not JSON")),
        raises(reconcile.model_host.HostTimeout("claude exceeded its 10-minute timeout")),
    ],
    ids=["unknown-evidence", "uncovered-source", "not-json", "timeout"],
)
def test_invalid_merge_keeps_the_uses_and_records_a_gap(host):
    cluster = ike_cluster()
    uses, gap = reconcile.attempt(cluster, host)
    assert uses == cluster
    assert gap is not None
    assert gap["location"] == f"{DEFAULTS}:12"
    assert gap["reason"].startswith("3 uses sharing this line not merged")


def test_failing_host_stops_the_merge():
    with pytest.raises(reconcile.model_host.HostError, match="credits"):
        reconcile.attempt(ike_cluster(), raises(reconcile.model_host.HostError("credits")))


def names_host(mapping: dict):
    def host(prompt: bytes) -> object:
        data = input_of(prompt)
        if "names" in data:
            return {"names": {name: mapping.get(name, name) for name in data["names"]}}
        if "evidence" not in data:
            return {"groups": []}
        everything = [use["id"] for use in data["uses"]]
        first = data["evidence"][0]
        every = [row["index"] for row in data["systems"]]
        return {"uses": [answer(everything, "Merged", [first["id"]], [first["location"]], every)]}

    return host


def test_reconcile_canonicalizes_names_merges_and_renumbers():
    uses = algo_uses()
    uses[0]["systems"].append(system("Apple iOS/macOS"))
    host = names_host({"Apple iOS/macOS": "Apple iOS and macOS",
                       "Apple iOS/macOS IKEv2 client": "Apple iOS and macOS"})  # fmt: skip
    result, gaps = reconcile.reconcile(uses, "trailofbits/algo", "algo", 2, host)
    assert gaps == []
    # "Unknown key" shares the IKE proposal's line, so it is merged with that cluster.
    assert [use["title"] for use in result] == ["Merged", "CA key generation", "Merged"]
    assert [use["id"] for use in result] == ["algo-1", "algo-2", "algo-3"]
    assert result[0]["systems"] == [
        system("strongSwan", supports={"algorithms": ["ECP384"], "evidence": ["e1"]}),
        system("Apple iOS and macOS"),
    ]
    ids = [row["id"] for use in result for row in use["evidence"]]
    assert ids == [f"e{n}" for n in range(1, len(ids) + 1)]


def test_invalid_name_reply_keeps_names_and_records_a_gap():
    def host(prompt: bytes) -> object:
        data = input_of(prompt)
        if "names" in data:
            return {"names": {"strongSwan": "strongSwan"}}
        return names_host({})(prompt)

    result, gaps = reconcile.reconcile(algo_uses(), "trailofbits/algo", "algo", 1, host)
    assert gaps[0]["location"] == "trailofbits/algo"
    assert gaps[0]["reason"].startswith("system names not canonicalized")
    assert "Apple iOS/macOS IKEv2 client" in {s["name"] for u in result for s in u["systems"]}


@pytest.mark.parametrize(
    ("name", "family", "parameters", "expected"),
    [
        ("P-384", "unknown", {}, "secp384r1"),
        ("nistp384", "unknown", {}, "secp384r1"),
        ("secp384r1", "ECDSA", {}, "ECDSA secp384r1"),
        ("ECDSA P-384 (secp384r1)", "ECDSA", {}, "ECDSA secp384r1"),
        ("ECDSA", "ECDSA", {"curve": "P-256"}, "ECDSA secp256r1"),
        ("ECP384", "ECDH", {}, "ECDH secp384r1"),
        ("prime256v1", "ECDH", {}, "ECDH secp256r1"),
        ("curve25519", "ECDH", {}, "X25519"),
        ("ed25519", "EdDSA", {}, "Ed25519"),
        ("RSA 4096", "RSA", {}, "RSA-4096"),
        ("RSA", "RSA", {"keyBits": 2048}, "RSA-2048"),
        ("mlkem768", "ML-KEM", {}, "ML-KEM-768"),
        ("mldsa65", "ML-DSA", {}, "ML-DSA-65"),
        ("PRF-HMAC-SHA512", "unknown", {}, "PRF-HMAC-SHA-512"),
        ("SHA2-512", "SHA-2", {}, "SHA2-512"),
        ("pbeWithSHA1And3-KeyTripleDES-CBC", "3DES", {}, "pbeWithSHA1And3-KeyTripleDES-CBC"),
        ("AES-256-GCM", "AES", {}, "AES-256-GCM"),
        ("secp256k1", "ECDSA", {}, "secp256k1"),
    ],
)
def test_naming_scheme(name, family, parameters, expected):
    assert findings.name({"name": name}, family, parameters) == expected


def test_algorithm_sets_the_secg_curve_parameter():
    row = {"name": "ECDSA P-384", "family": "unknown", "primitive": "signing",
           "operation": "sign", "parameters": {"curve": "P-384"}, "condition": None}  # fmt: skip
    assert findings.algorithm(row) == {
        "name": "ECDSA secp384r1", "identifier": None, "family": "ECDSA",
        "primitive": "signature", "operation": "sign", "parameters": {"curve": "secp384r1"},
        "condition": None,
    }  # fmt: skip


def test_clusters_compare_algorithm_families():
    """RSA and RSA-4096 at the same line are one key, as in Algo's SSH tunnel findings."""
    tasks = "roles/ssh_tunneling/tasks/main.yml"
    bare = {**RSA, "name": "RSA", "parameters": {}}
    uses = [
        use("algo-1", "SSH tunnel user key generation", [bare], [],
            [evidence("e1", tasks, 68, "openssl_privatekey:")]),
        use("algo-2", "SSH tunnel user key and authentication", [RSA], [],
            [evidence("e2", tasks, 68, "openssl_privatekey:")]),
    ]  # fmt: skip
    assert titles(reconcile.clusters(uses)) == [["algo-1", "algo-2"]]


def test_failed_merge_request_is_restarted():
    good = merge_host({"uses": [answer(["algo-1", "algo-2", "algo-3"], "IKE", ["e1"])]})
    failures = [ValueError("not JSON"), reconcile.model_host.HostTimeout("timed out")]

    def host(prompt: bytes):
        if failures:
            raise failures.pop(0)
        return good(prompt)

    uses, gap = reconcile.attempt(ike_cluster(), host)
    assert gap is None and len(uses) == 1


def test_uses_one_change_fixes_merge_across_clusters():
    def host(prompt: bytes) -> object:
        data = input_of(prompt)
        if "evidence" not in data and "names" not in data:
            ids = [use["id"] for use in data["uses"] if use["title"] != "CA key generation"]
            return {"groups": [ids]}
        return names_host({})(prompt)

    result, gaps = reconcile.reconcile(algo_uses(), "trailofbits/algo", "algo", 1, host)
    assert gaps == []
    assert sorted(use["title"] for use in result) == ["CA key generation", "Merged"]
