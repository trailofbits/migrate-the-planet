import importlib.util
import json
import subprocess
from pathlib import Path

import callgraph
import collect
import findings
import leads
import pytest
import reconcile
import review
import review_trace

# Fixture commits must not depend on the user's git identity or commit signing.
COMMIT = ("-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "commit")


FILES = {
    "roles/ca/tasks/main.yml": (
        "- name: Generate the CA key\n"
        "  community.crypto.openssl_privatekey:\n"
        "    path: /etc/ipsec.d/private/cakey.pem\n"
        "    type: ECC\n"
        "    curve: secp384r1\n"
    ),
    "ipsec.conf": "conn rw\n    keyexchange=ikev2\n    ike=aes256gcm16-prfsha384-ecp384!\n",
    "sign.py": (
        "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
        "\n\n"
        "def sign(data):\n"
        "    key = Ed25519PrivateKey.generate()\n"
        "    return key.sign(data)\n"
    ),
}
STRONGSWAN_CA = {
    "kind": "product",
    "name": "strongSwan",
    "feature": "certificate-signature",
    "version": "unknown",
    "supports": None,
}
STRONGSWAN_IKE = {
    "kind": "product",
    "name": "strongSwan",
    "feature": "ike-key-exchange",
    "version": "unknown",
    "supports": {"algorithms": ["ECP384", "ECP521"], "evidence": ["c1"]},
}


def git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
        env=collect.GIT_ENV,
    ).stdout.strip()


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    root = tmp_path / "algo"
    for path, text in FILES.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text)
    git(root.parent, "init", "--quiet", str(root))
    git(root, "add", ".")
    git(root, *COMMIT, "--quiet", "-m", "fixture")
    return root


def use(title: str, description: str, evidence: list, **fields) -> dict:
    return {
        "title": title,
        "description": description,
        "assetType": "algorithm",
        "protocol": "unknown",
        "choice": "code",
        "algorithms": [],
        "systems": [],
        "evidence": evidence,
        "locations": [evidence[0]["path"]],
        **fields,
    }


def row(name: str, family: str, primitive: str, operation: str, **parameters) -> dict:
    return {"name": name, "family": family, "primitive": primitive, "operation": operation,
            "parameters": parameters, "condition": None}  # fmt: skip


def cite(number: int, path: str, line: int, excerpt: str) -> dict:
    return {"id": f"c{number}", "path": path, "line": line, "excerpt": excerpt}


def answer(path: str, ids: list[str]) -> dict:
    """Canned answers per file, including bad citations and unresolved or missing leads."""
    if path == "roles/ca/tasks/main.yml":
        ca = use(
            "CA certificate signing key generation",
            "The strongSwan role generates a secp384r1 CA signing key.",
            [cite(1, path, 5, "curve:   secp384r1"), cite(2, path, 4, "type: RSA")],
            assetType="private-key",
            protocol="X.509",
            algorithms=[row("secp384r1", "ecdsa", "signing", "keygen", curve="P-384")],
            systems=[STRONGSWAN_CA],
        )
        return {"leads": [{"id": i, "status": "used", "reason": "CA key"} for i in ids],
                "uses": [ca]}  # fmt: skip
    if path == "ipsec.conf":
        ike = use(
            "Server IKE SA key agreement",
            "The strongSwan server proposes the ECP384 group for IKE SA key agreement.",
            [cite(1, path, 3, "ike=aes256gcm16-prfsha384-ecp384!")],
            protocol="IKEv2",
            locations=["roles/ca/tasks/main.yml", "README.md"],
            algorithms=[
                row("aes256gcm16", "AES", "aead", "encrypt", keyBits=256),
                row("PRF-HMAC-SHA384", "unknown", "kdf", "derive-key"),
                row("ECP384", "unknown", "key-agree", "configure", curve="secp384r1"),
            ],
            systems=[STRONGSWAN_IKE],
        )
        ghost = use("Ghost use", "A use cited past the end.", [cite(1, path, 99, "esp=")])
        return {"leads": [{"id": i, "status": "used", "reason": "IKE"} for i in ids],
                "uses": [ike, ghost]}  # fmt: skip
    signing = use(
        "Ed25519 message signing",
        "The helper signs data with a freshly generated Ed25519 key.",
        [cite(1, path, 6, "key.sign(data)"), cite(2, path, 5, "Ed25519PrivateKey.generate()")],
        protocol="none",
        algorithms=[row("Ed25519", "unknown", "signature", "sign")],
    )
    rows = [{"id": ids[0], "status": "unresolved", "reason": "Which caller supplies data?"}]
    return {"leads": rows, "uses": [signing]}


def fake_host(prompt: bytes) -> dict:
    state = json.loads(prompt.split(b"Input (JSON):\n", 1)[1])
    path = state["leads"][0]["path"]
    if not state["inspections"]:
        return {"inspect": [{"action": "read", "path": path, "start": 1, "end": 10}],
                "notes": "Read the file."}  # fmt: skip
    assert state["inspections"][0]["lines"][0]["line"] == 1
    by_path: dict[str, list[str]] = {}
    for lead in state["leads"]:
        by_path.setdefault(lead["path"], []).append(lead["id"])
    replies = [answer(path, ids) for path, ids in by_path.items()]
    return {key: [row for reply in replies for row in reply[key]] for key in ("leads", "uses")}


def fake_graph(files: dict[str, list[str]]) -> callgraph.Graph:
    location = {"file_path": "/s/sign.py", "start_line": 5, "end_line": 5}
    snapshot = {
        "nodes": {
            "sign:sign": {"kind": "function", "name": "sign",
                          "location": {**location, "start_line": 4, "end_line": 6}},
            "proxy:generate": {"kind": "proxy", "name": "ed25519.Ed25519PrivateKey.generate"},
        },
        "edges": [{"source_id": "sign:sign", "target_id": "proxy:generate", "kind": "calls",
                   "location": location}],
        "call_sites": {"1": {"caller_id": "sign:sign", "location": location}},
    }  # fmt: skip
    return callgraph.Graph(snapshot, "/s/")


def names_host(prompt: bytes) -> dict:
    data = json.loads(prompt.split(b"Input (JSON):\n", 1)[1])
    if "names" not in data:
        return {"groups": []}  # no uses that one change fixes across clusters
    return {"names": {name: name for name in data["names"]}}


@pytest.fixture
def offline(monkeypatch):
    monkeypatch.setattr(review, "ask", fake_host)
    monkeypatch.setattr(reconcile, "ask", names_host)
    monkeypatch.setattr(callgraph, "build", fake_graph)


def run(tmp_path: Path, target: dict) -> dict:
    target_file = tmp_path / "target.json"
    target_file.write_text(json.dumps(target))
    document, record = collect.collect(target_file, jobs=2)
    collect.FINDINGS.validate(document)
    review_trace.TRACE.validate(record)
    return document


def local_target(root: Path) -> dict:
    return {"id": "algo", "kind": "github-repository", "repository": "trailofbits/algo",
            "path": root.name}  # fmt: skip


def by_title(document: dict) -> dict:
    return {row["title"]: row for row in document["uses"]}


def test_local_checkout_findings(tmp_path, repository, offline):
    document = run(tmp_path, local_target(repository))
    assert document["target"] == {
        "id": "algo",
        "kind": "github-repository",
        "name": "trailofbits/algo",
        "revision": git(repository, "rev-parse", "HEAD"),
        "members": None,
    }
    uses = by_title(document)
    assert set(uses) == {
        "CA certificate signing key generation",
        "Server IKE SA key agreement",
        "Ed25519 message signing",
    }
    ca = uses["CA certificate signing key generation"]
    assert ca["description"] == "The strongSwan role generates a secp384r1 CA signing key."
    assert ca["systems"] == [STRONGSWAN_CA]
    assert (ca["assetType"], ca["protocol"]) == ("related-crypto-material", "x509")
    assert ca["algorithms"] == [
        {"name": "ECDSA secp384r1", "identifier": None, "family": "ECDSA", "primitive": "signature",
         "operation": "generate-key", "parameters": {"curve": "secp384r1"}, "condition": None}
    ]  # fmt: skip
    assert [e["excerpt"] for e in ca["evidence"]] == ["curve:   secp384r1"]
    ike = uses["Server IKE SA key agreement"]
    assert ike["protocol"] == "ike"
    assert [
        (a["name"], a["family"], a["primitive"], a["operation"]) for a in ike["algorithms"]
    ] == [
        ("aes256gcm16", "AES", "aead", "encrypt"),
        ("PRF-HMAC-SHA-384", "unknown", "kdf", "derive-key"),
        ("ECDH secp384r1", "ECDH", "key-agreement", "configure"),
    ]
    assert ike["systems"][0]["supports"] == {
        "algorithms": ["ECP384", "ECP521"],
        "evidence": [ike["evidence"][0]["id"]],
    }
    signing = uses["Ed25519 message signing"]
    assert signing["algorithms"][0]["family"] == "EdDSA"
    assert [use["id"] for use in document["uses"]] == ["algo-1", "algo-2", "algo-3"]
    assert signing["location"] == {"kind": "path", "values": ["sign.py"]}
    assert ca["location"]["values"] == ["roles/ca/tasks/main.yml"]
    # Neither chosen location is cited by the IKE use, so the operative citation's path stands.
    assert ike["location"]["values"] == ["ipsec.conf"]


def test_standalone_local_checkout_has_its_own_kind(tmp_path, repository, offline):
    target = {
        "id": "app",
        "kind": "local-repository",
        "repository": "My App",
        "path": repository.name,
    }
    document = run(tmp_path, target)
    assert document["target"]["kind"] == "local-repository"
    assert document["target"]["name"] == "My App"
    assert document["target"]["revision"] == git(repository, "rev-parse", "HEAD")
    assert document["uses"]


@pytest.mark.parametrize(
    ("chosen", "cited", "expected"),
    [
        (["b.yml", "a.yml"], ["a.yml", "b.yml", "c.yml"], ["b.yml", "a.yml"]),
        (["x.yml", "c.yml"], ["a.yml", "b.yml", "c.yml"], ["c.yml"]),
        (["x.yml"], ["a.yml", "b.yml"], ["a.yml"]),
        (["a.yml", "a.yml"], ["a.yml"], ["a.yml"]),
    ],
)
def test_locations_are_cited_paths_or_the_operative_one(chosen, cited, expected):
    assert findings.locations(chosen, cited) == expected


def test_bad_citations_and_open_leads_become_gaps(tmp_path, repository, offline):
    gaps = {
        gap["location"]: gap["reason"] for gap in run(tmp_path, local_target(repository))["gaps"]
    }
    assert gaps["roles/ca/tasks/main.yml:4"].startswith("citation does not match the file")
    assert gaps["ipsec.conf:99"].startswith("use dropped")
    assert gaps["sign.py:1"] == "Which caller supplies data?"
    assert any(r.startswith("lead not reviewed") for r in gaps.values())
    assert not any("Trailmark" in r for r in gaps.values())


def test_trailmark_call_site_is_a_lead(repository, offline):
    found, graph = leads.find(collect.text_files(repository))
    reasons = {(lead["path"], lead["line"]): lead["reasons"] for lead in found}
    assert graph is not None
    assert "call:Ed25519PrivateKey.generate" in reasons[("sign.py", 5)]
    assert {"text:aes", "text:ecp", "text:ike", "text:p384"} <= set(reasons[("ipsec.conf", 3)])


def test_missing_trailmark_is_a_gap(tmp_path, repository, offline, monkeypatch):
    monkeypatch.setattr(callgraph, "build", lambda files: None)
    gaps = run(tmp_path, local_target(repository))["gaps"]
    assert {"location": "trailofbits/algo", "reason": leads_gap()} in gaps


def leads_gap() -> str:
    return "Trailmark is not installed; leads come from the text scan only"


def test_fetch_from_clone_url(tmp_path, repository, offline, monkeypatch):
    monkeypatch.setattr(collect, "clone_url", lambda repo: repository.as_uri())
    target = {"id": "algo", "kind": "github-repository", "repository": "trailofbits/algo"}
    document = run(tmp_path, target)
    assert document["target"]["revision"] == git(repository, "rev-parse", "HEAD")
    assert len(document["uses"]) == 3


def test_dirty_checkout_is_rejected(tmp_path, repository, offline):
    (repository / "ipsec.conf").write_text("conn changed\n")
    with pytest.raises(SystemExit, match="uncommitted"):
        run(tmp_path, local_target(repository))


def test_ref_must_match_local_head(tmp_path, repository, offline):
    git(repository, *COMMIT, "--quiet", "--allow-empty", "-m", "second")
    with pytest.raises(SystemExit, match="not the checked-out HEAD"):
        run(tmp_path, {**local_target(repository), "ref": "HEAD~1"})


def test_invalid_replies_get_feedback_until_the_turn_limit(repository):
    files = collect.text_files(repository)
    lead = {"id": "L1", "path": "ipsec.conf", "line": 3, "text": "ike=", "reasons": ["text:ike"],
            "role": "config"}  # fmt: skip
    prompts = []

    def host(prompt: bytes) -> dict:
        prompts.append(json.loads(prompt.split(b"Input (JSON):\n", 1)[1]))
        return {"uses": "not a list"}

    [(batch, result, _)] = review.review([lead], review.Workspace(files), 1, host)
    assert batch["leads"] == [lead] and "failed 4 times; the last time: no valid answer" in result
    # Each of the 1 + RETRIES runs of the batch uses every turn.
    assert len(prompts) == (1 + review.model_host.RETRIES) * review.TURNS
    assert "feedback" in prompts[-1]


def test_overlong_description_gets_feedback(repository):
    files = collect.text_files(repository)
    lead = {"id": "L1", "path": "ipsec.conf", "line": 3, "text": "ike=", "reasons": ["text:ike"],
            "role": "config"}  # fmt: skip
    long = use("IKE", "word " * 70, [cite(1, "ipsec.conf", 3, "ike=")])
    short = {**long, "description": "The server proposes ECP384 for IKE key agreement."}
    replies, prompts = [long, short], []

    def host(prompt: bytes) -> dict:
        prompts.append(json.loads(prompt.split(b"Input (JSON):\n", 1)[1]))
        return {"leads": [{"id": "L1", "status": "used", "reason": "IKE"}],
                "uses": [replies[len(prompts) - 1]]}  # fmt: skip

    [(_, result, _)] = review.review([lead], review.Workspace(files), 1, host)
    assert result["uses"] == [short]
    assert "is too long" in prompts[1]["feedback"]


def test_prompts_show_the_description_style():
    bad = "is base64-embedded via `PayloadContentCA`"
    for guide in (review.GUIDE, reconcile.MERGE_GUIDE):
        text = " ".join(guide.decode().split())
        assert 'Good: "Linux and Apple VPN clients trust the self-signed secp384r1 CA' in text
        assert bad.replace("is ", "") in text and "(`rightauth=pubkey`)" in text
        assert "`locations`" in text


def test_failing_model_host_stops_the_review(repository):
    files = collect.text_files(repository)
    lead = {"id": "L1", "path": "ipsec.conf", "line": 3, "text": "ike=", "reasons": ["text:ike"],
            "role": "config"}  # fmt: skip

    def host(prompt: bytes) -> dict:
        raise review.HostError("Codex review failed (exit 1); out of credits")

    with pytest.raises(review.HostError, match="out of credits"):
        review.review([lead], review.Workspace(files), 1, host)


@pytest.mark.parametrize(
    ("row", "primitive", "expected"),
    [
        ({"name": "X25519", "family": "unknown"}, "key-agreement", "ECDH"),
        ({"name": "secp384r1", "family": "unknown"}, "signature", "ECDSA"),
        ({"name": "prime256v1", "family": "unknown"}, "key-agreement", "ECDH"),
        ({"name": "RSA-2048", "family": "unknown"}, "signature", "RSA"),
        ({"name": "anything", "family": "rsassa_pss"}, "signature", "RSASSA-PSS"),
        ({"name": "SHA-256", "family": "unknown"}, "hash", "SHA-2"),
        ({"name": "modp2048", "family": "unknown"}, "key-agreement", "FFDH"),
        ({"name": "Kyber768", "family": "unknown"}, "kem", "ML-KEM"),
        ({"name": "Blorp", "family": "unknown"}, "signature", "unknown"),
    ],
)
def test_family_mapping(row, primitive, expected):
    assert findings.family(row, primitive) == expected


@pytest.mark.parametrize(
    ("spelling", "names", "expected"),
    [
        ("pke", findings.PRIMITIVES, "public-key-encryption"),
        ("drbg", findings.PRIMITIVES, "rng"),
        ("KDF", findings.PRIMITIVES, "kdf"),
        ("digest", findings.OPERATIONS, "hash"),
        ("keyderive", findings.OPERATIONS, "derive-key"),
        ("TLS 1.3", findings.PROTOCOLS, "tls"),
        ("OpenPGP", findings.PROTOCOLS, "openpgp"),
        ("WireGuard", findings.PROTOCOLS, "wireguard"),
        ("carrier pigeon", findings.PROTOCOLS, "unknown"),
    ],
)
def test_vocabulary_mapping(spelling, names, expected):
    assert findings.lookup(spelling, names) == expected


@pytest.mark.skipif(importlib.util.find_spec("trailmark") is None, reason="Trailmark not installed")
def test_real_trailmark_finds_python_call(repository):
    graph = callgraph.build(collect.text_files(repository))
    assert any(site["path"] == "sign.py" and site["line"] == 6 for site in graph.sites)
    assert graph.enclosing("sign.py", 6) == {"kind": "function", "name": "sign", "line": 4}


def test_timed_out_batch_is_reported_not_raised(repository):
    files = collect.text_files(repository)
    lead = {"id": "L1", "path": "ipsec.conf", "line": 3, "text": "ike=", "reasons": ["text:ike"],
            "role": "config"}  # fmt: skip

    def host(prompt: bytes) -> dict:
        raise review.model_host.HostTimeout("codex exceeded its 10-minute timeout")

    [(batch, result, _)] = review.review([lead], review.Workspace(files), 1, host)
    assert batch["leads"] == [lead] and "timeout" in result


def test_failed_fetch_reports_git_error(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(collect, "clone_url", lambda repository: str(tmp_path / "missing.git"))
    target = tmp_path / "target.json"
    target.write_text(json.dumps({"id": "x", "kind": "github-repository", "repository": "o/x"}))
    out = tmp_path / "findings.json"
    monkeypatch.setattr("sys.argv", ["collect.py", "--target", str(target), "--out", str(out)])
    assert collect.main() == 1
    error = capsys.readouterr().err
    assert "error: `fetch --quiet` failed:" in error and "Traceback" not in error
    assert not out.exists()


@pytest.mark.parametrize(
    ("text", "kept"),
    [
        ("Calls `Ed25519PrivateKey.generate()` in `sign.py`.",
         "Calls `Ed25519PrivateKey.generate()` in `sign.py`."),
        ("The **strongSwan** role sets `ciphers.defaults.ike`.",
         "The strongSwan role sets `ciphers.defaults.ike`."),
        ("See [the role](https://example.com/role) and `__init__`.",
         "See the role and `__init__`."),
        ("Reads `PRIVATE_KEY` and *the* `key_size`.", "Reads `PRIVATE_KEY` and the `key_size`."),
        ("Uses snake_case_name and 2 * 3.", "Uses snake_case_name and 2 * 3."),
    ],
)  # fmt: skip
def test_descriptions_keep_only_inline_code(text, kept):
    assert findings.inline_code_only(text) == kept


def test_titles_are_plain():
    assert findings.plain_title("**IKE** proposal in `ipsec.conf`") == "IKE proposal in ipsec.conf"


def lead_at(number: int, path: str, *terms: str) -> dict:
    reasons = [f"text:{term}" for term in terms or ("x25519",)]
    return {"id": f"L{number}", "path": path, "line": number, "text": "", "reasons": reasons,
            "role": leads.role(path)}  # fmt: skip


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("roles/wireguard/templates/client.conf.j2", "roles/wireguard"),
        ("playbooks/roles/ca/tasks/main.yml", "playbooks/roles/ca"),
        ("library/x25519_pubkey.py", "library"),
        ("main.yml", "."),
    ],
)
def test_components_are_roles_or_directories(path, expected):
    assert review.component(path) == expected


def test_batches_follow_components_and_keep_files_whole():
    rows = [lead_at(n, "roles/wireguard/tasks/main.yml") for n in range(1, 31)]
    rows += [lead_at(n, "roles/wireguard/templates/client.conf.j2") for n in range(31, 46)]
    rows += [lead_at(46, "roles/dns/tasks/main.yml"), lead_at(47, "roles/dns/defaults/main.yml")]
    rows += [lead_at(n, "library/big.py") for n in range(100, 190)]
    groups = review.batches(rows)
    shapes = [(batch["components"], len(batch["leads"])) for batch in groups]
    assert shapes == [
        (["library"], 40),
        (["library"], 40),
        (["library"], 10),
        (["roles/dns", "roles/wireguard"], 32),
        (["roles/wireguard"], 15),
    ]


def test_docs_and_tests_are_hints_not_batches():
    rows = [lead_at(1, "roles/strongswan/defaults/main.yml", "ecp", "aes")]
    rows += [lead_at(2, "docs/ipsec.md", "ecp"), lead_at(3, "docs/ipsec.md", "ike")]
    rows += [lead_at(4, "tests/test_wg.py", "x25519")]
    [batch] = review.batches(rows)
    assert [lead["id"] for lead in batch["leads"]] == ["L1"]
    assert batch["hints"] == [{"path": "docs/ipsec.md", "lines": [2, 3], "terms": ["ecp", "ike"]}]


def test_loop_sends_fresh_results_drops_repeats_and_demands_a_final_answer(repository):
    files = collect.text_files(repository)
    read = {"action": "read", "path": "ipsec.conf", "start": 1, "end": 3}
    search = {"action": "search", "text": "ike="}
    prompts = []

    def host(prompt: bytes) -> dict:
        prompts.append(json.loads(prompt.split(b"Input (JSON):\n", 1)[1]))
        requests = [read] if len(prompts) == 1 else [read, search]
        return {"inspect": requests, "notes": f"turn {len(prompts)}"}

    [(batch, result, turns)] = review.review(
        [lead_at(3, "ipsec.conf")], review.Workspace(files), 1, host
    )
    # The trace keeps the turns of each of the 1 + RETRIES runs; the checks below use the first.
    assert "failed 4 times; the last time: no valid answer" in result
    assert len(turns) == (1 + review.model_host.RETRIES) * review.TURNS
    second, third, last = prompts[1], prompts[2], prompts[-1]
    assert second["notes"] == "turn 1" and [r["request"] for r in second["inspections"]] == [read]
    assert third["inspections"][0] == {"request": read, "error": "already served on turn 1"}
    assert third["inspections"][1]["results"][0]["line"] == 3
    assert [row["request"] for row in third["inspected"]] == [read, search]
    assert "remainingTurns" in last and last["remainingTurns"] == 1
    assert last["feedback"] == review.FINAL and "feedback" not in prompts[-2]
    assert turns[1]["inspections"] == [
        {"action": "read", "arguments": {"path": "ipsec.conf", "start": 1, "end": 3},
         "resultSize": 0, "repeated": True},
        {"action": "search", "arguments": {"text": "ike="}, "resultSize": 1, "repeated": False},
    ]  # fmt: skip
    assert turns[0]["inspections"][0]["resultSize"] == 3


@pytest.mark.parametrize("excerpt", [" ", "\t \t", "=", "a b"])
def test_short_excerpts_fail_the_reply_schema(excerpt):
    reply = {"leads": [], "uses": [use("IKE", "IKE.", [cite(1, "ipsec.conf", 3, excerpt)])]}
    assert review.best_match(review.REPLY.iter_errors(reply)) is not None
    reply["uses"][0]["evidence"][0]["excerpt"] = "ike="
    assert review.best_match(review.REPLY.iter_errors(reply)) is None


def test_review_trace_records_every_lead_and_turn(tmp_path, repository, offline):
    target_file = tmp_path / "target.json"
    target_file.write_text(json.dumps(local_target(repository)))
    _, record = collect.collect(target_file, jobs=1)
    statuses = {
        (row["path"], row["line"]): (row["status"], row["batch"]) for row in record["leads"]
    }
    assert statuses[("ipsec.conf", 3)] == ("used", 0)
    assert statuses[("sign.py", 1)] == ("unresolved", 0)
    assert statuses[("sign.py", 6)] == ("not-reviewed", 0)
    [batch, *_] = record["batches"]
    assert batch["outcome"] == "answered" and batch["components"] == ["."]
    assert [turn["reply"] for turn in batch["turns"]] == ["inspect", "answer"]
    assert batch["turns"][0]["inspections"][0]["action"] == "read"
    assert record["trailmark"] and record["target"]["name"] == "trailofbits/algo"


def test_trace_marks_hints_failures_and_screens_secrets():
    target = {"id": "t", "repository": "o/r"}
    found = [lead_at(1, "a.conf"), lead_at(2, "docs/a.md"), lead_at(3, "b/c.conf")]
    answered = {
        "leads": [
            {
                "id": "L1",
                "status": "dismissed",
                "reason": "password: 'hunter2-Secret-99' is a test value",
            }
        ],
        "uses": [],
    }
    results = [
        ({"components": ["."], "leads": [found[0]], "hints": []}, answered, []),
        ({"components": ["b"], "leads": [found[2]], "hints": []}, "codex timed out", []),
    ]  # fmt: skip
    record = review_trace.build(target, "abc", False, [], found, results)
    rows = {row["id"]: row for row in record["leads"]}
    assert rows["L1"]["status"] == "dismissed" and "hunter2" not in rows["L1"]["reason"]
    assert (rows["L2"]["status"], rows["L2"]["batch"], rows["L2"]["reason"]) == ("hint", None, None)
    assert (rows["L3"]["status"], rows["L3"]["reason"]) == ("not-reviewed", "codex timed out")
    assert record["batches"][1] == {"components": ["b"], "leads": ["L3"], "hints": 0,
                                    "outcome": "not-reviewed", "error": "codex timed out",
                                    "uses": 0, "turns": []}  # fmt: skip


def test_trace_is_written_next_to_the_findings(tmp_path, monkeypatch):
    document = {
        "schema": "mtp-findings/1",
        "collector": "repository-collector",
        "target": {
            "id": "t",
            "kind": "github-repository",
            "name": "o/r",
            "revision": "abc",
            "members": None,
        },
        "uses": [],
        "gaps": [],
    }
    record = review_trace.build({"id": "t", "repository": "o/r"}, "abc", False, [], [], [])
    monkeypatch.setattr(collect, "collect", lambda target, jobs: (document, record))
    out = tmp_path / "findings" / "t.json"
    out.parent.mkdir()
    monkeypatch.setattr("sys.argv", ["collect", "--target", "x", "--out", str(out)])
    assert collect.main() == 0
    assert json.loads((out.parent / "t.trace.json").read_text()) == record


def test_invalid_output_exits_3_so_it_is_not_retried(tmp_path, monkeypatch, capsys):
    def invalid(target, jobs):
        raise collect.ValidationError("'x' does not match", path=["leads", 0])

    monkeypatch.setattr(collect, "collect", invalid)
    target = tmp_path / "target.json"
    target.write_text("{}")
    argv = ["collect.py", "--target", str(target), "--out", str(tmp_path / "f.json")]
    monkeypatch.setattr("sys.argv", argv)
    assert collect.main() == 3
    assert "invalid output at /leads/0" in capsys.readouterr().err


def test_repeated_algorithm_rows_are_kept_once():
    row = {"name": "X25519", "family": "ECDH", "primitive": "key-agreement", "condition": None}
    other = {**row, "name": "ML-KEM-768 + X25519", "family": "ML-KEM"}
    reworded = {**row, "condition": "when the recipient is native"}
    assert findings.unique([row, other, dict(row), reworded]) == [row, other]


def test_a_system_has_one_kind():
    product = {"kind": "product", "name": "Microsoft Authenticode", "feature": "hash"}
    protocol = {**product, "kind": "protocol"}
    openssl = {**product, "name": "OpenSSL"}
    assert findings.one_kind([product, openssl, protocol]) == [product, openssl]


def test_hybrid_names_agree_and_belong_to_their_post_quantum_family():
    def row(name):
        fields = {"family": "unknown", "primitive": "kem", "operation": "encapsulate"}
        return findings.algorithm({"name": name, "parameters": {}, "condition": None, **fields})

    for spelled in ("ML-KEM-768 + secp256r1", "mlkem768 + P-256", "ML-KEM-768 + ECDH secp256r1"):
        assert row(spelled)["name"] == "ML-KEM-768 + ECDH secp256r1"
        assert row(spelled)["family"] == "ML-KEM"
    assert row("X25519MLKEM768")["family"] == "ML-KEM"
    assert row("crypto/rand")["family"] == "CSPRNG"
    assert row("CSPRNG (crypto/rand)")["name"] == row("crypto/rand")["name"] == "CSPRNG"
