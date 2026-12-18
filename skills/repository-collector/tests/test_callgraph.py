import callgraph
import review


def at(path: str, start: int, end: int | None = None) -> dict:
    return {"file_path": f"/s/{path}", "start_line": start, "end_line": end or start}


TEMPLATE = "roles/wireguard/templates/client.conf.j2"
TASKS = "roles/wireguard/tasks/main.yml"
SNAPSHOT = {
    "nodes": {
        "tpl": {"kind": "config_template", "name": "client.conf.j2",
                "location": at(TEMPLATE, 1, 17)},
        "ref": {"kind": "config_variable", "name": "wireguard_port", "location": at(TEMPLATE, 15)},
        "def": {"kind": "config_variable", "name": "wireguard_port",
                "location": at("roles/wireguard/defaults/main.yml", 3)},
        "mod": {"kind": "module", "name": "main", "location": at(TASKS, 1, 60)},
        "outer": {"kind": "task", "name": "Generate configs", "location": at(TASKS, 20, 50)},
        "inner": {"kind": "task", "name": "Render client config", "location": at(TASKS, 40, 46)},
        "next": {"kind": "task", "name": "Next", "location": at(TASKS, 46, 50)},
        "art": {"kind": "artifact", "name": "$wireguard_pki_path/public",
                "location": {**at("x", 1), "file_path": "<ansible-artifact:controller>"}},
        "lib": {"kind": "module", "name": "library.x25519_pubkey"},
        "len": {"kind": "proxy", "name": "library.x25519_pubkey:len"},
        "gen": {"kind": "proxy", "name": "cryptography.x25519.X25519PrivateKey.generate"},
    },
    "edges": [
        {"source_id": "tpl", "target_id": "inner", "kind": "renders"},
        {"source_id": "ref", "target_id": "tpl", "kind": "configures"},
        {"source_id": "art", "target_id": "inner", "kind": "consumed_by"},
        {"source_id": "mod", "target_id": "outer", "kind": "contains"},
        {"source_id": "lib", "target_id": "len", "kind": "calls", "location": at("lib.py", 9)},
        {"source_id": "lib", "target_id": "gen", "kind": "calls", "location": at("lib.py", 9)},
    ],
    "call_sites": {"1": {"caller_id": "lib", "location": at("lib.py", 9)}},
}  # fmt: skip


def graph() -> callgraph.Graph:
    return callgraph.Graph(SNAPSHOT, "/s/")


def test_callees_lose_their_module_qualifier():
    assert callgraph.callee("library.x25519_pubkey:len") == "len"
    assert (
        callgraph.callee("a.b.ed25519.Ed25519PrivateKey.generate") == "Ed25519PrivateKey.generate"
    )
    chained = (
        "x509.CertificateBuilder().add_extension(x509.BasicConstraints(ca=True), critical=True)"
        "\n        .sign"
    )
    assert callgraph.callee(chained) == "add_extension(...).sign"
    assert callgraph.callee("x509.CertificateBuilder().sign") == "CertificateBuilder().sign"
    assert graph().sites == [
        {"path": "lib.py", "line": 9, "callees": ["len", "X25519PrivateKey.generate"]}
    ]


def test_enclosing_is_the_innermost_unit():
    assert graph().enclosing(TASKS, 42) == {
        "kind": "task",
        "name": "Render client config",
        "line": 40,
    }
    assert graph().enclosing(TASKS, 46)["name"] == "Next"
    assert graph().enclosing(TASKS, 5) is None


def test_related_follows_template_variable_and_artifact_edges():
    rows = graph().related(TEMPLATE, 15)
    assert {(row["edge"], row["name"], row["path"]) for row in rows} == {
        ("same-variable", "wireguard_port", "roles/wireguard/defaults/main.yml"),
        ("renders", "Render client config", TASKS),
    }
    names = {row["name"]: row for row in graph().related(TASKS, 42)}
    assert names["$wireguard_pki_path/public"]["path"] is None
    assert names["client.conf.j2"]["direction"] == "in"


def test_related_inspection_needs_trailmark():
    files = {TEMPLATE: ["x"] * 17}
    request = {"action": "related", "path": TEMPLATE, "line": 15}
    assert "error" in review.Workspace(files).inspect(request)
    result = review.Workspace(files, [], graph()).inspect(request)
    assert result["enclosing"] is None and len(result["results"]) == 2
