import json
import re
from copy import deepcopy
from io import BytesIO
from pathlib import Path

import pytest
from cbom import SCHEMAS, bom_validator, load, project
from human_cbom import rows as human_cbom_rows
from jsonschema import Draft202012Validator
from pypdf import PdfReader
from report import ReportError, main, render_pdf, report_view

DATA = Path(__file__).parent / "data/assessment.json"
SPAN = re.compile(r"`([^`]+)`")
LINK = re.compile(r"\[([^\]]+)\]\((https://[^)\s]+)\)")
LABELS = (
    "Post-Quantum Migration Inventory and Assessment Prepared using: Migrate the Planet "
    "Reviewed Targets The assessment consisted of an automated review of the following targets. "
    "Executive Summary A cryptographic bill of materials is provided in Appendix A. "
    "Cryptographic Use This report lists the public-key cryptography identified "
    "across all reviewed targets. Each SSH key inventory appears as one finding with a separate "
    "table for each role. The same "
    "key or algorithm may occur multiple times if it is used in different contexts. ID Title "
    "Post-quantum Migration possible Not Applicable Post-quantum secure: Migration path "
    "available: Appendix A: Cryptographic Bill of Materials This table lists algorithms and "
    "named protocols. Separate rows distinguish parameter sets, provider-specific SSH key "
    "identifiers and SSH key roles. Select a finding number to read its assessment. "
    "A dash means no finding is shown. Component Role Findings "
    "No named cryptographic components were recorded. · IKE IPsec OpenPGP — "
    "SSH WireGuard X.509 Algorithms: Target: Authentication Commit signing "
    "Description Recommendation No One public-key finding findings call calls for post-quantum "
    "migration. involve involves an undetermined algorithm. algorithms. Appendix B:"
)


def assessment():
    return load(DATA)


def pdf_text(data):
    reader = PdfReader(BytesIO(render_pdf(data)))
    return reader, "\n".join(page.extract_text() for page in reader.pages)


def plain(value):
    """The text as printed: links show only their text and code spans lose their backticks."""
    return SPAN.sub(r"\1", LINK.sub(r"\1", value))


def links(reader):
    urls = []
    for page in reader.pages:
        for item in page.get("/Annots", []) or []:
            annotation = item.get_object()
            if "/A" in annotation and annotation["/A"].get("/S") == "/URI":
                urls.append(annotation["/A"]["/URI"])
    return urls


def destinations(pages):
    return [
        str(annotation["/Dest"])
        for page in pages
        for item in page.get("/Annots", []) or []
        if "/Dest" in (annotation := item.get_object()) and isinstance(annotation["/Dest"], str)
    ]


def squeeze(value):
    return "".join(value.split())


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def test_sample_matches_schema():
    Draft202012Validator(load(SCHEMAS / "assessment.schema.json")).validate(assessment())


@pytest.mark.parametrize(
    ("kind", "allowed"),
    [
        ("github-user", {"authentication", "commit-signing"}),
        ("github-organization", {"authentication", "commit-signing"}),
        ("gitlab-user", {"authentication", "commit-signing"}),
        ("gitlab-group", {"authentication", "commit-signing"}),
        ("gitlab-project", {"authentication", "commit-signing"}),
        ("gcp-os-login-profile", {"os-login-authentication"}),
        ("gcp-ssh-directory", {"os-login-authentication"}),
        ("aws-ssh-inventory", {"instance-provisioning"}),
        ("azure-ssh-inventory", {"vm-provisioning", "registered-ssh-key"}),
        ("digitalocean-ssh-inventory", {"registered-ssh-key"}),
        ("local-repository", set()),
        ("github-repository", set()),
        ("github-endpoint", set()),
        ("gitlab-endpoint", set()),
        ("ssh-client", set()),
    ],
)
def test_cbom_role_matches_target_kind(kind, allowed):
    validator = Draft202012Validator(load(SCHEMAS / "assessment.schema.json"))
    data = assessment()
    data["uses"] = [data["uses"][0]]
    cbom = data["uses"][0]["cbom"]
    cbom["target"]["kind"] = kind
    assert validator.is_valid(data) == (not allowed)
    for role in (
        "authentication",
        "commit-signing",
        "os-login-authentication",
        "instance-provisioning",
        "vm-provisioning",
        "registered-ssh-key",
        "unknown",
        None,
    ):
        cbom["role"] = role
        assert validator.is_valid(data) == (role in allowed), role


def test_local_repository_kind_is_accepted_by_projection():
    data = assessment()
    for use in data["uses"]:
        target = use["cbom"]["target"]
        if target["kind"] == "github-repository":
            target["kind"] = "local-repository"
    Draft202012Validator(load(SCHEMAS / "assessment.schema.json")).validate(data)
    assert project(data) == project(assessment())


def test_report_view_keeps_public_key_findings_and_ignores_symmetric_verdicts():
    data = assessment()
    symmetric = next(use for use in data["uses"] if use["id"] == "algo-ike-aead")
    symmetric["postQuantum"] = "No"
    symmetric["basis"]["alternatives"][0]["postQuantum"] = "no"
    view = report_view(data)
    assert [use["id"] for use in view["uses"]] == [
        "algo-ca-key",
        "algo-ike-group",
        "algo-esp",
        "example-user-ssh-keys",
        "client-kex",
        "example-org-ssh-keys",
    ]
    assert view["summary"][0][0]["text"] == (
        "6 public-key findings call for post-quantum migration."
    )
    assert next(row for row in view["humanCbom"] if row["name"] == "AES-256-GCM")["findings"] == [3]


def test_mixed_finding_stays_when_its_public_key_algorithm_is_vulnerable():
    data = assessment()
    mixed = next(use for use in data["uses"] if use["id"] == "algo-esp")
    symmetric = next(row for row in mixed["basis"]["alternatives"] if row["primitive"] == "aead")
    symmetric["postQuantum"] = "no"
    assert mixed in report_view(data)["uses"]


def test_empty_public_key_report_keeps_full_appendix():
    data = assessment()
    data["uses"] = [next(use for use in data["uses"] if use["id"] == "algo-ike-aead")]
    data["pdfKeyInventories"] = []
    view = report_view(data)
    assert view["uses"] == []
    assert "No public-key findings" in view["summary"][0][0]["text"]
    assert next(row for row in view["humanCbom"] if row["name"] == "AES-256-GCM")["findings"] == []
    _, text = pdf_text(data)
    assert "AES-256-GCM" in text.split("Appendix A: Cryptographic Bill of Materials", 1)[1]
    assert "Cryptographic Use" in text


def test_pdf_prints_assessment_text():
    data = assessment()
    view = report_view(data)
    reader, text = pdf_text(data)
    flat = " ".join(text.split())
    for label in ["Reviewed Targets", "Executive Summary", "Cryptographic Use", data["dateText"]]:
        assert label in flat
    for target in data["targets"]:
        assert target["group"] in flat
        assert all(e["name"] in flat for e in target["entries"])
    for use in view["uses"]:
        for value in [use["title"], use["locationLabel"] + ":", use["target"]]:
            assert value in flat
        for value in [use["description"], use["recommendation"] or ""]:
            assert squeeze(plain(value)) in squeeze(flat)
    for runs in view["summary"]:
        assert squeeze(plain("".join(r["text"] for r in runs))) in squeeze(flat)
    expected = sum(u["recommendation"] is not None for u in view["uses"])
    assert len(re.findall(r"^Recommendation$", text, re.M)) == expected
    urls = [r["url"] for p in view["summary"] for r in p if r["url"]]
    urls += [url for u in view["uses"] for _, url in LINK.findall(u["recommendation"] or "")]
    assert links(reader) == urls


def test_pdf_text_comes_from_assessment_or_fixed_report_copy():
    data = assessment()
    _, text = pdf_text(data)
    allowed = set(" ".join([LABELS, *map(plain, strings(data))]).split())
    allowed |= {u["locationLabel"] + ":" for u in report_view(data)["uses"]}
    words = text.split()
    i = 0
    while i < len(words):
        word = words[i]
        if word.endswith(("-", "/")) and word not in allowed and i + 1 < len(words):
            word, i = word + words[i + 1], i + 1
        assert (
            composed(word, allowed)
            or composed(word.rstrip(","), allowed)
            or re.fullmatch(r"\d+[,.]?", word)
        ), word
        i += 1


def composed(word, allowed):
    """A word, or words glued together by text extraction around merged table cells."""
    if word in allowed:
        return True
    return any(word[:k] in allowed and composed(word[k:], allowed) for k in range(1, len(word)))


def test_cbom_projects_input_deterministically():
    data = assessment()
    raw = project(data)
    assert raw == project(data)
    bom = json.loads(raw)
    assert not list(bom_validator().iter_errors(bom))
    refs = [c["bom-ref"] for c in bom["components"]]
    assert refs == sorted(refs)
    algorithms = {
        f"algorithm/{a['name']}/{a['family']}/{a['primitive']}"
        + "".join(f"/{k}={v}" for k, v in sorted(a["parameters"].items()))
        for u in data["uses"]
        for a in u["cbom"]["algorithms"]
    }
    protocols = {
        f"protocol/{u['cbom']['protocol']}"
        for u in data["uses"]
        if u["cbom"]["protocol"] not in ("none", "unknown")
    }
    assert set(refs) == algorithms | protocols
    sites = {
        (o["location"], o["additionalContext"])
        for c in bom["components"]
        for o in c["evidence"]["occurrences"]
    }
    assert sites == {
        (e["location"], e["excerpt"]) for u in data["uses"] for e in u["cbom"]["evidence"]
    }


def test_single_account_counts_as_one_pdf_finding():
    data = assessment()
    data["uses"] = [u for u in data["uses"] if u["cbom"]["target"]["kind"] == "github-user"]
    data["pdfKeyInventories"] = data["pdfKeyInventories"][:1]
    assert len(data["uses"]) == 2
    reader, text = pdf_text(data)
    assert "One public-key finding calls for post-quantum migration." in " ".join(text.split())
    assert "Each SSH key inventory appears as one finding" in " ".join(text.split())
    assert "finding-1" in reader.named_destinations
    assert "finding-2" not in reader.named_destinations


def test_cyclonedx_uses_registration_evidence_independently_of_pdf_grouping():
    data = assessment()
    data["uses"] = [u for u in data["uses"] if u["cbom"]["target"]["kind"] != "github-organization"]
    data["pdfKeyInventories"] = data["pdfKeyInventories"][:1]
    bom = json.loads(project(data))
    data["pdfKeyInventories"] = []
    assert json.loads(project(data)) == bom
    components = {component["name"]: component for component in bom["components"]}
    user = "https://api.github.com/users/example-user"
    for name, endpoint in (("Ed25519", "keys"), ("ECDSA secp256r1", "ssh_signing_keys")):
        (site,) = components[name]["evidence"]["occurrences"]
        assert site["location"] == f"{user}/{endpoint}"
        assert site["additionalContext"].startswith(
            "ssh-ed25519" if name == "Ed25519" else "ecdsa-"
        )
    assert all("bom-ref" not in o for o in components["AES-256-GCM"]["evidence"]["occurrences"])


@pytest.mark.parametrize(
    ("members", "message"),
    [
        (["missing"], "Unknown or repeated"),
        (["example-user-signing-1"], "Missing PDF inventory"),
        (["example-user-auth-1", "org-example-member-a-auth-1"], "mixes SSH targets"),
    ],
)
def test_pdf_rejects_bad_registration_references(members, message):
    data = assessment()
    data["pdfKeyInventories"][0]["useIds"] = members
    with pytest.raises(ReportError, match=message):
        report_view(data)


def test_cryptographic_use_table_links_to_finding_pages():
    data = assessment()
    uses = report_view(data)["uses"]
    reader, _ = pdf_text(data)
    first_finding = reader.get_destination_page_number(reader.named_destinations["finding-1"])
    table_links = destinations(reader.pages[:first_finding])
    for number, use in enumerate(uses, 1):
        name = f"finding-{number}"
        assert table_links.count(name) == 1  # Title only; IDs are plain text.
        page = reader.get_destination_page_number(reader.named_destinations[name])
        assert f"{number}. {use['title']}" in reader.pages[page].extract_text()


def test_pdf_cbom_rows_link_to_visible_findings():
    data = assessment()
    rows = report_view(data)["humanCbom"]
    components = json.loads(project(data))["components"]
    assert {row["ref"] for row in rows} == {c["bom-ref"] for c in components}
    assert next(row for row in rows if row["name"] == "AES-256-GCM")["findings"] == [3]
    assert next(row for row in rows if row["name"] == "ECP384")["findings"] == [2, 3]
    ed = [row for row in rows if row["name"] == "ssh-ed25519"]
    assert [(row["roles"], row["findings"]) for row in ed] == [
        ("Authentication", [4, 6]),
        ("Commit signing", [6]),
    ]
    assert next(row for row in rows if row["name"] == "ecdsa-sha2-nistp256")["findings"] == [4]
    assert next(row for row in rows if row["name"] == "ecdsa-sha2-nistp384")["findings"] == [6]
    assert next(row for row in rows if row["name"] == "secp384r1")["findings"] == [1]
    assert next(row for row in rows if row["name"] == "ssh-rsa")["findings"] == [6]
    assert next(row for row in rows if row["name"] == "SSH")["findings"] == [4, 5, 6]

    reader, text = pdf_text(data)
    table = text.split("Appendix A: Cryptographic Bill of Materials", 1)[1]
    assert "Details" not in table
    assert "ssh-ed25519Authentication4,6" in squeeze(table)
    assert "ssh-ed25519Commitsigning6" in squeeze(table)
    for row in rows:
        assert squeeze(row["name"] + row["roles"]) in squeeze(table)
    appendix_page = next(
        i
        for i, page in enumerate(reader.pages)
        if "Appendix A: Cryptographic Bill of Materials" in page.extract_text()
    )
    appendix_links = destinations(reader.pages[appendix_page:])
    assert sorted(appendix_links) == sorted(
        f"finding-{number}" for row in rows for number in row["findings"]
    )
    assert set(appendix_links) <= set(reader.named_destinations)


def test_long_component_name_stays_on_one_line():
    data = assessment()
    key = next(use for use in data["uses"] if use["id"] == "example-user-auth-1")
    identifier = "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"
    key["cbom"]["algorithms"][0]["identifier"] = identifier
    _, text = pdf_text(data)
    appendix = text.split("Appendix A: Cryptographic Bill of Materials", 1)[1]
    assert identifier in appendix


def test_appendix_uses_saved_role_independently_of_paths_and_cyclonedx():
    data = assessment()
    key = next(use for use in data["uses"] if use["id"] == "example-user-auth-1")
    original = project(data)
    key["cbom"]["role"] = "commit-signing"
    assert project(data) == original
    rows = report_view(data)["humanCbom"]
    assert [(r["roles"], r["findings"]) for r in rows if r["name"] == "ssh-ed25519"] == [
        ("Authentication", [6]),
        ("Commit signing", [4, 6]),
    ]


def test_ssh_component_names_distinguish_inventory_identifiers_without_changing_cyclonedx():
    data = assessment()
    original = project(data)
    key = next(use for use in data["uses"] if use["id"] == "example-user-auth-1")
    key["cbom"]["algorithms"][0]["identifier"] = "sk-ssh-ed25519@openssh.com"
    rows = report_view(data)["humanCbom"]
    ref = "algorithm/Ed25519/EdDSA/signature/curve=Ed25519"
    matching = [row for row in rows if row["ref"] == ref]
    assert {(row["name"], row["roles"]): row["findings"] for row in matching} == {
        ("sk-ssh-ed25519@openssh.com", "Authentication"): [4],
        ("ssh-ed25519", "Authentication"): [6],
        ("ssh-ed25519", "Commit signing"): [6],
    }
    assert project(data) == original
    _, text = pdf_text(data)
    appendix = text.split("Appendix A: Cryptographic Bill of Materials", 1)[1]
    assert "sk-ssh-ed25519@openssh.com" in squeeze(appendix)
    assert "provider-specific SSH key identifiers" in " ".join(appendix.split())


@pytest.mark.parametrize("kind", ["github-user", "gitlab-user", "aws-ssh-inventory"])
def test_inventory_component_uses_recorded_identifier_when_available(kind):
    data = assessment()
    key = next(use for use in data["uses"] if use["id"] == "example-user-auth-1")
    key["cbom"]["target"]["kind"] = kind
    if kind == "aws-ssh-inventory":
        key["cbom"]["role"] = "instance-provisioning"
    data["uses"] = [key]
    algorithm = key["cbom"]["algorithms"][0]
    for identifier, name in (("ssh-ed25519", "ssh-ed25519"), (None, "Ed25519")):
        algorithm["identifier"] = identifier
        row, protocol = human_cbom_rows(data)
        assert row["name"] == name
        assert protocol["name"] == "SSH" and protocol["findings"] == [1]


def test_executive_summary_links_to_cbom_appendix_after_findings():
    data = assessment()
    uses = report_view(data)["uses"]
    reader, _ = pdf_text(data)
    pages = [page.extract_text() for page in reader.pages]
    summary_page = next(i for i, text in enumerate(pages) if "Executive Summary" in text)
    appendix_page = next(
        i for i, text in enumerate(pages) if "Appendix A: Cryptographic Bill of Materials" in text
    )
    assert "A cryptographic bill of materials is provided in Appendix A." in " ".join(
        pages[summary_page].split()
    )
    assert all(
        next(i for i, text in enumerate(pages) if f"{number}. {use['title']}" in text)
        < appendix_page
        for number, use in enumerate(uses, 1)
    )
    [destination] = [
        annotation["/Dest"]
        for item in reader.pages[summary_page].get("/Annots", []) or []
        if "/Dest" in (annotation := item.get_object()) and not isinstance(annotation["/Dest"], str)
    ]
    assert destination[0] == reader.pages[appendix_page].indirect_reference


def test_github_ssh_appendix_uses_saved_guide_and_is_conditional():
    data = assessment()
    guide = data["githubSshKeyExchange"]
    assert guide is not None
    reader, text = pdf_text(data)
    appendix = "Appendix B: " + guide["title"]
    assert appendix in " ".join(text.split())
    pages = [page.extract_text() for page in reader.pages]
    assert squeeze(appendix) in squeeze(pages[-1])
    in_order(
        squeeze(pages[-1]),
        [
            guide["introduction"],
            guide["checkCommand"],
            plain(guide["confirmation"]),
            plain(guide["configurationIntro"]),
            guide["configuration"],
        ],
    )
    data["githubSshKeyExchange"] = None
    _, text = pdf_text(data)
    assert "Appendix B:" not in text


def test_hash_weakness_is_cbom_only_even_when_use_also_contains_a_kem():
    data = assessment()
    use = deepcopy(data["uses"][0])
    use["id"] = "hash-and-openpgp-example"
    use["title"] = "Hash and OpenPGP example"
    use["algorithms"] = "MD5, SHA-1, SHA-256, ML-KEM"
    use["description"] = "MD5 and SHA-1 hashes are used alongside ML-KEM."
    use["recommendation"] = None
    use["migration"] = "Unknown"
    original = use["cbom"]["algorithms"][0]
    use["cbom"]["algorithms"] = [
        {
            **original,
            "name": name,
            "family": family,
            "primitive": "hash",
            "operation": "hash",
            "parameters": {},
        }
        for name, family in (("MD5", "MD5"), ("SHA-1", "SHA"), ("SHA-256", "SHA"))
    ]
    kem = {
        **original,
        "name": "ML-KEM",
        "family": "ML-KEM",
        "primitive": "kem",
        "operation": "encapsulate",
        "parameters": {"parameterSet": "ML-KEM-768"},
    }
    use["cbom"]["algorithms"].extend([kem, {**kem, "parameters": {"parameterSet": "ML-KEM-1024"}}])
    use["cbom"]["protocol"] = "openpgp"
    alternative = use["basis"]["alternatives"][0]
    use["basis"]["alternatives"] = [
        {
            **alternative,
            "name": name,
            "family": family,
            "primitive": "hash",
            "postQuantum": "yes" if name == "SHA-256" else "no",
        }
        for name, family in (("MD5", "MD5"), ("SHA-1", "SHA"), ("SHA-256", "SHA"))
    ] + [
        {
            **alternative,
            "name": "ML-KEM",
            "family": "ML-KEM",
            "primitive": "kem",
            "postQuantum": "yes",
        }
    ]
    use["basis"]["paths"] = []
    data["uses"].append(use)

    view = report_view(data)
    assert use not in view["uses"]
    assert view["summary"][0][0]["text"].startswith("6 public-key findings")
    rows = human_cbom_rows(data)
    assert {row["name"] for row in rows} >= {"MD5", "SHA-1", "SHA-256", "OpenPGP", "X.509"}
    assert len([row for row in rows if row["name"] == "ML-KEM"]) == 2
    assert {row["ref"] for row in rows} == {
        c["bom-ref"] for c in json.loads(project(data))["components"]
    }
    assert next(row for row in view["humanCbom"] if row["name"] == "MD5")["findings"] == []
    _, text = pdf_text(data)
    findings = text.split("Reviewed Targets", 1)[0]
    assert use["title"] not in findings
    assert "MD5" not in findings and "SHA-1" not in findings
    table = text.split("Appendix A: Cryptographic Bill of Materials", 1)[1]
    assert all(
        squeeze(name) in squeeze(table) for name in ("MD5", "SHA-1", "SHA-256", "OpenPGP", "X.509")
    )
    assert table.count("ML-KEM") == 2
    assert "Parameter set:" not in table


def test_code_spans_print_in_roboto_mono_without_backticks():
    data = assessment()
    view = report_view(data)
    reader, text = pdf_text(data)
    mono = []

    def visit(value, cm, tm, font, size):
        if font and "RobotoMono" in font["/BaseFont"]:
            mono.append(value)

    for page in reader.pages[1:]:
        page.extract_text(visitor_text=visit)
    mono_text = squeeze("".join(mono))
    texts = [u["description"] for u in view["uses"]] + [
        u["recommendation"] or "" for u in view["uses"]
    ]
    texts += [r["text"] for runs in view["summary"] for r in runs]
    cells = [
        cell["text"] if isinstance(cell, dict) else cell
        for u in view["uses"]
        for t in u["tables"]
        for row in t["rows"]
        for cell in row
    ]
    texts += cells
    spans = [span for value in texts for span in SPAN.findall(value)]
    assert spans
    assert all(squeeze(span) in mono_text for span in spans)
    assert "`" not in text
    plain_cells = [cell for cell in cells if not SPAN.search(cell)]
    assert plain_cells
    assert all(squeeze(cell) not in mono_text for cell in plain_cells)


def test_key_count_prints_in_open_sans():
    data = assessment()
    table = data["pdfKeyInventories"][0]["tables"][0]
    table["rows"][0][0] = "`fontcheck` (2 keys)"
    reader, _ = pdf_text(data)
    by_font = {"OpenSans": [], "RobotoMono": []}

    def visit(value, cm, tm, font, size):
        if font:
            for name, fragments in by_font.items():
                if name in font["/BaseFont"]:
                    fragments.append(value)

    for page in reader.pages:
        page.extract_text(visitor_text=visit)
    assert "fontcheck" in squeeze("".join(by_font["RobotoMono"]))
    assert "(2keys)" in squeeze("".join(by_font["OpenSans"]))
    assert "(2keys)" not in squeeze("".join(by_font["RobotoMono"]))


def test_unmatched_backtick_prints_literally():
    data = assessment()
    data["uses"][0]["description"] += " See ` alone."
    _, text = pdf_text(data)
    assert "See ` alone." in " ".join(text.split())


def test_recommendation_links_print_their_text_as_a_link():
    data = assessment()
    recommendation = data["uses"][0]["recommendation"]
    [(label, url)] = LINK.findall(recommendation)
    assert SPAN.search(recommendation)
    reader, text = pdf_text(data)
    flat = " ".join(text.split())
    assert f"({label})." in flat
    assert "[" not in flat and "](" not in flat and url not in squeeze(flat)
    assert url in links(reader)


def test_non_https_link_prints_literally():
    data = assessment()
    data["uses"][0]["recommendation"] = "See [the notes](http://example.com/notes)."
    reader, text = pdf_text(data)
    assert "See [the notes](http://example.com/notes)." in " ".join(text.split())
    assert "http://example.com/notes" not in links(reader)


def test_cbom_takes_primitive_and_operation_from_each_algorithm():
    data = assessment()
    components = {c["bom-ref"]: c for c in json.loads(project(data))["components"]}
    esp = next(u for u in data["uses"] if u["id"] == "algo-esp")
    refs = set()
    for algorithm in esp["cbom"]["algorithms"]:
        ref = next(
            r
            for r in components
            if r.startswith(f"algorithm/{algorithm['name']}/{algorithm['family']}/")
        )
        assert ref.split("/")[3] == algorithm["primitive"]
        props = components[ref]["cryptoProperties"]["algorithmProperties"]
        assert (
            props["primitive"]
            == {"aead": "ae", "key-agreement": "key-agree"}[algorithm["primitive"]]
        )
        refs.add(ref)
    assert components["algorithm/AES-256-GCM/AES/aead/keyBits=256"]["cryptoProperties"][
        "algorithmProperties"
    ]["cryptoFunctions"] == ["encrypt"]
    protocol = components["protocol/ipsec"]["cryptoProperties"]["protocolProperties"]
    assert set(protocol["cryptoRefArray"]) == refs


def test_cli_writes_both_files(tmp_path):
    assert main([str(DATA), "--out", str(tmp_path)]) == 0
    assert (tmp_path / "report.pdf").read_bytes().startswith(b"%PDF-")
    assert (tmp_path / "cbom.cdx.json").read_bytes() == project(assessment())


def test_same_algorithm_with_different_parameters_projects_separately():
    data = json.loads(DATA.read_text())
    use = next(u for u in data["uses"] if any(a["parameters"] for a in u["cbom"]["algorithms"]))
    other = json.loads(json.dumps(use))
    other["id"] += "-other"
    for algorithm in other["cbom"]["algorithms"]:
        algorithm["parameters"] = {}
    data["uses"].append(other)
    refs = {c["bom-ref"] for c in json.loads(project(data))["components"]}
    algorithm = next(a for a in use["cbom"]["algorithms"] if a["parameters"])
    prefix = f"algorithm/{algorithm['name']}/{algorithm['family']}/{algorithm['primitive']}"
    assert prefix in refs
    assert any(r.startswith(prefix + "/") for r in refs)


def in_order(text, values):
    """Assert that each value occurs in text after the previous one."""
    cursor = 0
    for value in map(squeeze, values):
        cursor = text.index(value, cursor) + len(value)


@pytest.mark.parametrize("index", [0, 1])
def test_tables_follow_the_description_in_order(index):
    data = assessment()
    reader, _ = pdf_text(data)
    use = data["pdfKeyInventories"][index]
    description = squeeze(plain(use["description"]))
    pages = [squeeze(p.extract_text()) for p in reader.pages]
    [page] = [page for page in pages if description in page]
    values = [use["description"]]
    for table in use["tables"]:
        values += [table["title"], *table["columns"]]
    in_order(page, map(plain, values))
    # Merged Username cells change the extraction order within rows, so check each cell's text.
    after = page[page.index(squeeze(use["tables"][0]["title"])) :]
    for table in use["tables"]:
        for row in table["rows"]:
            for cell in row:
                text = cell["text"] if isinstance(cell, dict) else cell
                assert squeeze(plain(text)) in after, text


def test_long_table_shows_title_and_column_names_once():
    data = assessment()
    tables = data["pdfKeyInventories"][0]["tables"]
    table = tables[0]
    table["rows"] = [[f"`testlogin{i}`", "`ssh-rsa`", "`ecdsa-sha2-nistp521`"] for i in range(80)]
    reader, _ = pdf_text(data)
    pages = [squeeze(p.extract_text()) for p in reader.pages]
    spanned = [page for page in pages if "testlogin" in page]
    assert len(spanned) > 1
    in_order(spanned[0], [table["title"], *table["columns"], "testlogin0"])
    for page in spanned[1:]:
        # The next key table can start on the same page as the final rows.
        continuation = page.partition(squeeze(tables[1]["title"]))[0]
        assert squeeze(table["title"]) not in continuation
        assert squeeze("".join(table["columns"])) not in continuation
    in_order("".join(spanned), [f"testlogin{i}" for i in range(80)])


def test_summary_precedes_inventory_and_full_target_list():
    reader, _ = pdf_text(assessment())
    text = squeeze("".join(page.extract_text() for page in reader.pages))
    in_order(text, ["Executive Summary", "Cryptographic Use", "Reviewed Targets"])


def test_current_key_colors_follow_saved_verdict_and_action():
    data = assessment()
    group = data["pdfKeyInventories"][0]
    group["tables"] = group["tables"][:1]
    group["tables"][0]["rows"] = [
        ["alice", {"text": name, "postQuantum": verdict, "action": action}, replacement]
        for name, verdict, action, replacement in [
            ("ssh-ed25519", "No", "replace", "ssh-mldsa44-ed25519"),
            ("ssh-future", "Unknown", "replace", "ML-DSA-65"),
            ("ecdsa-sha2-nistp384", "No", "retain-classical", "No change"),
            ("ecdsa-sha2-nistp256", "No", "no-change", "No documented replacement"),
            ("unknown", "Unknown", "no-change", "Review manually"),
            ("ssh-mldsa44-ed25519", "Yes", "no-change", "No change"),
            ("ssh-other-pq", "Yes", "no-change", "No change"),
        ]
    ]
    reader, _ = pdf_text(data)
    page = next(p for p in reader.pages if "ssh-other-pq" in p.extract_text())
    colors = [
        bytes(round(255 * float(channel)) for channel in operands).hex()
        for operands, operation in page.get_contents().operations
        if operation in (b"scn", b"rg") and len(operands) == 3
    ]
    fills = [color for color in colors if color in {"f0d2d7", "fff2b3", "e7edf4", "caeee0"}]
    assert fills == ["f0d2d7", "f0d2d7", "fff2b3", "e7edf4", "e7edf4", "caeee0", "caeee0"]
