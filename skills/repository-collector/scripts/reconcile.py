"""Reconcile reviewed uses: canonicalize product names and merge uses reported once per file."""

import copy
import json
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import findings
import model_host
import progress
from jsonschema import Draft202012Validator

REFERENCES = Path(__file__).resolve().parents[1] / "references"
MERGE_GUIDE = (REFERENCES / "merge.md").read_bytes()
NAMES_GUIDE = (REFERENCES / "names.md").read_bytes()
MERGE = json.loads((REFERENCES / "merge.schema.json").read_text())
NAMES = json.loads((REFERENCES / "names.schema.json").read_text())
SAME_GUIDE = (REFERENCES / "same.md").read_bytes()
SAME = json.loads((REFERENCES / "same.schema.json").read_text())


def ask(prompt: bytes) -> object:
    """Ask the configured model host, without tools, for one JSON reply."""
    return model_host.ask(prompt, web=False)


def reply(host: Callable, guide: bytes, data: dict, schema: dict, what: str) -> dict:
    """Return the host's schema-valid reply, restarting the request when it fails.

    A restart sends the last schema error back as feedback. Raise ValueError (or HostTimeout)
    when every attempt fails.
    """
    validator = Draft202012Validator(schema)
    request = dict(data)

    def once() -> dict:
        answer = host(guide + b"\n\nInput (JSON):\n" + json.dumps(request).encode())
        error = next(iter(validator.iter_errors(answer)), None)
        if error is None:
            return answer
        request["feedback"] = f"Last reply failed the reply schema: {error.message}"
        raise ValueError(f"the reply failed its schema: {error.message}")

    return model_host.restarting(once, what)


def canonical_names(uses: list[dict], host: Callable) -> dict[str, str]:
    """Map every system name to one name per product, as the model decides."""
    names = sorted({row["name"] for use in uses for row in use["systems"]})
    if not names:
        return {}
    schema = copy.deepcopy(NAMES)
    schema["properties"]["names"]["required"] = names
    schema["properties"]["names"]["propertyNames"]["enum"] = names
    return reply(host, NAMES_GUIDE, {"names": names}, schema, "Naming systems")["names"]


def system_key(system: dict) -> tuple[str, str]:
    """Reviews may describe the same format as a product or a protocol."""
    return system["name"], system["feature"]


def systems(rows: list[dict]) -> list[dict]:
    """Keep one row per name and feature, preferring a row with observed support."""
    chosen: dict[tuple[str, str], dict] = {}
    for row in rows:
        key = system_key(row)
        if key not in chosen or (chosen[key]["supports"] is None and row["supports"]):
            chosen[key] = row
    return list(chosen.values())


def renamed(use: dict, names: dict[str, str]) -> dict:
    rows = [{**row, "name": names.get(row["name"], row["name"])} for row in use["systems"]]
    return {**use, "systems": systems(rows)}


def clusters(uses: list[dict]) -> list[list[dict]]:
    """Group uses that share an evidence line and an algorithm; attach uses without algorithms.

    Algorithms compare by family when it is known, so RSA and RSA-4096 match. A use without
    algorithms joins the one cluster it shares the most evidence lines with, so it never
    bridges two clusters; uses without algorithms that share lines only with each other group.
    """
    parent = list(range(len(uses)))

    def root(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    lines = [{(row["location"], row["line"]) for row in use["evidence"]} for use in uses]
    names = [
        {row["family"] if row["family"] != "unknown" else row["name"] for row in use["algorithms"]}
        for use in uses
    ]
    for i in range(len(uses)):
        for j in range(i):
            if lines[i] & lines[j] and (names[i] & names[j] or not (names[i] or names[j])):
                parent[root(i)] = root(j)
    for i, target in attachments(lines, names, root).items():
        parent[root(i)] = target
    groups: dict[int, list[dict]] = {}
    for i, use in enumerate(uses):
        groups.setdefault(root(i), []).append(use)
    return list(groups.values())


def attachments(lines: list[set], names: list[set], root: Callable[[int], int]) -> dict[int, int]:
    """For each use without algorithms, the cluster with algorithms sharing most of its lines."""
    found = {}
    for i in (i for i, listed in enumerate(names) if not listed):
        shared: dict[int, int] = {}
        for j in (j for j, listed in enumerate(names) if listed):
            shared[root(j)] = shared.get(root(j), 0) + len(lines[i] & lines[j])
        best = max(shared.items(), key=lambda item: (item[1], -item[0]), default=(None, 0))
        if best[1]:
            found[i] = best[0]
    return found


def summary(use: dict, canonical: dict[str, str], candidates: list[dict]) -> dict:
    """What the model needs to tell the cluster's uses apart."""
    indexes = {system_key(row): i for i, row in enumerate(candidates)}
    return {
        "id": use["id"],
        "title": use["title"],
        "description": use["description"],
        "assetType": use["assetType"],
        "protocol": use["protocol"],
        "choice": use["choice"],
        "algorithms": [
            {k: row[k] for k in ("name", "primitive", "operation", "condition")}
            for row in use["algorithms"]
        ],
        "systems": [indexes[system_key(row)] for row in use["systems"]],
        "evidence": list(dict.fromkeys(canonical[row["id"]] for row in use["evidence"])),
    }


def remap(system: dict, canonical: dict[str, str]) -> dict:
    supports = system["supports"]
    if supports is None:
        return system
    refs = list(dict.fromkeys(canonical[ref] for ref in supports["evidence"]))
    return {**system, "supports": {**supports, "evidence": refs}}


def chosen_systems(row: dict, sources: list[dict], candidates: list[dict], canonical: dict):
    """The candidate systems the model chose for this use, or its sources' union if invalid."""
    picked = row["systems"]
    if all(i < len(candidates) for i in picked) and (picked or not candidates):
        return [candidates[i] for i in picked]
    progress.warn(f"invalid systems {picked} for {row['title']}; using its sources' systems")
    return systems([remap(s, canonical) for use in sources for s in use["systems"]])


def combined(
    row: dict, sources: list[dict], canonical: dict, evidence: dict, candidates: list[dict]
) -> dict:
    """One merged use: the model's text, evidence, locations and systems; sources' algorithms."""
    algorithms: dict[tuple, dict] = {}
    for algorithm in (a for use in sources for a in use["algorithms"]):
        # Rows that differ only in how a condition is worded are one algorithm.
        facts = (algorithm["operation"], json.dumps(algorithm["parameters"], sort_keys=True))
        algorithms.setdefault((algorithm["name"], algorithm["primitive"], *facts), algorithm)
    found = chosen_systems(row, sources, candidates, canonical)
    cited = [ref for s in found if s["supports"] for ref in s["supports"]["evidence"]]
    rows = [evidence[ref] for ref in dict.fromkeys(row["evidence"] + cited)]
    paths = [r["location"] for r in rows[: len(row["evidence"])]]
    return {
        "id": sources[0]["id"],
        "title": findings.plain_title(row["title"]),
        "description": findings.inline_code_only(row["description"]),
        "assetType": sources[0]["assetType"],
        "protocol": sources[0]["protocol"],
        "choice": sources[0]["choice"],
        "algorithms": list(algorithms.values()),
        "systems": found,
        "location": {"kind": "path", "values": findings.locations(row["locations"], paths)},
        "evidence": rows,
    }


def merge(cluster: list[dict], host: Callable) -> list[dict]:
    """Return the cluster as the model merges or splits it; raise ValueError if it can't."""
    canonical: dict[str, str] = {}
    evidence: dict[str, dict] = {}
    first: dict[tuple, str] = {}
    for row in (row for use in cluster for row in use["evidence"]):
        line = (row["location"], row["line"])
        if line not in first:
            first[line] = row["id"]
            evidence[row["id"]] = row
        canonical[row["id"]] = first[line]
    candidates = systems([remap(s, canonical) for use in cluster for s in use["systems"]])
    schema = copy.deepcopy(MERGE)
    schema["$defs"]["source"]["enum"] = [use["id"] for use in cluster]
    schema["$defs"]["evidence"]["enum"] = list(evidence)
    schema["$defs"]["location"]["enum"] = list(
        dict.fromkeys(row["location"] for row in evidence.values())
    )
    data = {
        "uses": [summary(use, canonical, candidates) for use in cluster],
        "systems": [
            {"index": i, "kind": row["kind"], "name": row["name"], "feature": row["feature"]}
            for i, row in enumerate(candidates)
        ],
        "evidence": list(evidence.values()),
    }
    answer = reply(host, MERGE_GUIDE, data, schema, f"Merging {len(cluster)} uses")["uses"]
    covered = {source for row in answer for source in row["sources"]}
    missing = [use["id"] for use in cluster if use["id"] not in covered]
    if missing:
        raise ValueError(f"the reply leaves out {', '.join(missing)}")
    return [
        combined(
            row,
            [use for use in cluster if use["id"] in row["sources"]],
            canonical,
            evidence,
            candidates,
        )
        for row in answer
    ]


def attempt(cluster: list[dict], host: Callable) -> tuple[list[dict], dict | None]:
    """Merge one cluster, or keep its uses and return a gap."""
    if len(cluster) == 1:
        return cluster, None
    try:
        return merge(cluster, host), None
    except (ValueError, model_host.HostTimeout) as error:
        row = cluster[0]["evidence"][0]
        reason = f"{len(cluster)} uses sharing this line not merged: {error}"
        progress.warn(reason)
        return cluster, {"location": f"{row['location']}:{row['line']}", "reason": reason}


def same_change(uses: list[dict], host: Callable) -> list[list[dict]]:
    """Groups of uses, possibly sharing no evidence, that one change fixes, as the model sees
    them across the whole list. Overlapping groups are joined."""
    schema = copy.deepcopy(SAME)
    schema["$defs"]["id"]["enum"] = [use["id"] for use in uses]
    data = {
        "uses": [
            {
                "id": use["id"],
                "title": use["title"],
                "description": use["description"],
                "algorithms": [row["name"] for row in use["algorithms"]],
                "locations": use["location"]["values"],
            }
            for use in uses
        ]
    }
    groups: list[set[str]] = []
    for ids in reply(host, SAME_GUIDE, data, schema, "Finding uses that one change fixes")[
        "groups"
    ]:
        joined = set(ids).union(*(g for g in groups if g & set(ids)))
        groups = [g for g in groups if not g & joined] + [joined]
    by_id = {use["id"]: use for use in uses}
    return [[by_id[i] for i in by_id if i in group] for group in groups]


def merge_same(uses: list[dict], host: Callable) -> tuple[list[dict], list[dict]]:
    """Merge the uses one change fixes across clusters; return the uses and any gaps."""
    if len(uses) < 2:
        return uses, []
    uses = [{**use, "id": f"r{i}"} for i, use in enumerate(uses)]
    try:
        groups = same_change(uses, host)
    except (ValueError, model_host.HostTimeout) as error:
        reason = f"uses not checked for ones that one change fixes: {error}"
        progress.warn(reason)
        return uses, [{"location": uses[0]["evidence"][0]["location"], "reason": reason}]
    grouped = {use["id"] for group in groups for use in group}
    result, gaps = [use for use in uses if use["id"] not in grouped], []
    for group in groups:
        merged, gap = attempt(group, host)
        result += merged
        gaps += [gap] if gap else []
    if groups:
        progress.step(f"Merged {len(groups)} groups of uses that one change fixes")
    return result, gaps


def number(uses: list[dict], target_id: str) -> list[dict]:
    """Give uses and evidence document-wide ids, remapping support references."""
    result, count = [], 0
    for n, use in enumerate(uses, 1):
        ids = {}
        for row in use["evidence"]:
            count += 1
            ids[row["id"]] = f"e{count}"
        rows = [
            {
                **s,
                "supports": {
                    **s["supports"],
                    "evidence": [ids[r] for r in s["supports"]["evidence"]],
                },
            }
            if s["supports"]
            else s
            for s in use["systems"]
        ]
        evidence = [{**row, "id": ids[row["id"]]} for row in use["evidence"]]
        result.append({**use, "id": f"{target_id}-{n}", "systems": rows, "evidence": evidence})
    return result


def reconcile(
    uses: list[dict], where: str, target_id: str, jobs: int, host: Callable = ask
) -> tuple[list[dict], list[dict]]:
    """Return the reconciled, renumbered uses and the gaps of failed model calls."""
    gaps = []
    progress.step(f"Reconciling {len(uses)} uses with {model_host.describe()}")
    try:
        names = canonical_names(uses, host)
        progress.step(f"Canonicalized {len(names)} system names to {len(set(names.values()))}")
    except (ValueError, model_host.HostTimeout) as error:
        names = {}
        reason = f"system names not canonicalized: {error}"
        progress.warn(reason)
        gaps.append({"location": where, "reason": reason})
    groups = clusters([renamed(use, names) for use in uses])
    multiple = sum(len(group) > 1 for group in groups)
    progress.step(f"Merging {multiple} clusters of uses that share evidence and algorithms")
    result = []
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        done = 0
        for group, (merged, gap) in zip(
            groups, pool.map(lambda g: attempt(g, host), groups), strict=True
        ):
            result += merged
            gaps += [gap] if gap else []
            if len(group) > 1:
                done += 1
                progress.item(done, multiple, f"Merged {len(group)} uses into {len(merged)}")
    result, more = merge_same(result, host)
    progress.step(f"Reconciled {len(uses)} uses into {len(result)}")
    return number(result, target_id), gaps + more
