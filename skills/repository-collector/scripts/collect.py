#!/usr/bin/env python3
"""Collect cryptographic uses from one GitHub repository target into findings.json."""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import dependencies
import leads
import progress
import reconcile
import review
import review_trace
import sensitive
from findings import Builder
from jsonschema import Draft202012Validator, ValidationError

SKILL = Path(__file__).resolve().parents[1]
SCHEMAS = SKILL.parents[1] / "schemas"
TARGET = Draft202012Validator(json.loads((SKILL / "schemas" / "targets.json").read_text()))
FINDINGS = Draft202012Validator(json.loads((SCHEMAS / "findings.schema.json").read_text()))
MAX_BYTES = 500_000
# Inherited GIT_DIR or GIT_INDEX_FILE (e.g. from a git hook) would redirect commands elsewhere.
GIT_ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


def git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
        env=GIT_ENV,
    ).stdout


def clone_url(repository: str) -> str:
    return f"https://github.com/{repository}.git"


def fetch(repository: str, ref: str, root: Path) -> None:
    git(root, "init", "--quiet")
    git(root, "fetch", "--quiet", "--depth", "1", clone_url(repository), ref)
    git(root, "checkout", "--quiet", "FETCH_HEAD")


def check_local(root: Path, ref: str | None) -> str:
    """Return HEAD of a clean local checkout, which must match ref when one is given."""
    revision = git(root, "rev-parse", "HEAD").strip()
    if git(root, "status", "--porcelain", "--untracked-files=no").strip():
        raise SystemExit(f"{root} has uncommitted changes to tracked files")
    if ref and git(root, "rev-parse", f"{ref}^{{commit}}").strip() != revision:
        raise SystemExit(f"{root}: ref {ref} is not the checked-out HEAD {revision}")
    return revision


def screened_files(root: Path) -> tuple[dict[str, list[str]], list[str], int]:
    """Read tracked UTF-8 text files, screened for secrets; skip files that hold secret material.

    Returns the screened files, the skipped secret files and the number of redactions.
    """
    files, skipped, redactions = {}, [], 0
    for path in git(root, "ls-files", "-z").split("\0"):
        file = root / path
        if not path or file.is_symlink() or not file.is_file():
            continue
        if sensitive.is_secret_file(path):
            skipped.append(path)
            continue
        raw = file.read_bytes()
        if len(raw) > MAX_BYTES or b"\0" in raw:
            continue
        try:
            lines, count = sensitive.screen(raw.decode("utf-8").splitlines())
        except UnicodeDecodeError:
            continue
        files[path] = lines
        redactions += count
    return files, skipped, redactions


def text_files(root: Path) -> dict[str, list[str]]:
    return screened_files(root)[0]


def analyse(target: dict, root: Path, revision: str, jobs: int) -> tuple[dict, dict]:
    """Return the findings and the review trace."""
    files, skipped, redactions = screened_files(root)
    progress.step(f"Scanning {len(files)} tracked text files at `{revision[:12]}`")
    if skipped or redactions:
        kept = f"{len(skipped)} files skipped, {redactions} values redacted"
        progress.step(f"Kept secrets from the model: {kept}")
    found, graph = leads.find(files)
    lead_files = len({lead["path"] for lead in found})
    progress.step(f"Found {len(found)} leads in {lead_files} files")
    builder = Builder(target["id"], files)
    if graph is None:
        reason = "Trailmark is not installed; leads come from the text scan only"
        progress.warn(reason)
        builder.gap(target["repository"], None, reason)
    if skipped:
        listed = ", ".join(f"`{path}`" for path in skipped)
        builder.gap(
            target["repository"], None, f"Files that hold secret material were not read: {listed}"
        )
    libraries = dependencies.find(files)
    if libraries:
        names = ", ".join(sorted({f"`{row['name']}`" for row in libraries}))
        progress.step(f"Cryptography libraries in the manifests: {names}")
    workspace = review.Workspace(files, libraries, graph)
    results = review.review(found, workspace, jobs, review.ask)
    for batch, answer, _ in results:
        builder.add_batch(batch["leads"], answer)
    record = review_trace.build(target, revision, graph is not None, libraries, found, results)
    uses, gaps = reconcile.reconcile(
        builder.uses, target["repository"], target["id"], jobs, reconcile.ask
    )
    document = {
        "schema": "mtp-findings/1",
        "collector": "repository-collector",
        "target": {
            "id": target["id"],
            "kind": target["kind"],
            "name": target["repository"],
            "revision": revision,
            "members": None,
        },
        "uses": uses,
        "gaps": builder.gaps + gaps,
    }
    return document, record


def collect(target_file: Path, jobs: int) -> tuple[dict, dict]:
    target = json.loads(target_file.read_text())
    TARGET.validate(target)
    progress.stage(f"Collect repository {target['repository']}", target=target["id"])
    if "path" in target:
        root = (target_file.parent / target["path"]).resolve()
        progress.step(f"Using the local checkout `{root}`")
        return analyse(target, root, check_local(root, target.get("ref")), jobs)
    with tempfile.TemporaryDirectory(prefix="mtp-repository-") as folder:
        root = Path(folder)
        progress.step(f"Fetching `{target['repository']}` at `{target.get('ref', 'HEAD')}`")
        fetch(target["repository"], target.get("ref", "HEAD"), root)
        return analyse(target, root, git(root, "rev-parse", "HEAD").strip(), jobs)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args()
    try:
        document, record = collect(args.target, args.jobs)
        FINDINGS.validate(document)
    except ValidationError as error:
        # Exit 3: the collector produced invalid output, a bug that rerunning would repeat after
        # another full review.
        where = "/".join(map(str, error.absolute_path))
        print(f"error: invalid output at /{where}: {error.message}", file=sys.stderr)
        return 3
    except review.HostError as error:
        # Exit 3: the model host itself failed (login, credits, limits); a retry cannot help.
        print(f"error: {error}", file=sys.stderr)
        return 3
    except subprocess.CalledProcessError as error:
        # A failed fetch is often transient (network, GitHub); exit 1 so it is retried.
        detail = (error.stderr or "").strip() or f"exit status {error.returncode}"
        print(f"error: `{' '.join(error.cmd[3:5])}` failed: {detail}", file=sys.stderr)
        return 1
    args.out.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n")
    review_trace.path_for(args.out).write_text(
        json.dumps(record, indent=2, ensure_ascii=False) + "\n"
    )
    uses, gaps = len(document["uses"]), len(document["gaps"])
    progress.done(f"{uses} uses and {gaps} gaps in `{args.out}`")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
