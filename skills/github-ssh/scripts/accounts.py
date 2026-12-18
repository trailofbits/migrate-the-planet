"""List GitHub and GitLab members and their registered SSH keys over REST."""

import json
import os
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from http.client import HTTPException
from urllib.parse import quote
from urllib.request import Request, urlopen

import progress

GITHUB_API = "https://api.github.com"
GITLAB_API = "https://gitlab.com/api/v4"
TIMEOUT = 15
REQUEST_ERRORS = (OSError, HTTPException, ValueError, KeyError, TypeError)
GITHUB_ROLES = (("ssh_signing_keys", "signing"), ("keys", "auth"))
GITLAB_ROLES = {"auth": ["auth"], "signing": ["signing"], "auth_and_signing": ["signing", "auth"]}


@dataclass(frozen=True)
class Registration:
    user: str
    role: str
    key: str
    url: str


@dataclass
class Listing:
    service: str
    members: list[str] | None
    owner: str | None
    registrations: list[Registration] = field(default_factory=list)
    gaps: list[dict] = field(default_factory=list)


def fetch(url: str, headers: dict[str, str]) -> tuple[object, str]:
    """Return the decoded JSON body and the Link header of one GET request."""
    with urlopen(Request(url, headers=headers), timeout=TIMEOUT) as response:
        return json.load(response), response.headers.get("Link", "")


def pages(url: str, headers: dict[str, str]) -> Iterator[dict]:
    page = 1
    while True:
        data, link = fetch(f"{url}?per_page=100&page={page}", headers)
        if not isinstance(data, list):
            raise ValueError(f"{url} did not return a list")
        yield from data
        if 'rel="next"' not in link:
            return
        page += 1


def github_headers(token: str) -> dict[str, str]:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "mtp-github-ssh"}
    return headers | ({"Authorization": f"Bearer {token}"} if token else {})


def gitlab_headers(token: str) -> dict[str, str]:
    return {"User-Agent": "mtp-github-ssh"} | ({"PRIVATE-TOKEN": token} if token else {})


def github_keys(user: str, headers: dict[str, str]) -> list[Registration]:
    found = []
    for endpoint, role in GITHUB_ROLES:
        url = f"{GITHUB_API}/users/{quote(user, safe='')}/{endpoint}"
        found += [Registration(user, role, entry["key"], url) for entry in pages(url, headers)]
    return found


def gitlab_keys(user: str, headers: dict[str, str]) -> list[Registration]:
    url = f"{GITLAB_API}/users/{quote(user, safe='')}/keys"
    entries = list(pages(url, headers))
    return [
        Registration(user, role, entry["key"], url)
        for role in ("signing", "auth")
        for entry in entries
        if role in GITLAB_ROLES[entry["usage_type"]]
    ]


def member_listing(url: str, headers: dict[str, str], login: str, location: str) -> Listing:
    """List members; a failure after some members were listed is a gap."""
    members, gaps = [], []
    try:
        for entry in pages(url, headers):
            members.append(entry[login])
    except REQUEST_ERRORS as error:
        if not members:
            raise
        gaps.append({"location": location, "reason": f"The member listing is incomplete: {error}."})
    members = sorted(set(members), key=str.casefold)
    return Listing("", members, location, gaps=gaps)


def add_member_keys(listing: Listing, keys: Callable[[str], list[Registration]]) -> Listing:
    members = listing.members or []
    for index, user in enumerate(members, 1):
        try:
            found = keys(user)
        except REQUEST_ERRORS as error:
            reason = f"The keys of {user} could not be listed: {error}."
            listing.gaps.append({"location": f"{user} ({listing.owner})", "reason": reason})
            progress.item(index, len(members), f"Could not list the keys of `{user}`")
            continue
        listing.registrations += found
        progress.item(index, len(members), f"`{user}` has {len(found)} registered keys")
    return listing


def require_membership(organization: str, headers: dict[str, str]) -> None:
    url = f"{GITHUB_API}/user/memberships/orgs/{quote(organization, safe='')}"
    membership, _ = fetch(url, headers)
    if not isinstance(membership, dict) or membership.get("state") != "active":
        raise ValueError(f"GH_TOKEN is not an active member of {organization}")


def github(target: dict) -> Listing:
    token = os.environ.get("GH_TOKEN", "")
    headers = github_headers(token)
    if "username" in target:
        user = target["username"]
        return Listing("GitHub", None, None, github_keys(user, headers))
    organization = target["organization"]
    endpoint = "public_members"
    if target.get("membershipScope", "public") == "token-visible":
        if not token:
            raise ValueError("token-visible membership needs GH_TOKEN")
        require_membership(organization, headers)
        endpoint = "members"
    url = f"{GITHUB_API}/orgs/{quote(organization, safe='')}/{endpoint}"
    listing = member_listing(url, headers, "login", organization)
    listing.service = "GitHub"
    if endpoint == "public_members":
        listing.gaps.insert(
            0, {"location": organization, "reason": "Only public members are listed."}
        )
    return add_member_keys(listing, lambda user: github_keys(user, headers))


def gitlab(target: dict) -> Listing:
    token = os.environ.get("GITLAB_TOKEN", "")
    headers = gitlab_headers(token)
    if "username" in target:
        user = target["username"]
        return Listing("GitLab", None, None, gitlab_keys(user, headers))
    resource, namespace = (
        ("groups", target["group"])
        if "group" in target
        else (
            "projects",
            target["project"],
        )
    )
    suffix = "/all" if target.get("scope", "direct") == "all-visible" else ""
    url = f"{GITLAB_API}/{resource}/{quote(namespace, safe='')}/members{suffix}"
    listing = member_listing(url, headers, "username", namespace)
    listing.service = "GitLab"
    if not token:
        reason = "Members were listed without GITLAB_TOKEN; only publicly visible members appear."
        listing.gaps.insert(0, {"location": namespace, "reason": reason})
    return add_member_keys(listing, lambda user: gitlab_keys(user, headers))
