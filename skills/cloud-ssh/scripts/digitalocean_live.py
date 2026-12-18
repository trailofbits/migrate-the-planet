"""Capture the DigitalOcean SSH key registry as a replayable set of native JSON pages."""

import os
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, OpenerDirector, Request, build_opener

from provider_exports import DO, digitalocean_next_page
from sources import read_export

KEYS_URL = "https://api.digitalocean.com/v2/account/keys"
CREDENTIAL_HINTS = {
    401: "The token was rejected. Set DIGITALOCEAN_TOKEN to a valid token for the intended team "
    "in the shell that launches mtp. Replace it if it has expired or been revoked.",
    403: "Access to SSH keys was denied. Check that the token is for the intended team, that "
    "it grants ssh_key:read, and that your team role can read SSH keys.",
}


class CredentialsError(ValueError):
    """The operator must provide a team token with read access."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def next_url(current: str, continuation: str) -> str:
    url = urljoin(current, continuation)
    parts, expected = urlsplit(url), urlsplit(KEYS_URL)
    if parts._replace(query="") != expected:
        raise ValueError("DigitalOcean returned a continuation outside the SSH keys endpoint.")
    return url


def fetch_page(opener: OpenerDirector, url: str, token: str) -> bytes:
    request = Request(url, headers={"Accept": "application/json"}, method="GET")
    request.add_unredirected_header("Authorization", f"Bearer {token}")
    try:
        with opener.open(request, timeout=30) as response:
            return response.read()
    except HTTPError as error:
        error.close()
        message = f"DigitalOcean SSH key capture failed (HTTP {error.code})."
        if hint := CREDENTIAL_HINTS.get(error.code):
            raise CredentialsError(f"{message} {hint}") from None
        if error.code == 429:
            message += " The API rate limit was reached. Wait before running capture again."
        raise ValueError(message) from None
    except (URLError, TimeoutError):
        raise ValueError(
            "Could not reach the DigitalOcean SSH keys API. Check your connection."
        ) from None


def save_exports(scope: str, token: str, staging: Path, snapshot: Path) -> list[dict]:
    opener = build_opener(NoRedirect())
    seen = set()
    pages = []
    url = KEYS_URL
    while True:
        if url in seen:
            raise ValueError("DigitalOcean returned a repeated SSH key pagination link.")
        seen.add(url)
        filename = f"ssh-keys-{len(pages) + 1:04d}.json"
        path = staging / filename
        path.write_bytes(fetch_page(opener, url, token))
        continuation = digitalocean_next_page(read_export(path, DO))
        pages.append({"format": DO, "scope": scope, "path": str(snapshot / filename)})
        if continuation is None:
            return pages
        url = next_url(url, continuation)


def token() -> str:
    value = os.environ.get("DIGITALOCEAN_TOKEN", "").strip()
    if not value:
        raise CredentialsError("Set DIGITALOCEAN_TOKEN to a read token for the DigitalOcean team.")
    if any(not "!" <= character <= "~" for character in value):
        raise CredentialsError("DIGITALOCEAN_TOKEN must contain a single API token.")
    return value
