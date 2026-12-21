---
name: github-ssh
description: Collect SSH key registrations of GitHub and GitLab accounts, the key exchange and host keys of github.com:22 and gitlab.com:22, and an OpenSSH client's key exchange, as findings.json.
---

# GitHub and GitLab SSH collector

## Contents

- [Usage](#usage)
- [Tokens and scopes](#tokens-and-scopes)
- [SSH probes](#ssh-probes)
- [Progress](#progress)

## Usage

```sh
uv run --frozen scripts/collect.py --target target.json --out findings.json
```

The command reads one target, validates it against `schemas/targets.json`, collects live data and
writes `findings.json` validated against `schemas/findings.schema.json`. On failure it prints the
error, writes nothing and exits 1.

| Kind | Target | Uses |
| --- | --- | --- |
| `github-user`, `gitlab-user` | `{"id":"u","kind":"github-user","username":"octocat"}` | One per registered key and role (signing, authentication) |
| `github-organization` | `{"id":"o","kind":"github-organization","organization":"example","membershipScope":"public"}` | The same, for every listed member |
| `gitlab-group`, `gitlab-project` | `{"id":"g","kind":"gitlab-group","group":"gitlab-org/ci","scope":"direct"}` | The same, for every listed member |
| `github-endpoint`, `gitlab-endpoint` | `{"id":"e","kind":"github-endpoint","endpoint":"github.com:22"}` | The KEX offer, and one per confirmed host-key signature |
| `ssh-client` | `{"id":"c","kind":"ssh-client","hosts":["github.com"],"path":"/etc/ssh-alt"}` | One per host: the client's KEX list |

## Tokens and scopes

- `GH_TOKEN` is sent as a Bearer token to `api.github.com`. `membershipScope` `public` (default)
  lists public members and records the gap "Only public members are listed."; `token-visible`
  lists the members the token can see and requires the token's active membership.
- `GITLAB_TOKEN` is sent as `PRIVATE-TOKEN` to `gitlab.com/api/v4`. `scope` `direct` (default) lists
  the namespace's own members; `all-visible` adds inherited and invited members. Without a token
  the listing is recorded as a gap.
- A member listing or a member's key listing that fails part-way is recorded as a gap. A failure
  of the target's own listing is an error.

## SSH probes

Probes run the local `ssh` with `-F /dev/null` and no user authentication, verifying the server
against the service's published host keys (GitHub `/meta`, GitLab's documented known_hosts in
`scripts/gitlab_known_hosts`). Endpoint targets confirm each offered host-key algorithm with its
own connection. If the endpoint advertises `ssh-mldsa44-ed25519` but the local client cannot
verify it, the collector records a gap and leaves host-key `supports` null. The evaluator
then researches the service. Only a verified handshake produces a host signature use.

Account targets read the endpoint's `server-sig-algs` advertisement as
interoperability evidence for authentication keys. The evaluator researches authentication
and commit signing separately. The shared parser recognizes `ssh-mldsa44-ed25519` as a
composite ML-DSA-44 and Ed25519 signature. The experimental `@openssh.com` variant remains
unclassified.

Client targets read `ssh [-F PATH/config] -G HOST` and `ssh -V`. For hosts resolving to
`github.com:22`, `ssh.github.com:443`, `gitlab.com:22` or `altssh.gitlab.com:443`, they negotiate
with the client's KEX list and record the endpoint's offer as the service's `supports`.

## Progress

The script prints Markdown progress on stderr (`MTP_PROGRESS=json` or `quiet` to change it).
Relay it to the user as Markdown in your own words, as the orchestrator skill describes,
rather than showing raw tool output.
