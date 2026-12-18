---
name: repository-collector
description: Collect the cryptographic uses in one GitHub or local Git repository into findings.json for the post-quantum migration pipeline.
---

# Repository collector

```sh
uv run --frozen scripts/collect.py --target TARGET.json --out findings.json [--jobs 4]
```

The target follows `schemas/targets.json`:

```json
{"id": "algo", "kind": "github-repository", "repository": "trailofbits/algo", "ref": "main"}
```

- For a repository without a GitHub remote, use
  `{"id":"my-app","kind":"local-repository","repository":"My App","path":"/path/to/my-app"}`.
  The `repository` value is the display name in the report.
- Without `path`, a `github-repository` target shallow-fetches `repository` at `ref`
  (default `HEAD`) into a temporary directory. `ref` may be a branch, a tag or a commit.
- With `path`, it analyses that checkout. A relative path is resolved against the target file
  when calling the collector directly, or against the manifest when using `mtp`. The revision
  is `git rev-parse HEAD`. Tracked files must be unmodified, and a given `ref` must resolve
  to HEAD.

The output validates against `schemas/findings.schema.json` before it is written.

## How it works

1. **Leads.** Every tracked UTF-8 text file up to 500 KB, except lockfiles, is scanned line
   by line with `rules.json`. `name` terms start a token (`sign` matches `signature`) and
   span camelCase (`PublicKey`, `KeyPairGenerator`); `word` terms are whole tokens that may
   take a size (`rsa4096`, `aes256gcm16`); `value` terms sit inside one token or span whole
   tokens (`secp384r1`, `SHA-256`), never across words; `ignore` phrases (`signal`,
   `hash table`, `ansible_ssh_port`) suppress name matches. Trailmark adds call sites whose
   unqualified callee matches. Each lead's reasons name what matched (`text:x25519`,
   `call:Ed25519PrivateKey.generate`), and the lead carries the three lines on each side, the
   file's role (task, template, vars, config, code, test, doc) and, with Trailmark, the
   enclosing function, task or handler. The cryptography libraries that the dependency
   manifests declare (`pyproject.toml`, `requirements*.txt`, `package.json`, `go.mod`,
   `Cargo.toml`, `pom.xml`, `build.gradle`, `Gemfile`, `composer.json`, Ansible
   `requirements.yml`), matched against `dependencies.json`, go to every batch as context.
2. **Review.** Leads are grouped by component (an Ansible role, else a directory), with whole
   files and small neighbouring components packed into batches of at most 40 leads. Doc and
   test leads get no batch: each batch lists the doc and test files whose terms overlap its
   leads as search hints. The batches go to the configured model host (`claude` or `codex`;
   see `MTP_MODEL_HOST` in the orchestrator skill). The model reads and searches the
   checkout, and asks for a line's Trailmark neighbours (`related`), through inspection
   requests, then answers in the shape of `references/review.schema.json`, following
   `references/review.md`. Each turn sends only the latest results with the model's notes;
   an identical request is served once, and the last turn demands an answer.
3. **Findings.** The collector maps vocabulary spellings, per algorithm row, to
   `schemas/vocabulary.json` values, or `unknown`, and spells algorithm names in the shared
   scheme (`ECDSA secp384r1`, `ECDH secp384r1`, `X25519`, `RSA-4096`, `ML-KEM-768`,
   `HMAC-SHA-512`). It checks every citation against the file. A citation that doesn't match
   becomes a gap. So does an unresolved or unreviewed lead, and so does a use with no valid
   citation. The location row takes the one or two files the model chose for the reader
   (`locations`) that the use cites, or else the operative citation's path.
4. **Reconcile.** A setting can still be reported once per batch that cites it. One model
   call maps every system name to one vendor name per product (`references/names.md`).
   Uses that share an evidence line and an algorithm name, or share a line and have no
   algorithms, form a cluster. One model call per cluster (`references/merge.md`) returns
   the distinct uses in it, with a title, a description, evidence and locations from the
   cluster, and the indexes of the cluster's candidate systems that must support its
   replacement; the collector unions the algorithms of its source uses. An invalid systems
   choice falls back to the union of the source uses' systems. A reply that fails its
   schema, such as an overlong description, goes back to the model with the error, up to
   three times; then the original uses (or names) stay and a gap is recorded.

## Review trace

Next to `findings.json` (`out/findings/algo.json`), the collector writes
`algo.trace.json`, validated against `schemas/review-trace.schema.json`: every lead with its
reasons, role, batch and the model's decision (`used`, `dismissed`, `unresolved`,
`not-reviewed`, or `hint` for doc and test leads), and each batch's turns with every
inspection's action, arguments and result size. Every string in it passes the secret screen.
No later stage reads it.

## Secrets

Nothing the model sees, and nothing the findings cite, contains secret material:

- Files that hold secrets are not read at all: keys and keystores (`*.pem`, `*.key`, `*.p12`,
  `*.pfx`, `*.p8`, `*.jks`, `*.keystore`, `*.kdbx`), SSH private keys (`id_rsa`, `id_ed25519`,
  …; `.pub` files are read), environment files (`.env`, `.env.*`, `*.env`), credential files
  (`.netrc`, `.npmrc`, `.pypirc`, `.git-credentials`, `credentials`), a rendered
  `ipsec.secrets`, and Terraform `*.tfvars` and `*.tfstate`. The findings list them by path
  in a gap.
- Every other file is screened before the lead scan, Trailmark and the model see it:
  private-key blocks, credentials with a known format (`AKIA…`, `ghp_…`, `glpat-…`, `xox?-…`,
  `sk-…`), `PSK "…"` entries and secret-looking literal values of secret-named settings
  (`password`, `secret`, `token`, `api_key`, …) become `[redacted]`. Placeholders
  (`YOUR_TOKEN`, `{{ var }}`, `${VAR}`), paths, references and code stay, because they are
  evidence. Citations are checked against the screened text, so a redacted value cannot
  reach the report.

The rules are in `scripts/sensitive.py`.

## Model host safety

The model runs with no tools and no web search, from an empty temporary directory, without
the user's settings or MCP servers (`claude -p --tools "" --setting-sources ""`, or `codex
exec` with a read-only sandbox and the user config ignored). It sees repository text only
through the collector's replies, and the prompt marks that text as untrusted. `MTP_MODEL`
selects the model and `MTP_EFFORT` the thinking level; otherwise claude uses `claude-opus-5-5`
at `high`, and Codex its `~/.codex/config.toml` model at `low`.
If the host fails (login, credits), the collector stops with exit status 3 instead of
skipping leads, and the orchestrator does not retry it.

## Trailmark

Trailmark is in the optional `callgraph` extra. Its build needs Node.js and Tree-sitter CLI
0.27.2:

```sh
pnpm --allow-build=tree-sitter-cli --package=tree-sitter-cli@0.27.2 dlx \
  uv sync --frozen --extra callgraph
```

Download the grammars you need once while online, e.g.
`uv run python -c "import tree_sitter_language_pack as p; p.download(['python', 'go'])"`.
Only files whose grammar is cached are parsed. Without Trailmark, the findings carry a gap
saying the leads come from the text scan only.

## Progress

The script prints Markdown progress on stderr (`MTP_PROGRESS=json` or `quiet` to change it).
Relay it to the user as Markdown in your own words, as the orchestrator skill describes,
rather than showing raw tool output.
