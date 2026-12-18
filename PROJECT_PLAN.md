# Cryptographic inventory and post-quantum migration

**Migrate the Planet (MTP)** is a local tool for people planning a post-quantum (PQ) migration.
For each use of cryptography, it answers four questions.

1. Which algorithm is in use?
2. What does it protect or authenticate?
3. Can this particular use move to a post-quantum replacement, and to which one?
4. Which evidence supports that answer? What is still unknown?

## Architecture

Three stages hand off three files. Each producer validates its file against the schema in
`schemas/` before writing it. [Pipeline design](docs/design/pipeline.md)

| Step | Who does it | What you get |
| --- | --- | --- |
| 1. Collect | A collector skill, one run per target | `findings.json`: each cryptographic use, its algorithms and parameters, the systems that must support a replacement, and the source evidence |
| 2. Evaluate | The evaluator skill | `research.json` for the products and services the findings name, then `assessment.json`: PQ status, migration path, strength-matched replacement and every sentence of the report |
| 3. Report | The reporter skill | `report.pdf` in the fixed report layout and `cbom.cdx.json` (CycloneDX 1.7) |

`mtp run --manifest targets.json --out DIR` runs all three. The orchestrator only runs jobs:
it starts the collector for each target, retries a failed collector process, then runs the
evaluator and the reporter. A failed run is simply run again; there is no saved state.

### Select targets

```json
{
  "targets": [
    {"id": "algo", "kind": "github-repository", "repository": "trailofbits/algo"},
    {"id": "example-user", "kind": "github-user", "username": "example-user"},
    {"id": "example-org", "kind": "github-organization", "organization": "example-org"},
    {"id": "laptop", "kind": "ssh-client", "hosts": ["github.com"]}
  ]
}
```

### Collectors

A collector reads its target, live or from a local path, and records what it observed:
title and description of each use, primitive, operation, protocol and algorithm family
(`schemas/vocabulary.json`, shared with cryptogrep), algorithm parameters, the products,
services or protocols that must support a replacement, and the evidence. A value the
evidence cannot establish is `unknown`. Installing a collector skill with a
`collector.json` adds its target kinds.

- **Repository collector:** Trailmark finds crypto call sites and configuration leads; a model
  investigates each lead and cites the source lines. Every citation is checked against the file.
- **SSH collector:** GitHub and GitLab account keys per user, organization, group or project;
  SSH endpoint key exchange and host keys; a local OpenSSH client's key exchange.
- **Cloud SSH collector:** SSH public-key registrations and Azure provisioning keys from
  live capture or saved provider JSON. See [supported sources](skills/cloud-ssh/SKILL.md).

### Evaluator

The evaluator holds the stable knowledge in `skills/evaluator/assets/reference.json`: PQ
status per algorithm family, replacement algorithms and their NIST categories, classical
strength tables and protocol-level replacements. What a product or service supports changes
over time, so the evaluator researches each one it needs per run and records the answer with
sources and quotes in `research.json`. It then decides, for every use:

- whether each alternative is post-quantum secure, and so whether migration is needed;
- whether every system the use depends on supports a common replacement;
- which replacement preserves the current classical strength, and any required upgrade.

It writes every sentence the report prints, and the basis for each decision.

### Reporter

The reporter renders `assessment.json` into the fixed report layout (Reviewed Targets,
Executive Summary, Cryptographic Use table, one page per use) and projects the uses to
CycloneDX. It writes no text of its own and reassesses nothing.

## Keep the decision traceable

- Each use cites its source: file and line, API resource or endpoint observation.
- Each verdict names its basis: the reference entry for the family, the research answer
  (with source URL and quote) or the observed capability for each system, the strength
  comparison and the selected replacement.
- Unknown stays unknown. A missing research answer is an error; an `unknown` answer leaves
  the migration path unknown and the recommendation says what to confirm.

## Quality gates

1. Each component has offline tests; `docs/examples/pipeline/` holds worked findings,
   research and the expected verdicts, which the evaluator's golden test checks.
2. Run labeled cases for wrappers, misleading names, unused dependencies, dynamic selection,
   both protocol roles, empty targets and missing access.
3. Compare a sample of findings **and files with no findings** with independent human review.
   Report missed uses, false positives and unresolved cases by target.
4. Check that research answers cite official sources and that each quote supports its claim.
5. Verify that synthetic secret markers stay out of model prompts, outputs and diagnostics.

## Delivery order

1. **Simplified pipeline.** Contracts, evaluator with research and strength matching, reporter,
   orchestrator, repository and SSH collectors.
2. **Calibrate on Algo and GitHub accounts.** Every non-PQ use with a known family, protocol
   and systems gets a Yes or No migration path; review titles, descriptions and research.
3. **Extend the collectors.** GitHub settings, AWS KMS/ACM/load balancers, OpenVPN and
   installed software, each emitting the same findings.
4. **Calibrate on an authorized pilot.** Publish measured detection performance and use the
   observed gaps to prioritize languages, parsers and protocols.
