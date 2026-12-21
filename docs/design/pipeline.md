# Pipeline

```
manifest ──▶ collector (per target) ──findings.json──▶ evaluator ──assessment.json──▶ reporter ──▶ report.pdf, cbom.cdx.json
                                                          ▲   │
                                          reference.json ─┘   └─ research.json (products and services)
```

Each assessment runs collection, evaluation, and reporting in order. A failed collector can
be retried. Every producer validates its JSON against the applicable schema.
Live cloud SSH capture saves the native JSON and a replay manifest for later collection.

| File | Producer | Schema |
| --- | --- | --- |
| `findings.json` | collector, one per target | `schemas/findings.schema.json` |
| `<target>.trace.json` | repository collector, next to its findings | `schemas/review-trace.schema.json` |
| `research.json` | evaluator research step | `schemas/research.schema.json` |
| `assessment.json` | evaluator | `schemas/assessment.schema.json` |
| `cbom.cdx.json` | reporter | CycloneDX 1.7 |
| `report.pdf` | reporter | fixed template |

`skills/evaluator/assets/reference.json` (`schemas/reference.schema.json`) is the evaluator's
fixed knowledge: PQ status per algorithm family, replacement algorithms and their NIST
categories, classical strength tables, protocol-level replacements, and generic replacements.

## Model host

The repository review and the evaluator's research ask a model through `lib/model-host`,
which runs the operator's `claude` or `codex` CLI headlessly and parses one JSON reply. The
host comes from `--model-host` on `mtp`, then `MTP_MODEL_HOST`, then `claude` inside Claude
Code, then the one CLI installed; `MTP_MODEL` selects the model and `MTP_EFFORT` the thinking
level (defaults: `claude-opus-5-5` at `high` for claude; Codex's configured model at `low`),
and progress messages name both. Reviews run without tools; research may use only web search
and fetch. A failing host stops the stage; a timed-out
review batch becomes a gap. The same skills run from `mtp` or as a Claude Code or Codex
plugin (`.claude-plugin/`, `.codex-plugin/`), where the agent sets the host to itself.

## Progress

Every stage reports progress through `lib/progress` on stderr: Markdown by default (a heading
per stage, a bullet per step, `[i/n]` counters, warnings, summary tables and a `**Done:**`
line), JSON lines with `MTP_PROGRESS=json` or `mtp --progress json`, or nothing with `quiet`.
Stdout stays free for each stage's result. As a plugin, the agent relays these lines to the
user as Markdown instead of showing its tool calls.

## Orchestrator

The orchestrator only runs jobs. For each manifest target it runs the collector registered
for the target kind (`collector.json`), retrying a failed process up to three times. It then
runs the evaluator over all findings and the reporter over the assessment. A collector
that exits with status 3 reports a failure that retrying cannot help, such as a model host
without credits; the orchestrator stops at once.

## Collectors

A collector reads its target, live or from a local path, and writes `findings.json`. It
records what it observed and nothing it would have to guess:

- **title**: a short report title, e.g. "Server IKE SA key agreement",
  "GitHub P-256 signing key". It does not name the account; the location row does.
- **description**: at most three short sentences (300 characters) in plain language that
  say what the cryptography does here and for whom. One idea per sentence. Leave out
  configuration details; the location row already shows where to look. No verdict; the
  evaluator appends one sentence on what needs migration. It is Markdown limited to inline
  code spans:
  file paths and names, commands, configuration keys and values, function and method
  names, variable names and constants from code go in backticks
  (`` `roles/strongswan/defaults/main.yml` ``, `` `Ed25519PrivateKey.generate()` ``,
  `` `PRIVATE_KEY` ``); the reporter sets them in monospace. Algorithm and product names
  stay plain. No other Markdown (bold, links, lists, headings) is allowed, so model-written
  text cannot change the fixed report layout.
- **location**: the one file (or at most two) a reader should open for this use, most
  important first, chosen from the cited evidence.
- **assetType, protocol**: values from `schemas/vocabulary.json` (cryptogrep), or `unknown`.
- **choice**: who picks the algorithm at run time: `code`, `configuration` (a setting, a
  registered key, an operator), `peer` (the other party: code that verifies signatures,
  checks digests or decrypts data others produced, or accepts what a peer negotiates) or
  `unknown`. A `peer` use lists every algorithm the code accepts; when the code hands the
  choice to a library and names none, it lists none and names the format it implements as a
  system (Microsoft Authenticode `signature`). A system is listed once, as a product, service
  or protocol, never under two kinds; algorithm rows that differ only in how their condition
  is worded are one row.
- **algorithms**: one row per algorithm the evidence supports, with its display `name`,
  `family`, `primitive`, `operation` (vocabulary values or `unknown`) and known
  `parameters` (`curve`, `keyBits`, `parameterSet`, `hash`). A proposal such as
  `aes256gcm16-ecp384` has two rows: AES-256-GCM (`aead`, `encrypt`) and ECP384
  (`key-agreement`, `configure`). Empty when the algorithm is unknown.
- **names**: one scheme for every collector. Curves use their SECG names (`secp256r1`,
  `secp384r1`); ECDSA and ECDH with a curve are `ECDSA secp384r1` and `ECDH secp384r1`;
  `X25519`, `X448`, `Ed25519` and `Ed448` stand alone; RSA with a size is `RSA-4096`;
  ML-KEM and ML-DSA use their parameter set (`ML-KEM-768`); other names keep the vendor
  spelling with hyphens before numbers (`HMAC-SHA-512`). The SSH composite signature
  `ssh-mldsa44-ed25519` is one `Composite-ML-DSA` row with parameter set `ML-DSA-44` and
  curve `Ed25519`.
- **systems**: the products, services or protocols that must support a replacement, e.g.
  `{"kind": "product", "name": "strongSwan", "feature": "certificate-signature", "version":
  "unknown"}` or `{"kind": "service", "name": "GitHub", "feature": "git-commit-signing"}`.
  `supports` lists algorithms the collector *observed* the system accepting (e.g. an SSH
  endpoint's offered key exchanges), with evidence.
- **location**: `{"kind": "path" | "user" | "host" | "endpoint", "values": [...]}` for the
  report's location row. Members of an organization or group are written `member (org)`.
- **evidence**: source location, line and excerpt.

`system.feature` is an enum in the findings schema: a primitive (`signature`,
`key-agreement`, `kem`, …) or a protocol feature (`certificate-signature`,
`ike-key-exchange`, `ike-authentication`, `tls-key-exchange`, `tls-authentication`,
`ssh-key-exchange`, `ssh-host-key`, `ssh-authentication`, `git-commit-signing`), or `unknown`.
Use the vendor's own product name (`strongSwan`, `OpenSSH`, `Apple iOS and macOS`), the same
name for every use of that product, so one product is one research question.

A collector keeps secrets away from the model and out of its findings. The repository
collector does not read files that hold secret material (keys, `.env` and credential files)
and redacts private-key blocks, credentials with a known format and secret-looking literal
values in every file it does read, before any lead scan or model request. Skipped files are
listed by path in a gap.

The repository collector also writes a review trace next to its findings
(`findings/algo.json` → `findings/algo.trace.json`, `schemas/review-trace.schema.json`). It
records every lead with the rule terms or callee that matched, its file role, its batch and
the model's decision, dismissals included, and each batch's turns with every inspection's
action, arguments and result size. It exists to measure the review's precision, recall and
cost; no later stage reads it, and every string in it passes the secret screen.

One use is one change a migration makes, replacing one key or changing one algorithm setting,
reported once even when several files configure it. Everything that one change fixes is one
use: a key's generation, storage, the certificates and CRLs it signs, its export and the
authentication it performs; a kind of key generated the same way for every user or host; the
connections that take an algorithm from one shared setting. Uses that need separate changes,
such as keys with different roles, a separate algorithm protecting a key, or settings
configured independently, stay separate; so do the classic and the hybrid post-quantum
variant of a key type. A hybrid of a post-quantum and a classical algorithm is one algorithm
row with the post-quantum family, and a key is classified by what the use does with it. The
reviewed repository's own software is never a system: its code is changed in place. The
repository collector therefore reconciles its
reviewed uses before writing: uses that share algorithms and evidence lines are merged by the model into one use, which chooses the
evidence, locations and constraining systems that apply to the merged use; product names
are canonicalized across the repository. A use without algorithms that shares evidence with
a cluster joins the one cluster it shares most lines with. A final model pass over the whole
list then merges uses that one change fixes but that share no evidence, such as the same
encryption described where a file is written and in the code that does it.

The [cloud SSH collector](../../skills/cloud-ssh/SKILL.md) inventories registrations and
Azure provisioning keys from provider JSON. Live capture writes the native response and
a `replay.json` manifest, then collects findings through the same readers used for replay.
The findings carry the key type, owner when known, and the available registry name and
fingerprint. The PDF groups keys by username or ID, current algorithm, and replacement.

## Evaluator

`evaluate.py questions FINDINGS...` prints the distinct `(kind, name, feature)` product,
service and protocol questions of uses that need a path (an algorithm whose family is not
post-quantum secure), excluding systems answered by `supports` and protocols the reference
covers. A `peer` use that already accepts a post-quantum secure algorithm for a primitive needs
no research for it. A use whose algorithm is undetermined raises a question for each system it
names with a known feature. Each question lists the titles,
algorithms and operations of the uses that raised it, so research answers the concrete
need (importing PKCS#12 bundles on iOS, not "block ciphers"). A system whose feature is
`unknown` is researched for those uses too. The research step answers each one with
sourced web research (`research.py`, a model with web search) and writes `research.json`.
`evaluate.py assess FINDINGS... --research research.json` writes `assessment.json`. A
question without an answer is an error.

Research has two outcomes. `supported`: sources document post-quantum options, with the
product's identifier and first version (a bare version number). `unsupported`: no source
documents post-quantum support. Documentation rarely states that support is missing, so
not finding it counts as evidence that migration is not yet possible. The answer then
names the most relevant official page to follow (`watch`).

### Classify

1. Each algorithm row: `postQuantum` = `reference.families[family].postQuantum`, else
   `unknown`. `strengthBits` = `strength.curves[parameters.curve]`, else
   `strength.curves[name]`, else for RSA families the first `rsaKeyBits` row with
   `keyBits <= parameters.keyBits`, else `null`.
2. The use: no algorithms → **Unknown**; any `no` → **No**; all `yes` → **Yes**; else
   **Unknown**.

### Find a path (when the use is No, or Unknown with named systems)

Find one path per primitive (mapped through `reference.features`, so `kem` joins
`key-agreement`) among the use's vulnerable (`no`) algorithms, so a proposal
with AES-256-GCM and ECP384 is assessed for ECP384's key agreement only.

1. Collect the systems that constrain that primitive, in order:
   - each `use.systems` entry whose feature maps to it in `reference.features` (or whose
     feature is `unknown`): its `supports` list when present (`observed`), else the research
     answer for `(kind, name, feature)`;
   - the reference protocol entry for `(use.protocol, primitive)`, when one exists.
   Keep only observed or researched algorithms in `reference.algorithms` that apply to
   the path's primitive. `ssh-mldsa44-ed25519` requires explicit support and only applies
   to signature paths.
2. Any system with no PQ option (`unsupported`, empty protocol options, or an observed list
   with no known replacement) → migration **No**, using that system's note.
3. Else no constraining systems → options are `reference.generic[primitive]`, migration
   **Yes**.
4. Else options = algorithms every system supports, in the first system's order. None →
   **No** ("No post-quantum replacement is supported by all of …"). Some → **Yes**.

Before these steps, a `peer` use that already accepts a post-quantum secure algorithm for the
primitive needs no new algorithm: migration **Yes**, and the recommendation is to stop
accepting the vulnerable ones ("Stop accepting MD5 and SHA-1 and keep accepting SHA-256").

A use whose post-quantum status is Unknown gets a path for each primitive of the systems it
names, found the same way from research; its recommendation keeps the manual review and adds
the path's outcome (a page to follow, or the replacement to add).

The use's migration is **No** if any path is No, else **Unknown** if any is Unknown, else
**Yes**. PQ Yes → migration **N/A**. PQ Unknown with no path → migration **Unknown**.

### Match strength

Per path, `requiredBits` = the largest `strengthBits` among the vulnerable algorithms of that
primitive, or `null` if any of them is `null`. Order options by `categoryBits[category]`, then by option order.
Select the first option whose bits are at least `requiredBits`. If `requiredBits` is `null`,
select the strongest option. If no option is strong enough, select the strongest and say so.
Options without a category (symmetric) keep their order and the first is selected.

Upgrade: when the selected option has a `minVersion` for a product and the use's version is
`unknown`, `null` or lower, the recommendation includes the upgrade. When research names the
product's own `identifier` for the option (`ssh-mldsa44-ed25519`, `mlkem768`), the
recommendation names that identifier, in backticks.

### Text

The evaluator writes every sentence the report prints. It never prints internal labels such
as `unknown`, feature names or vocabulary values.

- `description` = collector description + **one sentence written by the evaluator's model**
  that says, in plain words, what needs migration in this use and why, on the general form
  "The CA key that signs the revocation list uses ECDSA, which is not post-quantum secure,
  and needs to be migrated." (or that it is already post-quantum secure, or that its
  algorithm could not be determined). The model sees the description, the vulnerable
  algorithms and their roles, and the verdict; the sentence must not contradict them. When
  a path is No, the blocking system's note follows as its own sentence.
- `recommendation`, from templates in `skills/evaluator/assets/text.md`:
  - Path Yes: names the system, the upgrade if any, and the selected replacement, e.g.
    "strongSwan 6.0.0 supports ML-KEM through `mlkem768`. Upgrade strongSwan to version
    6.0.0 and configure `mlkem768` key exchange." For a service's composite SSH host key,
    tell the client how to verify the published fingerprint and prefer that host key.
  - Path No because research found no support: one line with the `watch` link, e.g.
    "Stay up to date on [Apple's documentation on IKEv2 certificates](https://…) to see if
    support for post-quantum signatures becomes available." Null when a reference protocol
    entry blocks the path (its note already explains it).
  - Path Unknown or PQ Unknown: what to check, in words, at the use's location: "Manually
    review `roles/wireguard/tasks/keys.yml` to determine if non-post-quantum keys or
    algorithms could be used, and migrate to post-quantum alternatives if required."
  - PQ Yes: null.
  Recommendations are Markdown limited to inline code spans and links; links come only
  from research sources.
- Paths, file names and configuration identifiers in templates are wrapped in backticks.
- Executive summary: the count sentences and the harvest-now decrypt-later guidance paragraph
  from the current report.
- Reviewed Targets groups: `Repositories` (name, revision), `GitHub users` (users and
  `member (org)` for organization members), `GitLab users` (likewise for groups and
  projects), `Cloud SSH key exports`, `SSH clients`, `SSH endpoints`.
- Per-use **Target** row: repository name; `GitHub` or `GitLab` for account targets; the
  client or endpoint name otherwise. **Location** label: Path, User, Host or Endpoint.

### SSH keys for users, organizations, groups and projects

The collector records each key and role separately. The evaluator keeps each registration
in `uses` with its original ID, individual judgment, migration path and source evidence.
It writes one PDF finding in `pdfKeyInventories` for each nonempty GitHub user or
organization, GitLab user, group or project, and cloud SSH inventory. Each finding lists
its registrations in `useIds` and supplies the aggregate verdict, text and role tables.
These assessments use templates without a model call. A target with no recorded keys
appears only in Reviewed Targets and any applicable guide.

For every SSH key registration, including post-quantum keys, the evaluator saves
`uses[].cbom.role`. Other uses omit the field. Each registration must have one distinct
`systems[].feature`. GitHub and GitLab use `ssh-authentication` or `git-commit-signing`.
Cloud inventories require `ssh-authentication`. For AWS, Azure and DigitalOcean the evaluator
also checks `keyRegistration.sourceKind`. It rejects conflicting or missing evidence.

| Registration | Saved role | Appendix A |
|---|---|---|
| GitHub or GitLab authentication | `authentication` | Authentication |
| GitHub or GitLab signing | `commit-signing` | Commit signing |
| OS Login profile or Workspace Directory | `os-login-authentication` | OS Login authentication |
| EC2 key pair (`registry`) | `instance-provisioning` | Instance provisioning |
| Azure VM or scale set (`provisioning`) | `vm-provisioning` | VM provisioning |
| Azure or DigitalOcean key (`registry`) | `registered-ssh-key` | Registered SSH key |

- A user finding is titled "SSH keys for GitHub user `<username>`" (or GitLab). Its User
  field gives the username. The description counts registrations by role, so a key
  registered for both roles appears in both tables. When no change is suggested, the
  description distinguishes post-quantum keys from stronger classical keys.
  Without a confirmed post-quantum replacement, an unclassified key or a vulnerable
  key of unknown strength gets "Review manually" in account inventories.
- Organization, group and project findings use the title "`<org>` SSH keys registered with
  GitHub" (or GitLab) and the Organization field gives the organization name.
- The Target field names the service and the Algorithms field lists "GitHub SSH keys" or
  "GitLab SSH keys". Post-quantum secure is No when any key is vulnerable. Migration path
  available is the worst of the keys' paths.
- Tables "Authentication keys" and "Signing keys" (omitted when empty) with columns
  Username, Currently used, Suggested replacement. Usernames and identifiers are code spans;
  "No change" is plain. The evaluator groups rows with the same username, key type, verdict
  and replacement, appending a count such as `(3 keys)` for three keys. The count is plain
  Open Sans text. "Currently used"
  contains the key's identifier (`ssh-ed25519`), the size for RSA keys
  (`` `ssh-rsa` (4096 bits) ``), its post-quantum verdict, and the evaluator's action.
- The PDF colors only the current key cell. A post-quantum key is green. Red means
  `replace`. Yellow means `retain-classical`, reserved for known classical keys above
  `reference.classicalFallback.ssh.maxBits` (128 bits) with no confirmed post-quantum
  replacement. Other `no-change` keys are gray, including cloud keys at or below that
  threshold with no documented replacement.
- For each role with a confirmed signature migration path and a selected algorithm,
  the table and recommendation name the post-quantum replacement. A key with unknown
  status retains its Unknown verdict. The recommendation asks the reader to verify
  the key first and migrate if needed. Where no path exists, account inventories
  suggest the interim `ecdsa-sha2-nistp521` fallback only for known classical keys
  at or below the threshold.
- When any key uses the classical fallback, the recommendation
  gives the `ssh-keygen` command, the relevant registration role, and removal of obsolete
  registrations after the replacement works where appropriate. If the tables suggest
  `ssh-mldsa44-ed25519`, include its OpenSSH version and generation command, preserve any
  strength warnings, and scope each command to the matching rows.

`basis` records each alternative's primitive, reference pointer and strength, and one entry
per path: every constraining system with its source (`systems/<i>`, `answers/<i>`,
`observed`, `generic/<primitive>`), the common options, the selected option and any upgrade.

Uses follow Reviewed Targets order (group order, then input order). SSH registrations
retain collector order. Other uses within a target sort by what the reader can act on:
post-quantum
No with migration Yes, No, Unknown; then post-quantum Unknown; then Yes. Ties sort by protocol,
then title.

## Reporter

The reporter reads only `assessment.json`. For this release, the PDF shows migration findings
whose saved verdict concerns public-key encryption, signatures, key agreement, or key
encapsulation. It omits standalone hashes, symmetric cryptography, and unknown uses without a
public-key path. A mixed use remains when a public-key alternative supports the use's saved
verdict; its description and recommendation remain as saved. The PDF executive summary counts
only the printed findings, using their saved verdicts. Each saved SSH inventory appears
at its first registration. Every registration in that inventory links to the same finding
from the appendix. The fixed layout contains the cover, Reviewed Targets, Executive Summary,
Cryptographic Use table, one page per visible finding, and Appendix A CBOM.
The template supplies fixed headings, field labels, section intros, and the
executive summary's appendix link. A use's recommendation and `tables` follow its description.
Table titles and column headers appear only where each table starts, even when its rows continue
onto another page.
Cells render code spans in monospace, like running text.

The PDF appendix and CycloneDX 1.7 CBOM both retain every recorded algorithm, including hashes
and symmetric cryptography, and every named protocol. CycloneDX identifies algorithms by
name, family, primitive and parameters. The Component column in Appendix A shows only the
algorithm or protocol name on one line. For SSH keys it uses the provider identifiers
recorded in account and cloud inventories. For example, `ssh-ed25519` and
`sk-ssh-ed25519@openssh.com` appear on separate rows even when they share one CycloneDX
component. If the identifier is null, the Component column shows the algorithm name.
Each distinct SSH key role gets its own row for that component and identifier. The row
links only to findings with that role. Other algorithms show their primitive and operation.
The appendix lists each named protocol once. A dash marks a component without a PDF finding.
The saved SSH role does not affect CycloneDX component identity or occurrences.

Backtick spans in descriptions, recommendations and summary text are printed in the report's
monospace font without the backticks, and Markdown links in recommendations and summary text
are printed as links; everything else is printed as given. The CBOM takes
each algorithm's primitive and operation from its own row. CycloneDX reads `uses` directly.
For each SSH registration, only its own algorithm and protocol receive its evidence. Each
occurrence has a `bom-ref` derived from the use ID, evidence index and component reference.
This preserves both roles when a single public key and URL serve authentication and signing.
