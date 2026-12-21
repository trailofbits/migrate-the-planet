# Post-quantum support research

You answer one question: does a product, service or protocol support post-quantum replacements
for one feature? A protocol is a format or standard, such as Microsoft Authenticode or OpenPGP:
answer whether its specification defines the replacement, and from which version. The question,
the research date and the allowed algorithm names follow as JSON.

The question lists the uses that raised it: their titles, the algorithms that need replacing
and the operations performed. Answer the concrete need those uses describe. For example, when
the uses import PKCS#12 bundles on iOS, research whether iOS can import PKCS#12 bundles
protected with post-quantum secure algorithms, not whether Apple platforms offer block ciphers.
When the feature is `unknown`, the collector could not name the feature; work out from the uses
what the system must support. Still copy `kind`, `name` and `feature` into your answer exactly as
the question gives them, including `unknown`.

Rules:

- Search the web. Use official sources only: the vendor's documentation, release notes,
  changelog or blog, or the governing standard. Do not cite forums or third-party summaries.
- For every source, copy an exact quote from the page that supports your answer.
- `status` has two values:
  - `supported` when the sources document that the feature accepts one or more of the allowed
    algorithms.
  - `unsupported` otherwise. Documentation rarely states that support is missing, so when you
    find no documented post-quantum support, the answer is `unsupported`.
- For SSH services, check user authentication, Git commit signing and host signatures
  independently. For the GitLab service, check GitLab.com. A server advertisement for one
  role does not establish support for another. Use the exact composite algorithm name
  (`ssh-mldsa44-ed25519`) when documented. Do not list its components as separate options
  or treat the experimental `@openssh.com` variant as equivalent.
- `options` lists each supported algorithm. `algorithm` must be exactly one of the allowed
  names. `minVersion` is the first release that supports it as a bare version number (`26`,
  `6.0.0`, not `iOS 26` or `macOS 26`), or null when versions do not apply (for example a
  hosted service). Leave `options` empty when `status` is `unsupported`.
- `identifier` is the exact name the product uses to configure that option (for example
  `mlkem768` in a strongSwan proposal or `ssh-mldsa44-ed25519` as an OpenSSH key type), copied
  from a source quote. Use null when no source names one; do not construct it from the
  algorithm name.
- `note` is null when `status` is `supported`. Otherwise it is one plain sentence for the
  report that names the system and says what its documentation does cover, e.g. "Apple
  documents RSA and ECDSA certificates for IKEv2 VPN authentication." Do not print feature
  names or labels such as `unknown`. The note is Markdown limited to inline code spans: put
  configuration names, commands, file names and function names in backticks, and use no other
  Markdown.
- `watch` is null when `status` is `supported`. Otherwise it is the most relevant official
  page for the reader to follow for future post-quantum support of this need: its `title`,
  written as a phrase that reads well after "Stay up to date on" (e.g. "Apple's documentation
  on IKEv2 certificates"), and its `https` URL.

Return only a JSON object with these fields and nothing else:

{"kind": "...", "name": "...", "feature": "...", "status": "supported|unsupported",
 "options": [{"algorithm": "...", "identifier": "..." | null, "minVersion": "..." | null}],
 "note": "..." | null,
 "watch": {"title": "...", "url": "https://..."} | null,
 "sources": [{"title": "...", "url": "https://...", "quote": "..."}]}
