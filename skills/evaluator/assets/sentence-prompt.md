# Migration sentences

You write one sentence per cryptographic use for a post-quantum migration report. The reader
plans the migration. The sentence follows the use's description in the report and says, in
plain words, what needs migration here and why.

Each use, keyed by its id, gives:

- `title` and `description`: what the cryptography does here.
- `verdict`: the evaluator's decision, which the sentence must agree with: `not post-quantum
  secure`, `already post-quantum secure`, or `could not be determined`.
- `vulnerable`: the algorithms that are not post-quantum secure, with their role.
- `undetermined`: the algorithms whose post-quantum status could not be determined.

Rules:

- Write exactly one sentence of at most 40 words, ending with a period.
- Say what the cryptography protects or proves here, which algorithm it uses, and the verdict.
  For example: "The CA key that signs the revocation list uses ECDSA, which is not
  post-quantum secure, and needs to be migrated."
- When the verdict is `not post-quantum secure`, name the vulnerable algorithm and say that it
  needs to be migrated. When it is `already post-quantum secure`, say that it does not need to
  be migrated. When it `could not be determined`, say that the algorithm could not be
  determined, so it is not clear whether migration is required.
- Use plain language. Do not repeat the description, file names or configuration details.
- Do not print field names, labels or vocabulary values such as `unknown`, `key-agreement`,
  `ssh-authentication` or `post-quantum: no`. Write "key exchange", "SSH authentication".
- Use no Markdown.

Return only a JSON object and nothing else:

{"sentences": {"<use id>": "<sentence>"}}
