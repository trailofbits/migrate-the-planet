# Evaluator text

Every sentence `evaluate.py assess` writes to `assessment.json`. Each `## key` section is one
template; its lines are joined with spaces. Placeholders use Python `str.format` syntax.

## date

{date:%B} {date.day}, {date.year}

## list-two

{first} and {last}

## list-more

{head}, and {last}

## algorithms-unknown

Unknown

## noun-related-crypto-material

key

## noun-certificate

certificate

## noun-protocol

protocol

## noun-algorithm

algorithm

## role-signature

signature

## role-key-agreement

key exchange

## role-kem

key exchange

## role-public-key-encryption

encryption

## role-aead

encryption

## role-block-cipher

encryption

## role-stream-cipher

encryption

## role-kdf

key derivation

## role-password-hash

key derivation

## role-hash

hash

## role-mac

message authentication

## role-other

key

## support-signature

post-quantum signatures

## support-key-agreement

post-quantum key exchange

## support-public-key-encryption

post-quantum encryption

## support-other

post-quantum replacements

## brief-no

not post-quantum secure

## brief-yes

already post-quantum secure

## brief-unknown

could not be determined

## named

{name} {role}

## fallback-no

The {algorithms} is not post-quantum secure and needs to be migrated.

## fallback-no-plural

The {algorithms} are not post-quantum secure and need to be migrated.

## fallback-yes

This {noun} is already post-quantum secure and does not need to be migrated.

## fallback-unknown

The algorithm could not be determined, so it is not clear whether migration is required.

## fallback-unknown-named

The post-quantum status of {algorithms} could not be determined, so it is not clear whether
migration is required.

## note-observed

{system} offers no {support}.

## note-intersection

No post-quantum replacement is supported by all of {systems}.

## supports

{system} {version} supports {family}.

## supports-unversioned

{system} supports {family}.

## supports-through

{system} {version} supports {family} through `{identifier}`.

## supports-unversioned-through

{system} supports {family} through `{identifier}`.

## recommend-host-key

Verify the `ssh-mldsa44-ed25519` host key against the fingerprint published by {service}.
Add the verified key to `~/.ssh/known_hosts`. With OpenSSH 10.6 or later, prefer this key
by setting `HostKeyAlgorithms ^ssh-mldsa44-ed25519` in the host's section of `~/.ssh/config`.

## recommend-upgrade-signature

Upgrade {system} to version {version} and replace the {current} key with an {selected} key.

## recommend-signature

Replace the {current} key with an {selected} key.

## recommend-upgrade-key-exchange

Upgrade {system} to version {version} and configure {selected} key exchange.

## recommend-key-exchange

Configure {selected} key exchange.

## recommend-reject

Stop accepting {current} and keep accepting {accepted}.

## recommend-support

Add support for {selected}.

## recommend-adopted

Replace {current} with {adopted}, as the code already does elsewhere.

## recommend-upgrade-other

Upgrade {system} to version {version} and replace {current} with {selected}.

## recommend-other

Replace {current} with {selected}.

## shortfall

No supported replacement matches the {requiredBits}-bit classical strength of {current};
{selected} is the strongest available.

## watch

Stay up to date on [{title}]({url}) to see if support for {support} becomes available.

## inspect

Manually review {locations} to determine if non-post-quantum keys or algorithms could be used,
and migrate to post-quantum alternatives if required.

## inspect-named

Verify the post-quantum status of {algorithms} at {locations}, and migrate to post-quantum
alternatives if required.

## summary-none

This assessment identified no uses of cryptography that are not post-quantum secure.

## summary-one

This assessment identified one use of cryptography that is not post-quantum secure and requires
migration.

## summary-many

This assessment identified {count} uses of cryptography that are not post-quantum secure and
require migration.

## unidentified-one

Additionally, the review identified one use of cryptography where the algorithm could not be
determined.

## unidentified-many

Additionally, the review identified {count} uses of cryptography where the algorithm could not
be determined.

## guidance

We generally recommend teams to start migrating the use of classical key agreement algorithms to
post-quantum alternatives to mitigate
[harvest-now decrypt-later](https://en.wikipedia.org/wiki/Harvest_now,_decrypt_later) attacks.
In light of recent [recommendations from the US government](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/), we also recommend teams to move away
from 256-bit elliptic curves even when no post-quantum alternative exists.

## group-repositories

Repositories

## group-github-users

GitHub users

## group-gitlab-users

GitLab users

## group-ssh-clients

SSH clients

## group-ssh-endpoints

SSH endpoints

## member

{member} ({group})

## target-github

GitHub

## target-gitlab

GitLab

## target-gcp

Google Cloud OS Login

## location-path

Path

## location-user

User

## location-host

Host

## location-endpoint

Endpoint

## location-organization

Organization

## user-title

SSH keys for {service} user {user}

## user-intro

This {service} account has {keys}.

## user-authentication-one

one SSH authentication key

## user-authentication-many

{count} SSH authentication keys

## user-commit-signing-one

one commit signing key

## user-commit-signing-many

{count} commit signing keys

## user-dual-role

If a key serves both roles, it appears in both tables.

## user-grouped

A count beside the username shows how many keys share the same type and recommendation.

## key-colors

Red in the "Currently used" column marks keys with a suggested replacement. Yellow marks
classical keys stronger than P-256 ({bits} bits of security) with no identified post-quantum
replacement. Green marks post-quantum keys.

## key-gray

Gray marks other keys without a suggested replacement.

## key-authentication

SSH authentication

## key-commit-signing

commit signing

## key-migrate

Migrate {current} keys to {target} for {role}.

## key-verify

Verify the post-quantum status of {current} first. If migration is needed, migrate to {target}
for {role}.

## review-manually

Review manually

## user-review-intro

Gray means no replacement is suggested. The evidence does not establish the post-quantum
status or classical strength of every key.

## user-review

For keys marked “Review manually”, verify the algorithm, its post-quantum status and its
classical strength before deciding whether to replace the key.

## user-secure

Green indicates that all listed keys are post-quantum secure. No changes are needed.

## user-vulnerable-one

This key remains vulnerable to quantum attacks. It is marked yellow because it exceeds the
{bits}-bit classical security threshold and no post-quantum replacement was identified.

## user-vulnerable-many

The classical keys shown in yellow remain vulnerable to quantum attacks. No post-quantum
replacement was identified for them, and they exceed the {bits}-bit classical security
threshold for an interim replacement.

## user-fallback

For rows that suggest `ecdsa-sha2-nistp521`, generate an interim classical key with
`ssh-keygen -t ecdsa -b 521`. Choose an unused filename when prompted.
This change does not provide post-quantum security.

## user-register

Register each replacement public key with {service} for the indicated role.
Before removing an old key, verify that every role it served works with its replacement.

## org-title

{org} SSH keys registered with {service}

## org-algorithms

{service} SSH keys

## org-intro

The tables list SSH keys registered for authentication or commit signing. A label such as (3 keys) means three keys share the displayed values. Where no post-quantum migration path is available, a suggested elliptic-curve key is an interim classical option. It does not provide post-quantum security.

## unknown-key-replacement

No documented replacement

## table-authentication

Authentication keys

## table-commit-signing

Signing keys

## column-username

Username

## column-username-id

Username/ID

## column-current

Currently used

## column-target

Suggested replacement

## org-composite

For migrations to {keys}, use OpenSSH 10.6 or later to generate a key
with `ssh-keygen -t mldsa44-ed25519`. Choose an unused filename when prompted.

## org-fallback

Only for rows that suggest `ecdsa-sha2-nistp521`, generate an interim classical key with
`ssh-keygen -t ecdsa -b 521 -f ~/.ssh/{file}_p521`.

## org-register

Register each new public key with {service} for the role shown in the table.
Verify that the new key works for that role before removing the old registration.

## org-recommendation

For keys marked for replacement, generate an interim classical key using `ssh-keygen -t ecdsa -b 521 -f ~/.ssh/{file}_p521`, then register the public key with {service} for the corresponding role (authentication or commit signing). After confirming the replacement works for that role, remove the obsolete key registration from {service} where appropriate.

## no-change

No change

## key-bits

({bits} bits)


## group-cloud-ssh

Cloud SSH key exports

## target-aws-ssh

Amazon EC2

## target-azure-ssh

Azure Virtual Machines

## target-do-ssh

DigitalOcean Droplets

## cloud-ssh-title

{org} SSH keys from {service}

## cloud-ssh-intro-aws-ssh-inventory

The table lists SSH authentication keys from the supplied AWS EC2 export. Username/ID shows the EC2 key pair ID.

## cloud-ssh-intro-digitalocean-ssh-inventory

The table lists SSH authentication keys from the supplied DigitalOcean team SSH key export. Username/ID shows the key ID from the DigitalOcean team's SSH key registry.

## cloud-ssh-intro-gcp-os-login-profile

The table lists SSH authentication keys from the supplied Google Cloud OS Login profile export. Username/ID shows the OS Login profile ID.

## cloud-ssh-intro-gcp-ssh-directory

The table lists SSH authentication keys from the supplied Google Workspace Directory export. Username/ID shows the user's primary email address.

## cloud-ssh-intro-azure-ssh-inventory

The table lists SSH authentication keys from the supplied Azure Compute exports. Username/ID shows the configured admin username when the key's path matches that account's `authorized_keys` file on a VM or scale set. Standalone SSH public-key resources and entries without a matching account show `unknown`.
