# Cloud SSH key audits

Choose **SSH keys**, select a cloud source and enter the target name. Where
offered, choose **Capture live** or **Replay saved JSON**. For a
manifest run, use the [cloud collector guide](../skills/cloud-ssh/SKILL.md) for
target fields, permissions, and export formats.

| Source | Available collection |
| --- | --- |
| AWS EC2 key pairs, DigitalOcean team keys, Google Cloud OS Login profile | Live capture or saved JSON |
| Google Workspace Directory, Azure Compute | Saved JSON |

Live capture saves the provider's original JSON and a `replay.json` manifest in
the directory you choose. These files can contain account identities and public
keys. Keep the directory private; pass `replay.json` to `mtp run --manifest`
to repeat the audit without provider credentials.

## Prepare live capture

Set up provider access before launching `mtp`. Before any collection, live capture checks for
`DIGITALOCEAN_TOKEN`, the selected AWS CLI profile, and a signed-in gcloud account. The audit
shows setup commands and stops if any are missing. Provider permissions are checked during capture.

### AWS EC2

Use AWS CLI v2 credentials with `ec2:DescribeKeyPairs` for the selected account
and region. For IAM Identity Center, configure and sign in to a profile:

```sh
aws configure sso --profile sandbox
aws sso login --profile sandbox
aws sts get-caller-identity --profile sandbox --region us-east-1
aws ec2 describe-key-pairs --profile sandbox --region us-east-1 \
    --include-public-key --query 'length(KeyPairs)' --output text
uv run --frozen mtp
```

Replace the example profile and region, then enter the same values in the menu.
If you use custom AWS profile files,
set `AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` before signing in and
launching `mtp`. [AWS CLI authentication](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html).

### Google Cloud OS Login

Sign in to `gcloud` as the profile owner. Use the same project and account in the
menu; live capture reads that account's profile.

```sh
gcloud auth login user@example.test
gcloud compute os-login describe-profile --project=example-project \
    --account=user@example.test --format=json
uv run --frozen mtp
```

Replace the example project and email address. See the
[OS Login command](https://docs.cloud.google.com/sdk/gcloud/reference/compute/os-login/describe-profile).

### DigitalOcean

Use a token for the selected team with `ssh_key:read` and a team role that can
view SSH keys. Start `mtp` with the token in `DIGITALOCEAN_TOKEN`; the token
selects the team. See the [token setup and masked shell prompts](../skills/cloud-ssh/references/digitalocean-live.md).

For multiple teams, capture each with its own token, then replay the saved JSON
together. Google Workspace Directory and Azure Compute currently require saved
exports; see the [collector guide](../skills/cloud-ssh/SKILL.md#replay-saved-exports).
