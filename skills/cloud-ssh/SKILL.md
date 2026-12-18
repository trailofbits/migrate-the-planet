---
name: cloud-ssh
description: Inventory cloud SSH public keys for post-quantum assessment. Capture AWS EC2 key pairs, DigitalOcean team keys, and Google Cloud OS Login profiles live, or read saved AWS, Azure, DigitalOcean, and Google Cloud exports.
---

# Cloud SSH key collector

Choose **SSH keys** in the TUI, select a cloud source and enter the target name.
Where offered, choose **Capture live** or **Replay saved JSON**. Choose where to save live evidence or
enter the paths to saved pages in request order.
For a manifest-driven run, use `mtp collect` for findings or `mtp run` for the PDF and
CycloneDX inventory.

Live capture for Google Workspace Directory and all three Azure Compute formats
(SSH public key resources, virtual machines, and virtual machine scale sets) is
work in progress and planned for a later update. Use saved JSON for these sources today.

## Credentials and permissions

The permissions below apply to fetching evidence. Replay of saved JSON uses no cloud credentials.

The TUI saves target settings such as the AWS profile or Google account name in the manifest.
Set up credentials before launching the TUI. For live DigitalOcean capture, the directory
prompt warns if `DIGITALOCEAN_TOKEN` is missing. Providers check permissions when the collector runs.

| Source | Capture | Credentials and permissions |
| --- | --- | --- |
| AWS EC2 | Live or saved export | AWS CLI v2 credentials with `ec2:DescribeKeyPairs` for the selected account and region. [AWS permissions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html) |
| DigitalOcean team | Live or saved export | Team role with SSH key read access, such as **Resource Viewer**, and a team token with `ssh_key:read` in `DIGITALOCEAN_TOKEN`. [Token setup](references/digitalocean-live.md) |
| Google Cloud OS Login | Live or saved export | `gcloud auth login` as the profile owner and a Google Cloud project ID. [OS Login command](https://docs.cloud.google.com/sdk/gcloud/reference/compute/os-login/describe-profile) |
| Google Workspace Directory | Saved export | Workspace **Users → Read** for the users in scope and an OAuth token with `https://www.googleapis.com/auth/admin.directory.user.readonly`. The OAuth client's project needs the Admin SDK API enabled. [Directory API setup](https://developers.google.com/workspace/admin/directory/v1/quickstart/python) |
| Azure Compute | Saved export | Azure Resource Manager sign-in with subscription **Reader** or `Microsoft.Compute/sshPublicKeys/read`, `Microsoft.Compute/virtualMachines/read`, and `Microsoft.Compute/virtualMachineScaleSets/read` for the exports you need. [Azure permissions](https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/compute) |

## Capture live

Use the [live capture setup commands](../../docs/cloud-ssh.md#prepare-live-capture) before starting
the TUI or CLI. AWS capture covers one account and region. OS Login reads one signed-in
Google account's profile. DigitalOcean capture
uses the team associated with `DIGITALOCEAN_TOKEN`. For multiple DigitalOcean teams, run
live capture separately with each team's token, then replay the JSON together.

Save a manifest such as `cloud-targets.json`. This example reads one AWS account and region.
Set `capture.profile` for a named AWS CLI profile or omit it to use the CLI's current credentials.

```json
{
  "targets": [{
    "id": "ec2-ssh",
    "kind": "aws-ssh-inventory",
    "name": "Example AWS account",
    "capture": {
      "region": "us-east-1",
      "scope": "Example AWS account / us-east-1",
      "directory": "evidence/aws"
    }
  }]
}
```

Set `capture.profile` to select a named AWS CLI profile. For OS Login, choose a target ID
and name, set `kind` to `gcp-os-login-profile`, and use
`"capture": {"project": "example-project", "directory": "evidence/os-login"}`.
Set `capture.account` to select a specific signed-in `gcloud` account. For DigitalOcean,
use the [team capture instructions](references/digitalocean-live.md).

From the repository root, run the manifest.

```sh
uv run --frozen mtp run --manifest cloud-targets.json --out cloud-assessment --model-host codex
```

Use `--model-host claude` for Claude, or `--research FILE` to run a cloud-only report without a
model call. Live capture prints the path to a directory containing the original JSON and
`replay.json`. Use that replay manifest to run again from the saved evidence. The report is
`cloud-assessment/report.pdf`.

## Replay saved exports

Select saved JSON in the TUI or pass the captured `replay.json` to `mtp run --manifest`.
To bring your own exports, use the following target kinds and native response formats.

| Target kind | Format or path | Native response |
| --- | --- | --- |
| `aws-ssh-inventory` | `aws-ec2-key-pairs` | `aws ec2 describe-key-pairs --include-public-key --output json` |
| `digitalocean-ssh-inventory` | `digitalocean-ssh-keys` | `GET /v2/account/keys` |
| `gcp-os-login-profile` | One path string | `gcloud compute os-login describe-profile --format=json` |
| `gcp-ssh-directory` | Path strings | [Directory users.list](https://developers.google.com/workspace/admin/directory/reference/rest/v1/users/list) |
| `azure-ssh-inventory` | `azure-ssh-public-keys` | [SSH Public Keys List By Subscription](https://learn.microsoft.com/en-us/rest/api/compute/ssh-public-keys/list-by-subscription) |
| `azure-ssh-inventory` | `azure-virtual-machines` | [Virtual Machines List All](https://learn.microsoft.com/en-us/rest/api/compute/virtual-machines/list-all) |
| `azure-ssh-inventory` | `azure-vm-scale-sets` | [Virtual Machine Scale Sets List All](https://learn.microsoft.com/en-us/rest/api/compute/virtual-machine-scale-sets/list-all) |

Replace `capture` with `exports` in the target. For OS Login, supply one profile JSON file.
For Workspace Directory, use a list of page paths. For AWS, Azure,
and DigitalOcean, use entries such as
`{"format":"aws-ec2-key-pairs","scope":"Example AWS account / us-east-1","path":"ec2-key-pairs.json"}`.
Use a distinct scope per AWS account and region, Azure subscription, or DigitalOcean team.
Save paginated responses in request order. Relative paths use the directory where you run `mtp`.

For a full Workspace directory, set `customer=my_customer`, `viewType=admin_view`, `projection=full`,
and `fields=kind,nextPageToken,users(primaryEmail,sshPublicKeys)`. A name-only OS Login profile is
a valid empty result.

## Read the report

The report columns are **Username/ID**, **Currently used**, and **Suggested replacement**.
**Username/ID** shows the EC2 key pair ID for AWS, the team registry key ID for DigitalOcean,
the profile ID for Google Cloud OS Login, and the user's primary email for Google Workspace
Directory. For Azure, it shows the configured admin username when the key path matches that
account's `authorized_keys` file; standalone public-key resources and unmatched entries show
`unknown`. Collector findings retain registry names, fingerprints, and source evidence. Missing
pages and unreadable keys produce collection gaps.
