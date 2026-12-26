# Azure Runner Registration Prerequisites

## Serial Console

The local session cannot query Azure Portal Serial Console availability because Azure CLI credentials and Azure Management API access are not configured here.

In Azure Portal, open:

`Virtual machines -> proxy-id-01 -> Help -> Serial console`

A usable Serial Console requires:

- VM boot diagnostics enabled;
- Serial console access enabled for the subscription/VM;
- the signed-in Azure account has `Virtual Machine Contributor` or the equivalent console action permission;
- Ubuntu login credentials or preconfigured access to a Linux shell;
- the VM is running and has a working root login mechanism.

Serial Console is the preferred no-SSH/no-NSG registration path. The VM must be used interactively; do not place the registration token in a Run Command script or Azure run log.

## Interactive token-safe registration

1. In GitHub, open `Settings -> Actions -> Runners -> New self-hosted runner`.
2. Copy the Linux X64 download commands and registration token shown by GitHub.
3. In Serial Console, create and switch to a dedicated low-privilege account and directory.
4. Download Runner 2.338.2 and verify SHA256 `baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40`.
5. Paste the GitHub-provided `./config.sh` command into the interactive terminal. The token is used on the terminal/TTY only and must not be written to chat or repository files.
6. Register with labels `proxy-id-01,smartsub`.
7. Install and start the system service under the runner account without granting the account sudo.

The human must perform the terminal paste step. The token should never appear in Azure Run Command script text or output.

## Minimum SSH recovery steps

SSH recovery cannot be approved or performed until the owner explicitly approves it. No NSG or SSH configuration has been changed.

The minimum steps are:

- confirm VM/NSG/boot state from Azure Portal;
- confirm the existing SSH user/key pairing and VM clock;
- confirm existing network access via the VM's existing management route;
- if 22 is not already reachable, restore only the previously authorized management route;
- do not add `0.0.0.0/0` or a broad public SSH rule;
- do not change AmneziaWG or the VM VPN configuration.

## Runner trust boundary

Workflow `.github/workflows/azure-exit-runner.yml` currently requires:

- repository `xiaoxianxiao92-stack/SmartSub`;
- no `pull_request` event;
- ref `refs/heads/main`;
- labels `self-hosted, linux, x64, proxy-id-01`.

The runner should additionally be registered with `smartsub`, and the workflow should only match main-branch trusted runs.

GitHub repository fork PR workflows are configured with approval policy `all_external_contributors`.
