# Azure Runner Token Channel Audit

## Audit result

No safe existing token channel was found for registering `proxy-id-01`:

- Azure CLI credentials are not present in this environment.
- The VM is not available through Azure metadata or a known SSH route from this environment.
- No Azure Managed Identity evidence or Azure Key Vault configuration was found locally.
- No GitHub App private key or installation credential was found.
- No self-hosted runner is registered.
- Public SSH/NSG changes are not being made.

## Safe conclusion

Do not place a Runner registration token in:

- Azure Run Command script text
- Azure Run Command output/logs
- GitHub Actions logs
- repository files
- chat

The least-unsafe human step is to use GitHub's **New self-hosted runner** flow in the Azure Portal Run Command session, but this must be performed only after an approved secure parameter channel exists. No private key or PAT should be pasted into chat.

## Public-repository hardening completed

The repository now sets fork pull-request workflows to require approval from the repository for all external contributors.

The Azure runner workflow is restricted by both repository and ref:

- repository must equal `xiaoxianxiao92-stack/SmartSub`
- pull-request events are rejected
- ref must be `refs/heads/main`

These controls prevent branch/PR bypass for the dedicated workflow. GitHub still recommends review before enabling a public-repository self-hosted runner.
