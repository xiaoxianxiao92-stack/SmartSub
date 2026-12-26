# SmartSub Azure Exit Verification

## Executor

The existing `proxy-id-01` VM is the independent verification executor. No VM or paid Azure resource is created by this workflow.

The VM must remain reachable over SSH and have a compatible Mihomo binary at one of:

- `/usr/local/bin/mihomo`
- `/opt/mihomo/mihomo`
- `$HOME/mihomo`

## Required GitHub Secrets

- `AZURE_SSH_HOST`: SSH host or IP for `proxy-id-01`.
- `AZURE_SSH_USER`: a least-privilege account authorized to run Mihomo and temporary probing.
- `AZURE_SSH_KEY`: private SSH key for that account. The key is written with mode `600` only inside the runner temp directory.

No key, host credential, candidate URI, or proxy secret is written to repository files or report artifacts.

## Workflow

`.github/workflows/azure-exit.yml`:

1. Checks required secrets and verifies strict SSH host keys.
2. Uploads only the executor, evidence parser, and candidate input to a temporary remote directory.
3. Runs Mihomo with concurrency 2 and bounded per-node/shared budgets.
4. Measures Azure host egress as a baseline only.
5. Downloads a redacted JSON report.
6. Rejects candidate evidence when candidate exit IP equals the Azure baseline.
7. Uploads a 7-day evidence artifact and removes remote staging files.

## Evidence

Every result includes:

- executor identity and observation time
- stable node/endpoint identity
- exit IP, country, country name and ASN
- DNS status and leak result
- ChatGPT, Gemini and Roblox outcomes
- Mihomo process cleanup state
- failure stage/category

## Admission

A node requires two independent observations for the UTC day and stable IP/country/ASN across those observations. It must pass DNS and all three app targets.

- identity change/unknown: reset
- DNS unknown/leak: reset
- application failure: reset
- first pass: provisional
- second consecutive UTC day: provisional
- third consecutive UTC day: formal

Only formal nodes may enter the formal pool. Missing evidence, only one observation, a timeout, TLS EOF or unknown identity never grants formal admission.
