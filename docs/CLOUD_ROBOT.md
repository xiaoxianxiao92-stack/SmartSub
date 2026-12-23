# SmartSub Cloud Robot

SmartSub Actions acts as a cloud-side candidate collector and strict node-admission runner.

## Admission flow
1. Existing collectors and the legacy quality filter discover candidates and perform initial TCP/latency/risk screening.
2. scripts/cloud_robot.py parses up to 20 candidates, ordered US first, Europe second, Asia third.
3. Each candidate is isolated in its own Mihomo process and tested through that proxy.
4. ChatGPT, Gemini, and Roblox probes are recorded independently.
5. A node is provisional after one complete passing run and formal after three consecutive UTC-day passing runs. Any failed or unknown app probe resets its streak to zero.
6. test_nodes.yaml and test_nodes.txt contain formal nodes only. Provisional candidates are published separately for evaluation.

## Persistent state
state/cloud_robot_state.json stores SHA-256 node fingerprints, country/protocol labels, streaks, dates, and per-app outcomes. It does not store raw proxy URIs, UUIDs, passwords, or other credentials. The state is committed only after the complete admission result and both generated Mihomo profiles validate successfully. Workflow outputs are staged first; a failed or interrupted stage leaves the previously committed pools and state untouched.

## Probe semantics
- TCP reachability and initial latency are candidate prefilters, not admission evidence.
- Mihomo must start and pass a Google connectivity bootstrap through the candidate.
- ChatGPT accepts HTTP 200/301/302/401; 401 means the unauthenticated endpoint is reachable. 403 and transport errors fail.
- Gemini and Roblox accept HTTP 200/301/302. Other statuses and timeouts fail.
- Formal publication requires all three apps to pass on three consecutive UTC dates. Re-running on the same UTC date does not increase the streak.

## Operating boundary
GitHub-hosted runners test from their own network locations. Results describe reachability from that runner through the tested proxy, not a guarantee of long-term availability or the user's local ISP path. These are point-in-time probes; a geographically distributed probe matrix can be added later.

## Tests
Run: python -m unittest discover -s tests -p "test_cloud_robot.py"

## Real-exit verification standard (v2)

`scripts/realworld_quality.py` verifies every candidate through its own isolated, unique-port Mihomo process. TCP reachability or a listening local port is never accepted as proof that a proxy works: the tunnel must carry a real HTTPS request (Google `generate_204`, or an exit-IP provider lookup through the same tunnel).

For each candidate the runner records:

- **Tunnel/process lifecycle**: process start, listener observation (diagnostic only), HTTPS bootstrap, timeout/refusal/TLS/auth/disconnect classification, redacted log tail, and terminate/kill cleanup.
- **Exit identity**: exit IP, country, ASN and network type measured through the tunnel; entry server is reported separately as `entry_identity.entry_ip` and is never called the exit IP. Two exit observations before and after app probes must match to bind application evidence to the exit IP. Missing fields are stored as `unknown`.
- **Declared vs actual region**: the node label is only a hint (`declared_country`); `region.status` is `match`, `mismatch` or `unknown` against the measured exit country.
- **Exit type**: residential / datacenter / cdn are emitted only when a provider gives an explicit network-type signal; conflicts or absent evidence remain `unknown`. ISP/org names alone are not used as classification evidence.
- **DNS and path**: DNS A and AAAA queries through the per-node Mihomo DNS listener (with `respect-rules`) plus explicit DoH A/AAAA through the proxy; a resolver-echo comparison (`whoami.akamai.net`) with the direct runner resolver reports `no_leak_observed`, `leak_suspected` or `unknown`. A local loopback sentinel request through the proxy detects direct/proxy-rule bypass.
- **IPv4/IPv6**: independent exit-IP probes via IPv4-only and IPv6-only endpoints through the same tunnel; one family being unavailable is recorded without inventing the other.
- **Apps**: ChatGPT, Gemini, Roblox, Claude.ai and Anthropic.com are probed separately. Redirects are not followed so 401/302 remain visible; timeout, connection refusal, TLS failure, HTTP 403/451 access restriction, 429 rate limit and 5xx service outage are distinguished. One failing service does not discard a working node.

Scoring is explainable: `score.total` sums six reported dimensions (tunnel, exit identity, region, DNS/path, apps, latency/stability/failure counts), each with its own `reasons`. The result category is one of `fully_verified`, `proxy_usable_with_unknown_info`, `proxy_usable_with_restricted_services`, `verification_failed`, or `insufficient_sample`; it is derived from evidence, not from the score alone. The report also records candidates tested, input TCP-prescreen count (explicitly not a tunnel proof), process starts, listener observations, tunnel established, exit-IP success, failure reasons by stage, category counts and elapsed time.

`test_nodes_provisional.txt/.yaml` contains usable candidates (the first three categories). Strict Cloud Robot admission in `cloud_robot.py` still requires all three core apps plus stable exit identity across consecutive UTC days before a node can become formal. `test_nodes_raw_candidates.txt/.yaml` remains the validated raw parsed pool.

The run tests up to 40 candidates per scheduled execution with configurable concurrency and wall-clock budgets (`--concurrency`, `--total-budget`, `--node-budget`). Candidate, real-world, and strict-admission outputs are staged and promoted only after their validation succeeds; failed or skipped stages retain the last successfully published version. HTTP status, connect/TLS/total latency, and individual failures are included in `realworld_quality_report.json`.

WebRTC UDP leakage is not certified by the headless curl runner. It must be tested in an actual browser/client; the report explicitly marks this as untested. The resolver-echo comparison is a path check for the tested runner, not a full browser DNS/WebRTC leak certification.


## Scheduling and failure retention

The primary daily schedule runs at 20:17 UTC (04:17 Beijing). A backup schedule runs at 20:47 UTC (04:47 Beijing) and checks the workflow's scheduled runs for a successful run created on the same UTC date; if one exists, the backup exits without running the collector. Both times are deliberately off the hour to reduce top-of-hour contention.

GitHub Actions scheduling remains best-effort. These schedules reduce contention and provide a fallback attempt, but cannot guarantee exact start times or prevent GitHub from delaying or dropping a scheduled event.

Workflow concurrency is separated by trigger class so push activity does not replace a queued scheduled run. Each publication stage writes into runner-local staging files, validates the staged profiles with Mihomo, and only then promotes the complete output set. If a stage fails or is skipped, its last successfully committed pool remains available. A successful run that validates an empty pool may still publish that empty result; retention applies to failed/incomplete publication, not to a completed quality decision.

## Egress stability and region bootstrap (S4)

Every strict-admission candidate is observed through its own Mihomo proxy twice: once before app probes and once after them. Each observation records the measured public exit IP, ISO country code/name, and ASN from IPLogs. Candidate labels and URI fragments are retained only as hints and are never used for egress-region decisions.

- Both observations must contain IP, country code, and ASN, and all three fields must match. A mismatch in any field is `rotating` and cannot enter the formal or provisional app-admission pool. Missing identity data is `unknown` and is also blocked.
- App evidence is bound to the measured exit IP and country. If the same node's exit IP or country changes between runs, the previous app evidence and consecutive-day streak are cleared. The change-detection run itself does not count toward the new streak; observation starts again on the next passing run.
- An ASN-only change between separate runs is recorded as the new ASN but does not reset the streak; an ASN change between the two observations within one run is `rotating`.
- Reports include `stable_nodes`, `rotating_rejected`, `exit_identity_unknown`, and `exit_change_reset_count`, plus measured region/country distributions and per-candidate IP/country/ASN/stability. `formal_nodes` repeats the egress identity for every published formal node.

### First-run bootstrap

If no confirmed region list exists and there is no previous formal pool with measured egress identities, the workflow enters report-only bootstrap mode. It skips the real-world app/DNS screening stage, performs the two egress observations, records measured region/country counts, and keeps formal/provisional app pools empty. The report marks `awaiting_region_confirmation`.

After reviewing the report, set the repository Actions variable `SMARTSUB_ALLOWED_REGIONS` to a comma-separated list using `US`, `Europe`, `Asia`, and/or `Other`. The next run uses only those measured egress regions. If the variable is unset but a previous formal pool with measured egress exists, the fallback is the region(s) with the highest share in that previous formal pool.


## Fast acceptance lane

Push-triggered validation runs and manual runs default to the fast lane. They reuse the latest successful discovery + collection snapshot when it is no older than 24 hours; otherwise they collect fresh data. The fast lane checks the first 40 parsed candidates and writes the measured-egress region/stability report, including tested candidate count and total elapsed time. Manual dispatch can select `full` to bypass the cache and run the full candidate scan.

The daily scheduled workflow always performs fresh discovery and collection and uses the full candidate limit. Bootstrap is report-only and is capped at 40 candidates even on a scheduled run. New validation commits replace older validation runs; scheduled runs use a separate concurrency group and are never cancelled by validation pushes or by another scheduled run.
