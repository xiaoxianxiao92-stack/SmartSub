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

## Real-world usability standard (v1)
The provisional user-facing pool is now screened by `scripts/realworld_quality.py` before publication. A candidate must pass all of these through its own isolated Mihomo process:
- ChatGPT, Gemini, Roblox, Claude.ai, and Anthropic.com HTTP access probes (status and timing recorded separately).
- Google connectivity bootstrap to prove the local Mihomo proxy path actually carries traffic.
- DNS-over-HTTPS lookup of claude.ai through the proxy, with a non-empty answer.
- Exit-IP lookup plus IP/network intelligence (country, ASN/organization, hosting/proxy/Tor/reputation fields when supplied). These are recorded as context and ranking signals, not hard rejection by themselves: free nodes are expected to be hosting/VPN egress.

The raw parsed candidate pool is kept separately as `test_nodes_raw_candidates.txt/.yaml`; `test_nodes_provisional.txt/.yaml` now means candidates that passed the real-world app + proxy-DNS gate. The run tests up to 40 candidates per scheduled execution. Candidate, real-world, and strict-admission outputs are staged and promoted only after their validation succeeds; failed or skipped stages retain the last successfully published version. HTTP status, connect/TLS/total latency, and individual failures are included in `realworld_quality_report.json`.

WebRTC UDP leakage is not certified by the headless curl runner. It must be tested in an actual browser/client; the report explicitly marks this as untested. DNS-over-HTTPS-through-proxy verifies the configured DNS path but is not a full browser DNS/WebRTC leak test.


## Scheduling and failure retention

The primary daily schedule runs at 20:17 UTC (04:17 Beijing). A backup schedule runs at 20:47 UTC (04:47 Beijing) and checks the workflow's scheduled runs for a successful run created on the same UTC date; if one exists, the backup exits without running the collector. Both times are deliberately off the hour to reduce top-of-hour contention.

GitHub Actions scheduling remains best-effort. These schedules reduce contention and provide a fallback attempt, but cannot guarantee exact start times or prevent GitHub from delaying or dropping a scheduled event.

Workflow concurrency is separated by trigger class so push activity does not replace a queued scheduled run. Each publication stage writes into runner-local staging files, validates the staged profiles with Mihomo, and only then promotes the complete output set. If a stage fails or is skipped, its last successfully committed pool remains available. A successful run that validates an empty pool may still publish that empty result; retention applies to failed/incomplete publication, not to a completed quality decision.
