---
name: gemini-region-access-troubleshooter
description: Diagnose Google Gemini and Antigravity access failures, including Gemini for Mac, agy, LOCATION_NOT_ELIGIBLE, HTTP 403, timeouts, or TUN/VPN routing issues on macOS and Linux. Check connection and eligibility evidence locally. Back up and clean confirmed region-denial log records only on request.
---

# Gemini Region Access Troubleshooter

Use [the troubleshooting guide](README.md) for supported clients, error meanings, and Google eligibility references.

1. Identify the failing surface, host, and time range. Gemini web, Gemini for Mac, Antigravity CLI (`agy`), and the Gemini API have separate authentication and availability checks. Compare the exact account and product before drawing conclusions from a working surface.
2. Inspect the logs first for a reported incident. Run `python3 scripts/audit_logs.py --hours 24`. Add `--scope desktop` or `--scope cli` when the user names a client, or `--region CN` to narrow the confirmed-code view. Base conclusions on `matches`, `review_needed`, `coverage`, and `skipped`. Use `--show-paths` for local navigation only.
3. If the failure is current, use `python3 scripts/probe_network.py --group antigravity` for unauthenticated HTTPS checks. Choose `web`, `api`, or `updates` for the corresponding symptom. Compare the system route with an existing loopback HTTP proxy only when the user allows that route. Check the actual request in the proxy client's connection history before attributing a past failure to a route.
4. Check product eligibility and the account's associated country through Google's official pages. An enabled TUN switch, a paid subscription, a successful TLS probe, and a third-party IP location each establish only their own fact. Report separately what the authenticated Google response actually said.
5. When explicitly asked to clean a specific region's denial records, freeze the audit window with `--since` and `--until` in the log host's local time. Run a read-only preview, then repeat the same options with `--region <CODE> --apply`. Keep the backup and manifest. Repeat the preview to verify and report any files that were busy, inaccessible, or unavailable. Use only the hosts the user specified.

Keep authenticated requests and private data with their existing clients. Report counts, status, reason, region, and endpoint. Avoid sharing raw logs, config, account identifiers, full paths, and proxy credentials. Changes to TUN, DNS, proxy selection, or account settings need separate authorization. Log maintenance has local scope, while eligibility is decided by Google.
