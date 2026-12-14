# Gemini Region Access Troubleshooter

[简体中文](README.md) · [Codex skill](SKILL.md)

Use this project when Google Gemini or Antigravity fails even though TUN is enabled, the subscription is active, and you expect the account and location to be eligible. It separates network reachability, authenticated region denials, and account eligibility. The Python tools run on macOS and Linux without third-party dependencies.

## Quick start

Python 3.9+ is required. Install `curl` for network probes and `lsof` for log cleanup.

```bash
git clone https://github.com/Chemwzd/gemini-region-access-troubleshooter.git
cd gemini-region-access-troubleshooter
python3 scripts/audit_logs.py --hours 24
python3 scripts/probe_network.py --group antigravity
```

## Troubleshoot the failing surface

1. Identify the failing surface, account, host, and time. Gemini web, Gemini for Mac, Antigravity CLI (`agy`), and the Gemini API have separate requirements. Check the corresponding product and account type. [Gemini web availability](https://support.google.com/gemini/answer/13575153) · [Gemini for Mac requirements](https://support.google.com/gemini/answer/17011627) · [Antigravity eligibility](https://antigravity.google/docs/faq) · [Gemini API regions](https://ai.google.dev/gemini-api/docs/available-regions)
2. Observe the actual rule, outbound, and process in your VPN or proxy client's connection history. TUN on its own gives no record of the route used by a given request. DNS handling, split tunneling, exclusions, and IPv4/IPv6 can affect routing. Compare the same endpoint on the same machine. Use historical connection records for historical incidents. [Mihomo TUN](https://wiki.metacubex.one/en/config/inbound/tun/) · [Routing rules](https://wiki.metacubex.one/en/config/rules/)
3. Check whether the authenticated client reports a region denial. A Google API error with `403`, `LOCATION_NOT_ELIGIBLE`, and `Detected location: CN` describes that request's classification. A timeout, EOF, generic 403, or IP lookup alone does not establish it. Use Google's official support process when the associated country is incorrect. [Google Terms and country association](https://policies.google.com/terms) · [Antigravity CLI troubleshooting](https://antigravity.google/docs/cli/troubleshooting)

An authenticated Google request may report an unsupported location even when a third-party GeoIP service reports a supported country. Record the source, address family, client, model, route, and actual response independently. If the user authorizes a route change, verify the chosen policy and repeat the authenticated request.

When a web probe redirects, inspect the destination and final response. Google's `/sorry/` path can require additional verification, so report web access separately. A successful authenticated model call establishes the result of that call. If a probe uses temporary logs, inspect and summarize any denial before the temporary directory is removed.

## Network probes

```bash
python3 scripts/probe_network.py --group web
python3 scripts/probe_network.py --group updates
python3 scripts/probe_network.py --group api
# Replace the example port with your existing loopback HTTP proxy port.
python3 scripts/probe_network.py --group antigravity --proxy-port 7890
python3 scripts/probe_network.py --group antigravity --family ipv4
```

The default probe uses the operating system's route, which includes the active TUN stack. It ignores curl profile settings and environment proxy settings. The explicit loopback proxy option uses an already running proxy. Both issue unauthenticated HTTPS HEAD requests with TLS verification, discard response bodies, and do not follow redirects. A successful HTTPS reply can be 403 or 404 because the probe checks reachability. Exit status 1 means at least one endpoint did not produce a verified HTTPS reply.

| Observation | Next step |
| --- | --- |
| System route fails while the loopback proxy works | Check whether the affected process is captured by TUN and whether the domain hits an unexpected direct, reject, or exclusion rule. Retest the same host after correcting the affected rule |
| IPv4 and IPv6 differ | Check DNS and the outbound route for each address family. Preserve intentional private network or VPN exclusions |
| Certificate or TLS failures persist | Check the system clock, client version, and certificate chain required by the network. Keep TLS verification enabled |
| The authenticated client consistently reports region denial | Record the timestamp, status, and detected region. Confirm product eligibility and use Google's official support or country correction process |

## Mihomo / Clash Verge Rev global egress and DNS

Check TUN, the operating mode, and the actual `GLOBAL` selection separately. Global mode can still have `DIRECT` selected. A nested automatic group can also change nodes. Select a verified proxy before switching modes, then inspect the live route and probe the same endpoints. [Mihomo mode and stored selections](https://wiki.metacubex.one/en/config/general/) · [Controller API](https://wiki.metacubex.one/en/api/)

```bash
python3 scripts/audit_mihomo.py --port 9090 --ask-secret --show-names
python3 scripts/audit_mihomo.py --socket /path/to/mihomo.sock
# Repeat while reproducing the failure or running a probe in another terminal.
python3 scripts/audit_mihomo.py --port 9090 --ask-secret --seconds 10 \
  --expected-node "Example Japan node" --changed-at 2026-01-15T09:00:00+09:00
python3 scripts/probe_network.py --group antigravity --family ipv4
curl -q -4fsS --proxy '' --noproxy '*' --max-time 8 \
  https://www.cloudflare.com/cdn-cgi/trace | awk -F= '$1=="loc" {print $2}'
```

Use your existing loopback port or Unix socket. Omit `--ask-secret` for an unauthenticated local controller, or supply the secret through the local `MIHOMO_CONTROLLER_SECRET` variable. Use `--show-names` only for local inspection. The `GLOBAL` group determines global egress only while the live mode is `global`. Compare it with observed Google and exit-test connections. A node name is a label, and a missing connection sample leaves the route unverified. Existing direct connections can survive a mode switch until the client reconnects. Replace the example `--changed-at` with the actual change time and its UTC offset. `public_direct_by_start` separates earlier connections, connections started at or after the switch, and rows without a usable start time. Only stop confirmed public direct flows with authorization.

Ordinary public DNS can use a separate route. Use DNS over HTTPS through the selected group, for example `#GLOBAL`. Review public entries in `nameserver-policy` and any fallback resolver. Keep a separately reachable `proxy-server-nameserver` for proxy startup plus existing private DNS and management routes. Back up the active profile, merge and validate the example fields, reload, and retest DNS and public egress. Recheck the live mode and selection after reloading or changing profiles. Clash Verge Rev can replace the entire `dns` mapping when applying an extension. [Sanitized YAML example](examples/mihomo-global-dns.example.yaml) · [Mihomo DNS routing](https://wiki.metacubex.one/en/config/dns/) · [Clash Verge Rev merge rules](https://www.clashverge.dev/guide/extend.html)

Test IPv4 and IPv6 independently. A failed IPv6 probe leaves its exit country unverified. Check scope separately for management VPNs, proxy bootstrap, and other network namespaces.

## Log audit and optional cleanup

The auditor reads standard dated files under `~/.gemini/antigravity/log/` and `~/.gemini/antigravity-cli/log/` and a regular `cli.log` in each corresponding client directory. Use `--gemini-dir` for another log root. The parser covers Gemini's embedded Antigravity and standalone `agy` logs. Browser logs, other Antigravity IDE formats, and standalone `gemini` CLI logs are outside that parser's coverage.

Review `matches`, `review_needed`, `coverage`, and `skipped`. Use `--show-paths` when you need the local file and line. The time range is local to the log host. With only `--until`, the window is the 24 hours before that exclusive end. Set `--hours` to change its length. A zero count applies to the files and parsed records shown in coverage.

`USER_LOCATION_NOT_SUPPORTED_TEXT` flags the exact unsupported-location message for review, including when no country code is present. It is never automatically removed by `--apply`. An absent country code leaves the country unknown.

```bash
# Preview. The end time is exclusive.
python3 scripts/audit_logs.py --scope cli --region CN \
  --since 2026-01-15T09:00:00 --until 2026-01-16T09:00:00 --show-paths

# Apply only after reviewing the same time window and region.
python3 scripts/audit_logs.py --scope cli --region CN \
  --since 2026-01-15T09:00:00 --until 2026-01-16T09:00:00 --show-paths --apply
```

Apply backs up original files under `~/.local/state/gemini-region-access-troubleshooter/`, writes a SHA-256 manifest, then atomically replaces eligible logs. Open, changing, linked, and unowned files are skipped. Run the preview again to verify. To restore, stop writers, verify the current file's `cleaned_sha256` and the backup's `original_sha256`, then copy back the relevant file. Preserve new log entries before any manual merge. Cleanup has local scope. Google determines account and region eligibility.

For all retained records, keep `--until` and replace `--since <time>` with `--all`. Review the detected region codes before each apply. Separate a clean log from a new authenticated result. A startup without a new denial does not prove model access.

## Codex skill and privacy

```bash
skill_dir="${CODEX_HOME:-$HOME/.codex}/skills/gemini-region-access-troubleshooter"
mkdir -p "$skill_dir"
cp -R SKILL.md README.md README.en.md agents scripts examples "$skill_dir/"
```

In a new session, invoke `$gemini-region-access-troubleshooter`. For example, ask it to diagnose a TUN-on Antigravity CLI access failure using local evidence from the last 24 hours.

The auditor runs offline. It never emits raw log messages and omits absolute paths by default. Network probes use the fixed Google endpoints and contain no login data. Keep raw logs, backups, account identifiers, and proxy configuration out of public issues. A useful report includes the platform, client version, symptom category, and sanitized status and reason.

Offline regression tests use synthetic data.

```bash
python3 -m unittest discover -s tests -v
```
