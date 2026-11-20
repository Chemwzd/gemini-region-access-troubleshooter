#!/usr/bin/env python3
"""Read live Mihomo routing and summarize only the evidence needed for triage."""

import argparse
import getpass
import http.client
import ipaddress
import json
import os
import re
import socket
import sys
import time
from collections import Counter
from datetime import datetime


TARGETS = frozenset({
    "accounts.google.com", "gemini.google.com", "aicode.googleapis.com",
    "daily-cloudcode-pa.googleapis.com", "cloudcode-pa.googleapis.com",
    "generativelanguage.googleapis.com", "www.cloudflare.com", "ipinfo.io", "myip.ipip.net",
})
DIRECT_NAMES = frozenset({"direct", "compatible"})
REJECT_NAMES = frozenset({"reject", "reject-drop"})
FAKE_IPV4 = ipaddress.ip_network("198.18.0.0/15")
MAX_RESPONSE_BYTES = 8 * 1024 * 1024


class AuditError(Exception):
    """A controller problem that can be reported without response contents."""


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=3)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def get_json(endpoint, port, socket_path, secret):
    connection = (
        UnixHTTPConnection(socket_path) if socket_path
        else http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    )
    try:
        headers = {"Authorization": f"Bearer {secret}"} if secret else {}
        connection.request("GET", endpoint, headers=headers)
        response = connection.getresponse()
        if response.status != 200:
            raise AuditError(f"{endpoint}: controller returned HTTP {response.status}")
        body = response.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise AuditError(f"{endpoint}: controller response exceeds audit limit")
        data = json.loads(body)
        if not isinstance(data, dict):
            raise AuditError(f"{endpoint}: expected an object from the controller")
        return data
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise AuditError(f"{endpoint}: could not read the local controller response") from exc
    finally:
        connection.close()


def adapter_kind(name, proxy):
    if "all" in proxy:
        return "unknown"
    proxy_type = str(proxy.get("type") or "").lower()
    label = proxy_type or name.lower()
    if label in DIRECT_NAMES:
        return "direct"
    if label in REJECT_NAMES:
        return "reject"
    if proxy_type not in ("", "pass", "dns", "unknown"):
        return "proxy"
    return "unknown"


def global_selection(proxies, expected, show_names):
    chain = []
    dynamic = False
    manual_direct_option = False
    current = "GLOBAL"
    exit_kind = "unknown"
    while current not in chain:
        chain.append(current)
        proxy = proxies.get(current)
        if not isinstance(proxy, dict):
            resolution = "missing_adapter"
            break
        choices = proxy.get("all")
        if "all" not in proxy:
            exit_kind = adapter_kind(current, proxy)
            resolution = "resolved" if exit_kind != "unknown" else "unknown_adapter"
            break
        if not isinstance(choices, list):
            resolution = "unknown_group"
            break
        dynamic |= str(proxy.get("type", "")).lower() != "selector"
        manual_direct_option |= any(
            isinstance(choice, str) and adapter_kind(choice, proxies.get(choice, {})) == "direct"
            for choice in choices
        )
        selected = proxy.get("now")
        if not isinstance(selected, str) or selected not in choices:
            resolution = "no_confirmed_selection"
            break
        current = selected
    else:
        resolution = "cycle"
    report = {
        "resolution": resolution, "exit_kind": exit_kind, "hops": len(chain),
        "dynamic_group_in_chain": dynamic, "direct_option_in_chain": manual_direct_option,
        "expected_exit_matches": (exit_kind == "proxy" and chain[-1] == expected
                                  if expected is not None and resolution == "resolved" else None),
    }
    if show_names:
        report["chain"] = chain
    return report


def connection_kind(chains, proxies):
    kinds = {adapter_kind(name, proxies.get(name, {})) for name in chains}
    for kind in ("direct", "reject", "proxy"):
        if kind in kinds:
            return kind
    return "unknown"


def destination_kind(metadata):
    dns_mode = str(metadata.get("dnsMode") or "").lower().replace("-", "")
    for field in ("destinationIP", "remoteDestination"):
        try:
            address = ipaddress.ip_address(metadata.get(field) or "")
        except ValueError:
            continue
        address = getattr(address, "ipv4_mapped", None) or address
        if address in FAKE_IPV4 or (dns_mode == "fakeip" and not address.is_global):
            continue
        return "global" if address.is_global else "non_global"
    return "unknown"


def parse_timestamp(value):
    if not isinstance(value, str):
        raise ValueError("timestamp must be an ISO 8601 string")
    # Go often emits nanoseconds. Python 3.9 reliably parses six fractional digits.
    clipped = re.sub(r"\.(\d+)(?=Z|[+-]\d{2}:\d{2}$)",
                     lambda match: "." + match[1][:6].ljust(6, "0"), value)
    when = datetime.fromisoformat(clipped[:-1] + "+00:00" if clipped.endswith("Z") else clipped)
    if when.utcoffset() is None:
        raise ValueError("timestamp requires an explicit UTC offset or Z")
    return when


def start_bucket(start, changed_at):
    try:
        return "before_change" if parse_timestamp(start) < changed_at else "at_or_after_change"
    except ValueError:
        return "unknown"


def summarize(connections, proxies, expected, changed_at):
    direct = {"global": 0, "non_global": 0, "unknown": 0}
    public_direct_by_start = {"before_change": 0, "at_or_after_change": 0, "unknown": 0}
    targets = Counter()
    for row in connections:
        metadata = row.get("metadata")
        if not isinstance(metadata, dict):
            metadata = {}
        raw_chains = row.get("chains")
        chains = [x for x in raw_chains if isinstance(x, str)] if isinstance(raw_chains, list) else []
        route = connection_kind(chains, proxies)
        if route == "direct":
            destination = destination_kind(metadata)
            direct[destination] += 1
            if changed_at is not None and destination == "global":
                public_direct_by_start[start_bucket(row.get("start"), changed_at)] += 1
        host = str(metadata.get("host") or "").rstrip(".").lower()
        if host in TARGETS:
            process = str(metadata.get("process") or "").lower()
            process_path = str(metadata.get("processPath") or "").rsplit("/", 1)[-1].lower()
            client = "agy" if "agy" in (process, process_path) else "other_or_unknown"
            matched = None
            if expected is not None:
                is_node = adapter_kind(expected, proxies.get(expected, {})) == "proxy"
                matched = route == "proxy" and is_node and expected in chains
            targets[(host, client, route, matched)] += 1
    return direct, public_direct_by_start if changed_at is not None else None, [
        {"host": host, "client": client, "exit_kind": route, "expected_node_observed": matched, "count": count}
        for (host, client, route, matched), count in sorted(targets.items())
    ]


def sample_connections(get, seconds):
    observed = {}
    unidentified = 0
    count = 0
    deadline = time.monotonic() + seconds
    while True:
        data = get("/connections")
        rows = data.get("connections")
        if "connections" not in data or (rows is not None and not isinstance(rows, list)):
            raise AuditError("/connections: unrecognized connection response")
        count += 1
        for row in rows or []:
            key = row.get("id") if isinstance(row, dict) else None
            if isinstance(key, str) and key:
                observed[key] = row
            else:
                unidentified += 1
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return list(observed.values()), count, unidentified
        time.sleep(min(0.2, remaining))


def run(get, seconds, expected, show_names, changed_at=None):
    config = get("/configs")
    proxies = get("/proxies").get("proxies")
    if not isinstance(proxies, dict) or any(not isinstance(value, dict) for value in proxies.values()):
        raise AuditError("/proxies: unrecognized proxy response")
    mode = config.get("mode")
    selected = global_selection(proxies, expected, show_names)
    connections, samples, unidentified = sample_connections(get, seconds)
    direct, direct_by_start, targets = summarize(connections, proxies, expected, changed_at)
    tun = config.get("tun")
    enabled = tun.get("enable") if isinstance(tun, dict) else None
    return {
        "mode_at_start": mode if mode in ("direct", "global", "rule") else None,
        "tun_enabled_at_start": enabled if isinstance(enabled, bool) else None,
        "global_selection_at_start": selected,
        "samples": samples, "distinct_connections": len(connections),
        "connection_rows_without_id": unidentified,
        "observed_direct_destination_counts": direct, "public_direct_by_start": direct_by_start,
        "observed_target_connections": targets,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    address = parser.add_mutually_exclusive_group()
    address.add_argument("--port", type=int, help="existing loopback HTTP controller port (default 9090)")
    address.add_argument("--socket", help="existing local Unix HTTP controller socket")
    parser.add_argument("--ask-secret", action="store_true", help="prompt for the controller secret without echoing")
    parser.add_argument("--seconds", type=int, default=0, help="sample window in seconds (0–30)")
    parser.add_argument("--expected-node", help="exact local name of a previously verified proxy node")
    parser.add_argument("--changed-at", help="routing change time with a UTC offset or Z")
    parser.add_argument("--show-names", action="store_true", help="include the selected chain names for local review")
    args = parser.parse_args()
    if args.port is not None and not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if not 0 <= args.seconds <= 30:
        parser.error("--seconds must be between 0 and 30")
    if args.ask_secret and not sys.stdin.isatty():
        parser.error("--ask-secret requires an interactive terminal")
    try:
        changed_at = parse_timestamp(args.changed_at) if args.changed_at is not None else None
    except ValueError:
        parser.error("--changed-at requires an ISO 8601 timestamp with an offset or Z")
    secret = getpass.getpass("Mihomo controller secret: ") if args.ask_secret else os.environ.get(
        "MIHOMO_CONTROLLER_SECRET", ""
    )
    if secret and not all(33 <= ord(character) <= 126 for character in secret):
        parser.error("invalid controller secret format")

    def get(path):
        return get_json(path, args.port or 9090, args.socket, secret)

    try:
        report = run(get, args.seconds, args.expected_node, args.show_names, changed_at)
    except AuditError as exc:
        print(f"audit_mihomo: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
