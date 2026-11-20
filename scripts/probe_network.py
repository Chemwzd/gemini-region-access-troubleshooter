#!/usr/bin/env python3
"""Probe Google HTTPS endpoints without authentication or response bodies."""

import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess


ENDPOINTS = {
    "web": ("gemini.google.com", "accounts.google.com"),
    "antigravity": (
        "aicode.googleapis.com", "daily-cloudcode-pa.googleapis.com",
        "cloudcode-pa.googleapis.com",
    ),
    "api": ("generativelanguage.googleapis.com",),
    "updates": ("antigravity.google", "storage.googleapis.com", "dl.google.com"),
}
FAILURES = {
    5: "proxy_dns_failed",
    6: "dns_failed",
    7: "connection_failed",
    28: "timeout",
    35: "tls_handshake_failed",
    51: "tls_certificate_error",
    52: "empty_reply",
    55: "transfer_interrupted",
    56: "transfer_interrupted",
    60: "tls_certificate_error",
    77: "tls_certificate_error",
}
FORMAT = "%{http_code} %{http_connect} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_total}"


def probe(curl, host, timeout, proxy_port, family):
    route = (
        ["--proxy", f"http://127.0.0.1:{proxy_port}", "--noproxy", ""]
        if proxy_port else ["--proxy", "", "--noproxy", "*"]
    )
    ip_family = [] if family == "auto" else [f"--{family}"]
    command = [
        curl, "-q", "--silent", "--head", "--proto", "=https",
        "--output", os.devnull, "--connect-timeout", str(timeout),
        "--max-time", str(timeout), "--write-out", FORMAT,
        *route, *ip_family, f"https://{host}/",
    ]
    try:
        response = subprocess.run(command, capture_output=True, text=True, timeout=timeout + 5)
    except subprocess.TimeoutExpired:
        return {"host": host, "result": "timeout", "curl_exit": None}
    except OSError:
        return {"host": host, "result": "probe_error", "curl_exit": None}
    try:
        status, connect_status, dns, tcp, tls, total = response.stdout.split()
        http_code = int(status)
        proxy_code = int(connect_status)
        dns_time, tcp_time, tls_time, total_time = map(float, (dns, tcp, tls, total))
        timings = dict(zip(("lookup", "connect", "tls", "total"),
                           (round(t * 1000) for t in (dns_time, tcp_time, tls_time, total_time))))
    except (ValueError, OverflowError):
        return {"host": host, "result": "probe_error", "curl_exit": response.returncode}

    if proxy_code >= 400:
        result = "proxy_rejected"
    elif response.returncode == 0 and http_code > 0 and tls_time > 0:
        result = "https_reply"
    else:
        result = FAILURES.get(response.returncode, "probe_error")
    return {
        "host": host, "result": result, "curl_exit": response.returncode,
        "http_status": http_code or None, "proxy_connect_status": proxy_code or None,
        "timings_ms": timings,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--group", choices=("all", *ENDPOINTS), default="antigravity")
    parser.add_argument("--timeout", type=int, default=8, help="seconds per request (1–30)")
    parser.add_argument("--proxy-port", type=int, help="existing loopback HTTP proxy port")
    parser.add_argument("--family", choices=("auto", "ipv4", "ipv6"), default="auto")
    args = parser.parse_args()
    if not 1 <= args.timeout <= 30:
        parser.error("--timeout must be between 1 and 30")
    if args.proxy_port is not None and not 1 <= args.proxy_port <= 65535:
        parser.error("--proxy-port must be between 1 and 65535")
    if args.proxy_port and args.family != "auto":
        parser.error("--family applies to the system route only")
    curl = shutil.which("curl")
    if curl is None:
        parser.error("curl is required")

    hosts = (
        tuple(host for group in ENDPOINTS.values() for host in group)
        if args.group == "all" else ENDPOINTS[args.group]
    )
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(
            lambda host: probe(curl, host, args.timeout, args.proxy_port, args.family), hosts
        ))
    print(json.dumps({
        "route": "loopback_proxy" if args.proxy_port else "system",
        "family": args.family, "results": results,
    }, indent=2))
    return int(any(result["result"] != "https_reply" for result in results))


if __name__ == "__main__":
    raise SystemExit(main())
