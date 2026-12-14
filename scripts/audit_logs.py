#!/usr/bin/env python3
"""Audit or selectively clean local Google region-denial records in agy logs."""

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path

SOURCES = {"desktop": "antigravity", "cli": "antigravity-cli"}
LOG_NAME = re.compile(r"^cli-(\d{8})_\d{6}\.log$")
HEADER = re.compile(
    r"^(?P<level>[IWEF])(?P<day>\d{4}) (?P<time>\d{2}:\d{2}:\d{2})"
    r"(?:\.\d+)?\s+\d+\s+[^\]\r\n]+:\d+\]"
)
REASON = re.compile(r"\b(LOCATION_NOT_ELIGIBLE|USER_LOCATION_NOT_SUPPORTED|UNSUPPORTED_REGION)\b", re.I)
UNSUPPORTED_LOCATION_TEXT = re.compile(
    r"\buser location is not supported for the api use\b", re.I,
)
HOST = re.compile(
    r"(?<![\w.-])((?:aicode|daily-cloudcode-pa|cloudcode-pa|generativelanguage)\.googleapis\.com)(?![\w.-])",
    re.I,
)
OPERATION = re.compile(r"\b(fetchConfig|loadCodeAssist|fetchAvailableModels)\b", re.I)
STATUS = re.compile(
    r'\b403\s+Forbidden\b|\bHTTP(?:/\d(?:\.\d)?)?\s+403\b|'
    r'"code"\s*:\s*403\b|\bPERMISSION_DENIED\b',
    re.I,
)
LOCATION = re.compile(
    r"""\bdetected[_ -]*(?:location|country)(?:[_ -]*code)?\b[\s"':=\\]+(China|中国(?:大陆)?|[A-Z]{2,3})\b""",
    re.I,
)
TIMEOUT = re.compile(r"\b(i/o timeout|context deadline exceeded|connection timed out)\b", re.I)
DOCKER_MOUNT_WARNING = re.compile(
    r"^lsof: WARNING: can't stat\(\) (?P<fstype>overlay|nsfs) file system "
    r"(?P<mount>/var/lib/docker/rootfs/overlayfs/[0-9a-f]{64}"
    r"|/run/docker/netns/(?:default|[0-9a-f]{12,64}))\n"
    r"[ \t]+Output information may be incomplete\.\n?",
    re.M,
)


def parse_time(value):
    try:
        result = datetime.fromisoformat(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("use YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS") from exc
    if result.tzinfo is not None:
        raise argparse.ArgumentTypeError("use the log host's local time without an offset")
    return result


def parse_region(value):
    region = value.upper()
    if not re.fullmatch(r"[A-Z]{2}", region):
        raise argparse.ArgumentTypeError("use a two-letter code such as CN")
    return region


def files_for(root, scope):
    for source, name in SOURCES.items():
        if scope not in ("all", source):
            continue
        base = root / name
        log_dir = base / "log"
        paths = sorted(p for p in log_dir.glob("cli-*.log") if LOG_NAME.fullmatch(p.name))
        # Current cli.log is usually a symlink to a dated file that is already scanned.
        fallback = base / "cli.log"
        if not fallback.is_symlink() and fallback.is_file():
            paths.append(fallback)
        yield source, base, paths


def timestamp(match, reference):
    # Go log records lack a year. Choose the closest valid date to the previous
    # event (the dated filename anchors the first entry).
    values = []
    month_day = match["day"]
    for year in (reference.year - 1, reference.year, reference.year + 1):
        try:
            values.append(datetime.fromisoformat(
                f"{year:04}-{month_day[:2]}-{month_day[2:]}T{match['time']}"
            ))
        except ValueError:
            continue
    return min(values, key=lambda value: abs(value - reference)) if values else None


def region_codes(body):
    aliases = {"CHINA": "CN", "CHN": "CN", "中国": "CN", "中国大陆": "CN"}
    found = (match.upper() for match in LOCATION.findall(body))
    return sorted({aliases.get(value, value) for value in found})


def scan(path, data, modified, start, end, region):
    name_match = LOG_NAME.fullmatch(path.name)
    reference = (
        datetime.strptime(name_match[1], "%Y%m%d") if name_match
        else datetime.fromtimestamp(modified)
    )
    lines = data.splitlines(keepends=True)
    decoded = [line.decode("utf-8", errors="replace") for line in lines]
    headers = [(index, match) for index, line in enumerate(decoded) if (match := HEADER.match(line))]
    coverage = {"records": 0, "first": None, "last": None, "fetch_config_timeouts": 0}
    matches, review = [], []
    for n, (i, header) in enumerate(headers):
        end_line = headers[n + 1][0] if n + 1 < len(headers) else len(lines)
        event_time = timestamp(header, reference)
        if event_time is None:
            continue
        reference = event_time
        if (start is not None and event_time < start) or (end is not None and event_time >= end):
            continue
        when = event_time.isoformat(timespec="seconds")
        coverage["records"] += 1
        coverage["first"] = min(coverage["first"] or when, when)
        coverage["last"] = max(coverage["last"] or when, when)
        entry = "".join(decoded[i:end_line]).replace(r'\"', '"')
        op = OPERATION.search(decoded[i])
        if op and op[1].lower() == "fetchconfig" and TIMEOUT.search(entry):
            coverage["fetch_config_timeouts"] += 1
        reason = REASON.search(entry)
        if not reason:
            if UNSUPPORTED_LOCATION_TEXT.search(entry):
                review.append({
                    "line": i + 1, "time": when,
                    "reason": "USER_LOCATION_NOT_SUPPORTED_TEXT",
                    "detected_locations": region_codes(entry),
                })
            continue
        host, status = HOST.search(entry), STATUS.search(entry)
        locations = region_codes(entry)
        details = {
            "line": i + 1, "time": when, "reason": reason[1].upper(),
            "detected_locations": locations,
        }
        single_code = len(locations) == 1 and len(locations[0]) == 2
        if not (header["level"] in "WEF" and op and host and status and single_code):
            review.append(details)
            continue
        if region is not None and locations[0] != region:
            continue
        details.update({"host": host[1], "operation": op[1], "status": status[0]})
        matches.append((i, end_line, details))
    return lines, matches, review, coverage, len(headers)


def identity(info):
    return (info.st_dev, info.st_ino, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@contextmanager
def open_log(path, expected):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if identity(os.fstat(fd)) != identity(expected):
            raise OSError("log changed before it could be opened")
        with os.fdopen(fd, "rb", closefd=False) as file:
            yield file
    finally:
        os.close(fd)


def relevant_lsof_diagnostics(diagnostics, device):
    """Disregard only recognized Docker mount warnings on a different device."""
    if sys.platform != "linux" or not DOCKER_MOUNT_WARNING.search(diagnostics):
        return diagnostics
    try:
        mountinfo = Path("/proc/self/mountinfo").read_text()
    except OSError:
        return diagnostics
    mounts = {}
    for line in mountinfo.splitlines():
        pre, separator, post = line.partition(" - ")
        fields = pre.split()
        filesystem = post.split(maxsplit=1)
        if separator and len(fields) >= 5 and filesystem:
            mounts[fields[4]] = (fields[2], filesystem[0])
    log_device = f"{os.major(device)}:{os.minor(device)}"

    def relevant(match):
        mount = mounts.get(match["mount"])
        if mount and mount[0] != log_device and mount[1] == match["fstype"]:
            return ""
        return match[0]

    return DOCKER_MOUNT_WARNING.sub(relevant, diagnostics)


def check_idle(path, original):
    current = path.lstat()
    if not stat.S_ISREG(current.st_mode) or current.st_nlink != 1 or current.st_uid != os.getuid():
        raise OSError("file is a link, is shared by hard links, or is not owned by this user")
    if identity(current) != identity(original):
        raise OSError("log changed during the scan")
    lsof = shutil.which("lsof")
    if lsof is None:
        raise OSError("lsof is required to verify that the log is closed")
    # Open a read-only descriptor to verify that lsof can observe this
    # process. Otherwise an empty or restricted result cannot prove idleness.
    try:
        with open_log(path, original):
            result = subprocess.run(
                [lsof, "-nP", "-Fp", "--", str(path)], capture_output=True, text=True, timeout=10
            )
    except subprocess.TimeoutExpired as exc:
        raise OSError("lsof timed out") from exc
    owners = set(re.findall(r"(?m)^p(\d+)$", result.stdout))
    diagnostics = relevant_lsof_diagnostics(result.stderr, original.st_dev)
    if result.returncode != 0 or diagnostics or str(os.getpid()) not in owners:
        raise OSError("lsof could not reliably verify open log files")
    if owners - {str(os.getpid())}:
        raise OSError("log is open in another process")
    if identity(path.lstat()) != identity(original):
        raise OSError("log changed while checking whether it was open")


def private_write(path, data):
    with path.open("xb") as out:
        os.fchmod(out.fileno(), 0o600)
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


@contextmanager
def stage_bytes(directory, prefix, data, mode=0o600):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=directory, prefix=prefix, delete=False) as out:
            temporary = Path(out.name)
            os.fchmod(out.fileno(), mode)
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        yield temporary
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def run(args):
    start = args.since
    if start is None and not args.all_dates:
        start = (args.until or datetime.now()) - timedelta(hours=args.hours or 24)
    if start and args.until and args.until <= start:
        raise ValueError("--until must be later than the starting time")
    report = {
        "mode": "apply" if args.apply else "audit",
        "since": start.isoformat(timespec="seconds") if start else None,
        "until": args.until.isoformat(timespec="seconds") if args.until else None,
        "region_filter": args.region,
        "coverage": [], "matches": [], "review_needed": [], "skipped": [],
        "cleaned": [], "backup_dir": None,
    }
    manifest = {}
    backup_dir = None
    seen = set()
    for source, base, paths in files_for(args.gemini_dir, args.scope):
        if not paths:
            item = {"source": source, "reason": "no standard log files found"}
            if args.show_paths:
                item["path"] = str(base)
            report["skipped"].append(item)
        for path in paths:
            path_info = {"source": source, "file": path.name}
            if args.show_paths:
                path_info["path"] = str(path)
            try:
                if path.is_symlink() or path.parent.resolve() != path.parent.absolute():
                    raise OSError("log file or its parent directory is a symbolic link")
                original = path.lstat()
                if not stat.S_ISREG(original.st_mode):
                    raise OSError("not a regular log file")
                key = (original.st_dev, original.st_ino)
                if key in seen:
                    continue
                seen.add(key)
                with open_log(path, original) as file:
                    data = file.read()
                lines, matches, review, coverage, parsed = scan(
                    path, data, original.st_mtime, start, args.until, args.region
                )
                report["coverage"].append({**path_info, **coverage, "parsed_total": parsed})
                report["matches"].extend({**path_info, **event} for _, _, event in matches)
                report["review_needed"].extend({**path_info, **event} for event in review)
                if not args.apply or not matches:
                    continue
                check_idle(path, original)
                if backup_dir is None:
                    args.backup_root.mkdir(parents=True, exist_ok=True, mode=0o700)
                    backup_dir = Path(tempfile.mkdtemp(prefix="region-logs-", dir=args.backup_root))
                    report["backup_dir"] = str(backup_dir) if args.show_paths else backup_dir.name
                kept = []
                cursor = 0
                for i, j, _ in matches:
                    kept.extend(lines[cursor:i])
                    cursor = j
                kept.extend(lines[cursor:])
                cleaned = b"".join(kept)
                backup_path = backup_dir / f"{source}--{path.name}"
                private_write(backup_path, data)
                entry = {
                    "backup": backup_path.name, "original_sha256": digest(data),
                    "cleaned_sha256": digest(cleaned), "selected_records": len(matches),
                }
                updated_manifest = {**manifest, str(path): entry}
                manifest_data = json.dumps(updated_manifest, indent=2).encode("utf-8")
                with stage_bytes(backup_dir, ".manifest-", manifest_data) as tmp:
                    tmp.replace(backup_dir / "manifest.json")
                manifest = updated_manifest
                mode = stat.S_IMODE(original.st_mode)
                with stage_bytes(path.parent, ".region-clean-", cleaned, mode) as tmp:
                    check_idle(path, original)
                    os.replace(tmp, path)
                report["cleaned"].append({**path_info, "removed_records": len(matches)})
            except (OSError, ValueError) as exc:
                reason = str(exc)
                if isinstance(exc, OSError) and exc.filename:
                    reason = exc.strerror or type(exc).__name__
                report["skipped"].append({**path_info, "reason": reason})
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gemini-dir", type=lambda s: Path(s).expanduser().resolve(), default=Path.home() / ".gemini")
    parser.add_argument("--scope", choices=("all", "desktop", "cli"), default="all")
    parser.add_argument("--region", type=parse_region, help="select records with this detected region, such as CN")
    window = parser.add_mutually_exclusive_group()
    window.add_argument("--since", type=parse_time)
    window.add_argument("--hours", type=int, help="sliding window in hours (default 24)")
    window.add_argument("--all", dest="all_dates", action="store_true", help="scan all retained dated records")
    parser.add_argument("--until", type=parse_time, help="exclusive end in the log host's local time")
    parser.add_argument("--apply", action="store_true", help="back up and remove matched records from closed logs")
    parser.add_argument("--show-paths", action="store_true", help="include local absolute paths in the output")
    parser.add_argument("--backup-root", type=lambda s: Path(s).expanduser().resolve(),
                        default=Path.home() / ".local/state/gemini-region-access-troubleshooter")
    args = parser.parse_args()
    if args.hours is not None and args.hours <= 0:
        parser.error("--hours must be positive")
    if args.apply and not args.region:
        parser.error("--apply requires an explicit --region")
    old_umask = os.umask(0o077)
    try:
        print(json.dumps(run(args), ensure_ascii=False, indent=2))
    except ValueError as exc:
        parser.error(str(exc))
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    main()
