#!/usr/bin/env python3
"""Fetch Spamhaus DROP JSON feeds and FireHOL Level 1 and convert them to UniFi .txt lists.

UniFi Network 11+ Dynamic Network Lists expect:
- Plain text (.txt), one IP or CIDR per line
- Separate lists for IPv4 and IPv6
- No comment lines, headers, or blank lines
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Iterable

SPAMHAUS_FEEDS: dict[str, dict[str, object]] = {
    "v4": {
        "url": "https://www.spamhaus.org/drop/drop_v4.json",
        "output": "drop_v4.txt",
        "ip_version": 4,
        "min_entries": 100,
    },
    "v6": {
        "url": "https://www.spamhaus.org/drop/drop_v6.json",
        "output": "drop_v6.txt",
        "ip_version": 6,
        "min_entries": 10,
    },
}

FIREHOL_LEVEL1_FEED: dict[str, object] = {
    "url": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
    "output": "firehol_level1_v4.txt",
    "ip_version": 4,
    "min_entries": 100,
}

# IANA special-purpose / non-routable IPv4 ranges excluded from FireHOL Level 1
# (FireHOL Level 1 includes fullbogons, which contains RFC1918, CGNAT, multicast, etc.
#  and can break local/WAN traffic if applied to UniFi without stripping these first.)
EXCLUDED_IPV4_RANGES: tuple[ipaddress.IPv4Network, ...] = tuple(
    ipaddress.IPv4Network(cidr)
    for cidr in (
        "0.0.0.0/8",        # "This network" / unspecified
        "10.0.0.0/8",       # RFC 1918 private
        "100.64.0.0/10",    # RFC 6598 CGNAT / shared address space
        "127.0.0.0/8",      # Loopback
        "169.254.0.0/16",   # Link-local
        "172.16.0.0/12",    # RFC 1918 private
        "192.0.0.0/24",     # IETF protocol assignments
        "192.0.2.0/24",     # TEST-NET-1
        "192.88.99.0/24",   # 6to4 relay anycast (deprecated)
        "192.168.0.0/16",   # RFC 1918 private
        "198.18.0.0/15",    # Benchmarking
        "198.51.100.0/24",  # TEST-NET-2
        "203.0.113.0/24",   # TEST-NET-3
        "224.0.0.0/4",      # Multicast
        "240.0.0.0/4",      # Reserved + broadcast (255.255.255.255/32)
    )
)

USER_AGENT = "spamhaus-drop-unifi-converter/1.1 (+https://github.com/Zedris/spamhaus-drop-unifi)"
MAX_UNIFI_ENTRIES = 100_000


def fetch_text(url: str, timeout: int = 30) -> str:
    """Download text content from a URL."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        if response.status != 200:
            raise RuntimeError(f"Unexpected HTTP {response.status} from {url}")
        return response.read().decode("utf-8")


def subtract_ipv4_ranges(
    networks: Iterable[ipaddress.IPv4Network],
    excluded: Iterable[ipaddress.IPv4Network],
) -> list[ipaddress.IPv4Network]:
    """Remove excluded IPv4 ranges from networks (splitting overlapping supernets) and collapse."""
    excluded_list = list(excluded)
    remaining: list[ipaddress.IPv4Network] = list(networks)

    for excl in excluded_list:
        next_remaining: list[ipaddress.IPv4Network] = []
        for net in remaining:
            if not net.overlaps(excl):
                next_remaining.append(net)
            elif excl.supernet_of(net):
                # Entire network is inside an excluded range; drop it.
                continue
            else:
                # Network is a supernet of excl; split around excl.
                next_remaining.extend(net.address_exclude(excl))
        remaining = next_remaining

    return list(ipaddress.collapse_addresses(remaining))


def parse_ndjson_cidrs(ndjson_text: str, expected_version: int) -> list[str]:
    """Parse Spamhaus NDJSON lines into a sorted, deduplicated list of CIDR strings."""
    networks: set[ipaddress.IPv4Network | ipaddress.IPv6Network] = set()

    for line_no, raw_line in enumerate(ndjson_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue

        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON on line {line_no}: {exc}") from exc

        if not isinstance(record, dict):
            continue

        # Spamhaus appends a final metadata line with {"type": "metadata", ...}
        if record.get("type") == "metadata" or "cidr" not in record:
            continue

        raw_cidr = record["cidr"]
        if not isinstance(raw_cidr, str) or not raw_cidr.strip():
            raise ValueError(f"Invalid cidr field on line {line_no}: {raw_cidr!r}")

        try:
            network = ipaddress.ip_network(raw_cidr.strip(), strict=True)
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR on line {line_no}: {raw_cidr!r}") from exc

        if network.version != expected_version:
            raise ValueError(
                f"Expected IPv{expected_version} CIDR on line {line_no}, got IPv{network.version}: {raw_cidr!r}"
            )

        networks.add(network)

    return [str(net) for net in sorted(networks)]


def parse_firehol_netset_v4(
    netset_text: str,
    exclude_special: bool = True,
) -> list[str]:
    """Parse a FireHOL IPv4 .netset/.ipset file into clean, collapsed CIDR strings.

    Strips `#` and `;` full-line/inline comments, blank lines, and (by default)
    all RFC1918/CGNAT/loopback/link-local/multicast/reserved IPv4 ranges.
    """
    networks: list[ipaddress.IPv4Network] = []

    for line_no, raw_line in enumerate(netset_text.splitlines(), start=1):
        # Strip inline or full-line comments
        cleaned = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not cleaned:
            continue

        if "-" in cleaned:
            parts = [part.strip() for part in cleaned.split("-", 1)]
            try:
                start_ip = ipaddress.IPv4Address(parts[0])
                end_ip = ipaddress.IPv4Address(parts[1])
                networks.extend(ipaddress.summarize_address_range(start_ip, end_ip))
            except ValueError as exc:
                raise ValueError(f"Invalid IPv4 range on line {line_no}: {cleaned!r}") from exc
            continue

        try:
            net = ipaddress.ip_network(cleaned, strict=True)
        except ValueError as exc:
            raise ValueError(f"Invalid IPv4 entry on line {line_no}: {cleaned!r}") from exc

        if not isinstance(net, ipaddress.IPv4Network):
            raise ValueError(
                f"Expected IPv4 entry on line {line_no}, got IPv{net.version}: {cleaned!r}"
            )

        networks.append(net)

    if exclude_special:
        collapsed = subtract_ipv4_ranges(networks, EXCLUDED_IPV4_RANGES)
    else:
        collapsed = list(ipaddress.collapse_addresses(networks))

    return [str(net) for net in collapsed]


def write_lines_atomic(path: Path, lines: Iterable[str]) -> None:
    """Write lines with LF endings atomically so partial files are never left behind."""
    path.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(lines) + "\n"

    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        tmp_path.replace(path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def validate_and_write(
    cidrs: list[str],
    output_path: Path,
    label: str,
    threshold: int,
) -> int:
    """Apply min/max entry guardrails and atomically write a UniFi list file."""
    if len(cidrs) < threshold:
        raise RuntimeError(
            f"Refusing to write {output_path.name}: parsed only {len(cidrs)} {label} entries "
            f"(minimum expected: {threshold})."
        )

    if len(cidrs) > MAX_UNIFI_ENTRIES:
        raise RuntimeError(
            f"Parsed {len(cidrs)} entries for {output_path.name}, exceeding UniFi's {MAX_UNIFI_ENTRIES} limit."
        )

    write_lines_atomic(output_path, cidrs)
    return len(cidrs)


def convert_feed(
    family: str,
    ndjson_text: str,
    output_path: Path,
    min_entries: int | None = None,
) -> int:
    """Validate and write a single Spamhaus DROP feed to a UniFi-compatible .txt file."""
    spec = SPAMHAUS_FEEDS[family]
    expected_version = int(spec["ip_version"])
    threshold = int(spec["min_entries"]) if min_entries is None else min_entries

    cidrs = parse_ndjson_cidrs(ndjson_text, expected_version=expected_version)
    return validate_and_write(
        cidrs=cidrs,
        output_path=output_path,
        label=f"IPv{expected_version}",
        threshold=threshold,
    )


def convert_firehol_level1(
    netset_text: str,
    output_path: Path,
    min_entries: int | None = None,
) -> int:
    """Validate, strip comments/private ranges, and write FireHOL Level 1 for UniFi."""
    threshold = int(FIREHOL_LEVEL1_FEED["min_entries"]) if min_entries is None else min_entries
    cidrs = parse_firehol_netset_v4(netset_text, exclude_special=True)
    return validate_and_write(
        cidrs=cidrs,
        output_path=output_path,
        label="FireHOL Level 1 IPv4",
        threshold=threshold,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Download Spamhaus DROP + FireHOL Level 1 and convert them to plain-text CIDR lists for UniFi."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("."),
        help="Directory where output .txt files will be written (default: current directory).",
    )
    parser.add_argument(
        "--input-v4",
        type=Path,
        default=None,
        help="Optional local path to drop_v4.json instead of fetching from Spamhaus.",
    )
    parser.add_argument(
        "--input-v6",
        type=Path,
        default=None,
        help="Optional local path to drop_v6.json instead of fetching from Spamhaus.",
    )
    parser.add_argument(
        "--input-firehol-l1",
        type=Path,
        default=None,
        help="Optional local path to firehol_level1.netset instead of fetching from GitHub.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="HTTP timeout in seconds (default: 30).",
    )
    parser.add_argument(
        "--min-entries",
        type=int,
        default=None,
        help="Override minimum entry count safety threshold (useful for local tests).",
    )
    args = parser.parse_args(argv)

    local_inputs = {"v4": args.input_v4, "v6": args.input_v6}
    counts: dict[str, int] = {}

    for family, spec in SPAMHAUS_FEEDS.items():
        local_path = local_inputs[family]
        if local_path is not None:
            ndjson_text = local_path.read_text(encoding="utf-8")
        else:
            url = str(spec["url"])
            try:
                ndjson_text = fetch_text(url, timeout=args.timeout)
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                print(f"ERROR: Failed to fetch {url}: {exc}", file=sys.stderr)
                return 1

        output_path = args.output_dir / str(spec["output"])
        try:
            count = convert_feed(
                family=family,
                ndjson_text=ndjson_text,
                output_path=output_path,
                min_entries=args.min_entries,
            )
        except Exception as exc:
            print(f"ERROR: Failed to convert Spamhaus {family}: {exc}", file=sys.stderr)
            return 1

        counts[family] = count
        print(f"Wrote {output_path} ({count} IPv{spec['ip_version']} CIDRs)")

    # FireHOL Level 1 (IPv4)
    if args.input_firehol_l1 is not None:
        firehol_text = args.input_firehol_l1.read_text(encoding="utf-8")
    else:
        url = str(FIREHOL_LEVEL1_FEED["url"])
        try:
            firehol_text = fetch_text(url, timeout=args.timeout)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            print(f"ERROR: Failed to fetch {url}: {exc}", file=sys.stderr)
            return 1

    firehol_output = args.output_dir / str(FIREHOL_LEVEL1_FEED["output"])
    try:
        firehol_count = convert_firehol_level1(
            netset_text=firehol_text,
            output_path=firehol_output,
            min_entries=args.min_entries,
        )
    except Exception as exc:
        print(f"ERROR: Failed to convert FireHOL Level 1: {exc}", file=sys.stderr)
        return 1

    counts["firehol_l1"] = firehol_count
    print(f"Wrote {firehol_output} ({firehol_count} FireHOL Level 1 IPv4 CIDRs)")

    print(f"Done. IPv4: {counts['v4']}, IPv6: {counts['v6']}, FireHOL L1: {counts['firehol_l1']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
