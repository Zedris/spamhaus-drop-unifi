#!/usr/bin/env python3
"""Fetch Spamhaus DROP JSON feeds and convert them to UniFi-compatible .txt lists.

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

USER_AGENT = "spamhaus-drop-unifi-converter/1.0 (+https://www.spamhaus.org/blocklists/do-not-route-or-peer/)"
MAX_UNIFI_ENTRIES = 100_000


def fetch_text(url: str, timeout: int = 30) -> str:
    """Download text content from a URL."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        if response.status != 200:
            raise RuntimeError(f"Unexpected HTTP {response.status} from {url}")
        return response.read().decode("utf-8")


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

    if len(cidrs) < threshold:
        raise RuntimeError(
            f"Refusing to write {output_path.name}: parsed only {len(cidrs)} IPv{expected_version} entries "
            f"(minimum expected: {threshold})."
        )

    if len(cidrs) > MAX_UNIFI_ENTRIES:
        raise RuntimeError(
            f"Parsed {len(cidrs)} entries for {output_path.name}, exceeding UniFi's {MAX_UNIFI_ENTRIES} limit."
        )

    write_lines_atomic(output_path, cidrs)
    return len(cidrs)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Download Spamhaus DROP JSON lists and convert them to plain-text CIDR lists for UniFi."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("."),
        help="Directory where drop_v4.txt and drop_v6.txt will be written (default: current directory).",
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
            print(f"ERROR: Failed to convert {family}: {exc}", file=sys.stderr)
            return 1

        counts[family] = count
        print(f"Wrote {output_path} ({count} IPv{spec['ip_version']} CIDRs)")

    print(f"Done. IPv4: {counts['v4']}, IPv6: {counts['v6']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
