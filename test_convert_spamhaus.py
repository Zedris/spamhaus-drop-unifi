#!/usr/bin/env python3
"""Unit tests for convert_spamhaus.py."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import convert_spamhaus as cs

SAMPLE_V4_NDJSON = "\n".join(
    [
        '{"cidr":"198.51.100.0/24","sblid":"SBL000002"}',
        '{"cidr":"192.0.2.0/24","sblid":"SBL000001"}',
        '{"cidr":"192.0.2.0/24","sblid":"SBL000001"}',
        '{"cidr":"203.0.113.0/25","sblid":"SBL000003"}',
        '{"type":"metadata","copyright":"(c) The Spamhaus Project","timestamp":1712750000,"size":100,"records":3}',
    ]
)

SAMPLE_V6_NDJSON = "\n".join(
    [
        '{"cidr":"2001:db8:2::/48","sblid":"SBL100002"}',
        '{"cidr":"2001:db8:1::/48","sblid":"SBL100001"}',
        '{"type":"metadata","copyright":"(c) The Spamhaus Project","timestamp":1712750000,"size":100,"records":2}',
    ]
)


class ConvertSpamhausTests(unittest.TestCase):
    def test_parse_v4_sorts_deduplicates_and_skips_metadata(self) -> None:
        cidrs = cs.parse_ndjson_cidrs(SAMPLE_V4_NDJSON, expected_version=4)
        self.assertEqual(
            cidrs,
            ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/25"],
        )

    def test_parse_v6_normalizes_and_sorts(self) -> None:
        cidrs = cs.parse_ndjson_cidrs(SAMPLE_V6_NDJSON, expected_version=6)
        self.assertEqual(cidrs, ["2001:db8:1::/48", "2001:db8:2::/48"])

    def test_rejects_wrong_ip_family(self) -> None:
        with self.assertRaises(ValueError):
            cs.parse_ndjson_cidrs(SAMPLE_V6_NDJSON, expected_version=4)

    def test_rejects_invalid_cidr(self) -> None:
        bad = '{"cidr":"999.999.999.999/24","sblid":"SBL1"}\n'
        with self.assertRaises(ValueError):
            cs.parse_ndjson_cidrs(bad, expected_version=4)

    def test_refuses_too_few_entries_and_preserves_existing_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "drop_v4.txt"
            out.write_text("192.0.2.0/24\n", encoding="utf-8", newline="\n")

            with self.assertRaises(RuntimeError):
                cs.convert_feed("v4", SAMPLE_V4_NDJSON, out, min_entries=50)

            self.assertEqual(out.read_text(encoding="utf-8"), "192.0.2.0/24\n")

    def test_cli_end_to_end_produces_lf_only_comment_free_txt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            v4_json = tmp_dir / "drop_v4.json"
            v6_json = tmp_dir / "drop_v6.json"
            v4_json.write_text(SAMPLE_V4_NDJSON, encoding="utf-8")
            v6_json.write_text(SAMPLE_V6_NDJSON, encoding="utf-8")

            rc = cs.main(
                [
                    "--output-dir",
                    str(tmp_dir),
                    "--input-v4",
                    str(v4_json),
                    "--input-v6",
                    str(v6_json),
                    "--min-entries",
                    "1",
                ]
            )
            self.assertEqual(rc, 0)

            v4_bytes = (tmp_dir / "drop_v4.txt").read_bytes()
            v6_bytes = (tmp_dir / "drop_v6.txt").read_bytes()

            # Ensure LF-only (no CRLF) and no comment characters
            self.assertNotIn(b"\r", v4_bytes)
            self.assertNotIn(b"\r", v6_bytes)
            self.assertNotIn(b"#", v4_bytes)
            self.assertNotIn(b";", v4_bytes)

            self.assertEqual(
                v4_bytes.decode("utf-8"),
                "192.0.2.0/24\n198.51.100.0/24\n203.0.113.0/25\n",
            )
            self.assertEqual(
                v6_bytes.decode("utf-8"),
                "2001:db8:1::/48\n2001:db8:2::/48\n",
            )


if __name__ == "__main__":
    unittest.main()
