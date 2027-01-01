# Spamhaus DROP & FireHOL Level 1 Lists for UniFi Network

Automatically fetches the official [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) IPv4/IPv6 JSON feeds and [FireHOL Level 1](https://github.com/firehol/blocklist-ipsets) twice per day via GitHub Actions and converts them into clean plain-text `.txt` CIDR lists formatted for **UniFi Network 11+ Dynamic Network Lists**.

## What It Generates

| File | Source | Notes |
| --- | --- | --- |
| `drop_v4.txt` | `https://www.spamhaus.org/drop/drop_v4.json` | Spamhaus DROP + merged eDROP (IPv4) |
| `drop_v6.txt` | `https://www.spamhaus.org/drop/drop_v6.json` | Spamhaus DROPv6 (IPv6) |
| `firehol_level1_v4.txt` | `firehol/blocklist-ipsets` (`firehol_level1.netset`) | FireHOL's safest / minimum-false-positives IPv4 aggregate, with `#`/`;` comments and all RFC1918/CGNAT/loopback/link-local/multicast/reserved ranges stripped |

Every output file is strictly formatted for UniFi:
- Plain text (`.txt`), LF line endings
- One CIDR per line, sorted, deduplicated, and collapsed
- Separate files per address family (IPv4 vs IPv6)
- Zero comments, headers, or blank lines
- Safety guard prevents overwriting lists if a fetch returns empty or malformed data

---

## Add to UniFi Network 11+

### 1. Create the Dynamic Network Lists
Go to **Settings → Profiles → Network Lists** (or **Networks → Network Lists**) → **Create New**:

1. **Spamhaus DROP - IPv4**
   - **Type:** `IP` (IPv4) | **Source:** `Dynamic` | **Refresh:** `24 hours`
   - **URL:** `https://raw.githubusercontent.com/Zedris/spamhaus-drop-unifi/main/drop_v4.txt`

2. **Spamhaus DROP - IPv6**
   - **Type:** `IP` (IPv6) | **Source:** `Dynamic` | **Refresh:** `24 hours`
   - **URL:** `https://raw.githubusercontent.com/Zedris/spamhaus-drop-unifi/main/drop_v6.txt`

3. **FireHOL Level 1 - IPv4**
   - **Type:** `IP` (IPv4) | **Source:** `Dynamic` | **Refresh:** `24 hours`
   - **URL:** `https://raw.githubusercontent.com/Zedris/spamhaus-drop-unifi/main/firehol_level1_v4.txt`

### 2. Add Zone-Based Firewall Policies
Go to **Settings → Security → Policy Table** (Zone-Based Firewall) → **Create New Policy**:

1. **Block Inbound to Internal:**
   - **Action:** `Block`
   - **Source Zone:** `External` → select `Spamhaus DROP - IPv4`, `Spamhaus DROP - IPv6`, and `FireHOL Level 1 - IPv4` (plus your Vetter lists)
   - **Destination Zone:** `Internal`
2. **Block Inbound to Gateway:**
   - **Action:** `Block`
   - **Source Zone:** `External` → select the same blocklists
   - **Destination Zone:** `Gateway`
3. *(Optional)* **Block Outbound to Known-Bad Infrastructure:**
   - **Action:** `Block`
   - **Source Zone:** `Internal`
   - **Destination Zone:** `External` → select `Spamhaus DROP - IPv4`, `Spamhaus DROP - IPv6`, and `FireHOL Level 1 - IPv4`

---

## Running Locally

Requires Python 3.10+ (standard library only, no `pip install` needed):

```bash
python convert_spamhaus.py
```

Run unit tests:

```bash
python -m unittest test_convert_spamhaus.py -v
```

## Fair Use

Please respect the [Spamhaus DROP Fair Use Policy](https://www.spamhaus.org/blocklists/drop-fair-use-policy/). The included schedule fetches each feed twice per day.
