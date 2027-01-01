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

Requires **UniFi Network 11 or later** on a gateway using the **Zone-Based Firewall**.

### 1. Create the Dynamic Network Lists
Go to **Settings → Profiles → Network Lists** (or **Networks → Network Lists**) → **Create New** (use **Source:** `Dynamic` and **Refresh Interval:** `24 hours` for all lists):

**From this repository (Spamhaus DROP + FireHOL Level 1):**
1. **Spamhaus DROP IPv4** (`Type: IP — IPv4`)
   - **URL:** `https://raw.githubusercontent.com/Zedris/spamhaus-drop-unifi/main/drop_v4.txt`
2. **Spamhaus DROP IPv6** (`Type: IP — IPv6`)
   - **URL:** `https://raw.githubusercontent.com/Zedris/spamhaus-drop-unifi/main/drop_v6.txt`
3. **FireHOL Level 1 IPv4** (`Type: IP — IPv4`)
   - **URL:** `https://raw.githubusercontent.com/Zedris/spamhaus-drop-unifi/main/firehol_level1_v4.txt`

**Optional companion lists — [Vetter](https://vetter.sh/setup/unifi/) (live attacker IPs, already UniFi-formatted):**
4. **Vetter IPv4** (`Type: IP — IPv4`)
   - **URL:** `https://vetter.sh/lists/vetter-all-7d.v4.txt`
5. **Vetter IPv6** (`Type: IP — IPv6`)
   - **URL:** `https://vetter.sh/lists/vetter-all-7d.v6.txt`

### 2. Add Zone-Based Firewall Policies
Go to **Settings → Policy Table → Create New Policy**. Create **both** inbound policies (`Internal` and `Gateway`) and **place them above any Allow policies** (such as Port Forward or VPN Allow rules) in each zone pair:

1. **Block Inbound to Internal (Protects LAN & Port Forwards):**
   - **Action:** `Block`
   - **Source Zone:** `External` → **Source:** `Spamhaus DROP IPv4`, `Spamhaus DROP IPv6`, `FireHOL Level 1 IPv4`, `Vetter IPv4`, `Vetter IPv6`
   - **Destination Zone:** `Internal` → **Destination:** `Any`
   - *(Place above any Port Forward / Allow rules. If you forward ports to a custom zone like `DMZ`, add the same policy for `External → DMZ`.)*
2. **Block Inbound to Gateway (Protects Router & VPN Ports):**
   - **Action:** `Block`
   - **Source Zone:** `External` → **Source:** `Spamhaus DROP IPv4`, `Spamhaus DROP IPv6`, `FireHOL Level 1 IPv4`, `Vetter IPv4`, `Vetter IPv6`
   - **Destination Zone:** `Gateway` → **Destination:** `Any`
   - *(Place above any VPN or WAN Allow rules on the Gateway.)*
3. *(Optional, Recommended)* **Block Outbound to Known-Bad Infrastructure:**
   - **Action:** `Block`
   - **Source Zone:** `Internal` → **Source:** `Any`
   - **Destination Zone:** `External` → **Destination:** `Spamhaus DROP IPv4`, `Spamhaus DROP IPv6`, `FireHOL Level 1 IPv4`
   - *(Keep Vetter inbound-only as recommended by Vetter; place above your default Allow All outbound policy.)*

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
