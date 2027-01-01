# Spamhaus DROP Lists for UniFi Network

Automatically fetches the official [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) IPv4 and IPv6 JSON feeds twice per day via GitHub Actions and converts them into plain-text `.txt` CIDR lists formatted for **UniFi Network 11+ Dynamic Network Lists**.

## What It Generates

- `drop_v4.txt` — IPv4 CIDRs from `https://www.spamhaus.org/drop/drop_v4.json`
- `drop_v6.txt` — IPv6 CIDRs from `https://www.spamhaus.org/drop/drop_v6.json`

Each file is strictly formatted for UniFi:
- Plain text (`.txt`), LF line endings
- One CIDR per line, sorted and deduplicated
- Separate files per address family (IPv4 vs IPv6)
- Zero comments, headers, or blank lines
- Safety guard prevents overwriting lists if a fetch returns empty or malformed data

---

## Setup on GitHub (5 Minutes)

1. **Create a new public repository on GitHub** (e.g. `spamhaus-drop-unifi`).
   *(Public is required so UniFi can fetch the raw HTTPS URLs without authentication.)*

2. **Push this project to GitHub:**
   ```bash
   git remote add origin https://github.com/<YOUR_USERNAME>/spamhaus-drop-unifi.git
   git push -u origin main
   ```

3. **Run the workflow once to generate the initial `.txt` files:**
   - Open your repo on GitHub → **Actions** tab → **Update Spamhaus DROP Lists** → **Run workflow**.
   - Wait ~15 seconds for it to commit `drop_v4.txt` and `drop_v6.txt`.
   - From then on, it updates automatically twice a day (04:23 and 16:23 UTC) and only commits when Spamhaus changes the list.

*(If the workflow fails with a permission error on push, go to **Settings → Actions → General → Workflow permissions** and confirm **Read and write permissions** is allowed, though the workflow already requests `contents: write`.)*

---

## Add to UniFi Network 11+

Replace `<YOUR_USERNAME>` and `<YOUR_REPO>` with your GitHub username and repository name:

### 1. Create the Dynamic Network Lists
Go to **Settings → Profiles → Network Lists** (or **Networks → Network Lists**) → **Create New**:

1. **IPv4 List**
   - **Name:** `Spamhaus DROP - IPv4`
   - **Type:** `IP` (IPv4)
   - **Source:** `Dynamic`
   - **URL:** `https://raw.githubusercontent.com/<YOUR_USERNAME>/<YOUR_REPO>/main/drop_v4.txt`
   - **Refresh Interval:** `24 hours`

2. **IPv6 List**
   - **Name:** `Spamhaus DROP - IPv6`
   - **Type:** `IP` (IPv6)
   - **Source:** `Dynamic`
   - **URL:** `https://raw.githubusercontent.com/<YOUR_USERNAME>/<YOUR_REPO>/main/drop_v6.txt`
   - **Refresh Interval:** `24 hours`

### 2. Add Zone-Based Firewall Policies
Go to **Settings → Security → Policy Table** (Zone-Based Firewall) → **Create New Policy**:

1. **Block Inbound to Internal:**
   - **Action:** `Block`
   - **Source Zone:** `External` → select `Spamhaus DROP - IPv4` and `Spamhaus DROP - IPv6`
   - **Destination Zone:** `Internal`
2. **Block Inbound to Gateway:**
   - **Action:** `Block`
   - **Source Zone:** `External` → select `Spamhaus DROP - IPv4` and `Spamhaus DROP - IPv6`
   - **Destination Zone:** `Gateway`
3. *(Optional, recommended for DROP)* **Block Outbound to DROP IPs:**
   - **Action:** `Block`
   - **Source Zone:** `Internal`
   - **Destination Zone:** `External` → select `Spamhaus DROP - IPv4` and `Spamhaus DROP - IPv6`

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

Please respect the [Spamhaus DROP Fair Use Policy](https://www.spamhaus.org/blocklists/drop-fair-use-policy/). The included schedule fetches each feed twice per day (well within Spamhaus guidelines).
