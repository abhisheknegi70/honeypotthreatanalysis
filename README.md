# 🍯 Honeypot Threat Analysis Pipeline

**Cowrie SSH/Telnet honeypot → Splunk → Analysis & Reporting**

A defensive security learning project that deploys an isolated
[Cowrie](https://github.com/cowrie/cowrie) honeypot, ships its logs to
Splunk, and provides tools to analyse the captured attack traffic.

> ⚠️ **This project only passively logs unsolicited inbound traffic.**
> It does not include anything designed to attack, scan, or exploit other
> systems.

---

## 🛡️ Security Warnings — Read Before Deploying

> **VM Isolation**
> Run the honeypot on a **dedicated, disposable VM** that hosts nothing
> else.  Never run it on a machine with access to production networks or
> sensitive data.  If the VM is compromised beyond the honeypot sandbox,
> you want the blast radius to be zero.

> **Cloud Provider Policy**
> Before exposing port 22/23 to the internet, **check your cloud
> provider's Acceptable Use Policy (AUP)**.  Most providers (AWS, GCP,
> Azure, DigitalOcean, etc.) allow honeypots on your own infrastructure,
> but some have specific notification requirements.  Confirm first.

> **Firewall Rules**
> - Allow inbound TCP 22 and 23 (honeypot ports) from 0.0.0.0/0.
> - Allow inbound TCP on your **real SSH port** (e.g., 22222) only from
>   your own IP.
> - Restrict outbound traffic from the honeypot VM — it doesn't need to
>   reach the internet except to forward logs to Splunk.

---

## 📁 Project Structure

```
honeypotthreatanalysis/
├── setup_cowrie.sh                  # 1. Cowrie installation & config
├── splunk_forwarder/
│   ├── inputs.conf                  # 2. Splunk UF — what to monitor
│   └── outputs.conf                 # 2. Splunk UF — where to send
├── splunk_dashboard/
│   └── cowrie_dashboard.xml         # Splunk Simple XML dashboard (live)
├── splunk_verification_searches.md  # 3. SPL queries to verify the pipeline
├── analyze_cowrie.py                # 4. Python analysis script
├── dashboard.html                   # Standalone HTML dashboard (offline)
├── threat_report_template.md        # 5. Final report template
├── sample_data/                     # Sample CSVs for testing the dashboard
│   ├── top_ips.csv
│   ├── top_credentials.csv
│   └── top_commands.csv
└── README.md                        # 6. This file
```

---

## 🚀 Setup Order

Follow these steps **in order**.  Each step's documentation is in the
corresponding file.

### Step 1 — Deploy Cowrie

```bash
# On your fresh Ubuntu VM:
chmod +x setup_cowrie.sh
sudo ./setup_cowrie.sh
```

The script will:
- Install dependencies and create a `cowrie` user
- Clone and configure Cowrie (SSH on 2222, Telnet on 2223)
- Set up iptables NAT (port 22 → 2222, port 23 → 2223)
- Register a systemd service

**⚠️ Move your real SSH daemon to a non-standard port (e.g., 22222)
BEFORE running the script**, or you'll lose access.

### Step 2 — Install the Splunk Universal Forwarder

1. Download the UF from
   [splunk.com/en_us/download/universal-forwarder.html](https://www.splunk.com/en_us/download/universal-forwarder.html)
2. Install it on the honeypot VM.
3. Copy the config files into place:
   ```bash
   # Create an app directory for our inputs
   mkdir -p $SPLUNK_HOME/etc/apps/cowrie_inputs/local

   cp splunk_forwarder/inputs.conf  $SPLUNK_HOME/etc/apps/cowrie_inputs/local/
   cp splunk_forwarder/outputs.conf $SPLUNK_HOME/etc/apps/cowrie_inputs/local/
   ```
4. Edit `outputs.conf` — replace `<SPLUNK_INDEXER_IP>` and `<PORT>` with
   your Splunk instance's address and receiving port (usually 9997).
5. Create the `honeypot` index in Splunk Web:
   **Settings → Indexes → New Index** → name it `honeypot`.
6. Restart the forwarder:
   ```bash
   $SPLUNK_HOME/bin/splunk restart
   ```

### Step 3 — Verify Events in Splunk

Open `splunk_verification_searches.md` and run the three SPL queries in
Splunk Web to confirm events are arriving.

### Step 4 — Collect Data

**Suggested minimum collection window: 48–72 hours.**

Port 22 attracts a lot of automated scanning.  You'll typically see:
- First connections within **minutes** of exposure
- Hundreds of unique IPs within **24 hours**
- Meaningful command/TTP data within **48–72 hours**

Longer collection (1–2 weeks) gives better trend data and a higher
chance of capturing interesting interactive sessions.

### Step 5 — Run the Analysis

```bash
# Set credentials (get a token from Splunk Web → Settings → Tokens)
export SPLUNK_HOST="https://your-splunk-instance"
export SPLUNK_PORT="8089"
export SPLUNK_TOKEN="your-bearer-token"

# Analyse the last 7 days
python3 analyze_cowrie.py --earliest "-7d" --latest "now" --output-dir ./output
```

The script prints a summary to the terminal and exports CSV files to the
`output/` directory.

### Step 6 — Dashboards

**Splunk Dashboard (live monitoring):**

1. In Splunk Web → **Search & Reporting → Dashboards → Create New Dashboard**
2. Click **Source** (top-left) to switch to XML view
3. Paste the contents of `splunk_dashboard/cowrie_dashboard.xml`
4. Save — you'll get a 5-row dashboard with KPIs, timeline, geo map,
   credentials, commands, and recent sessions

**Standalone HTML Dashboard (offline / report sharing):**

1. Open `dashboard.html` in any browser
2. Upload the CSV files from `output/` (or try the samples in `sample_data/`)
3. Charts, tables, and KPIs populate automatically

> The HTML dashboard uses [Chart.js](https://www.chartjs.org/) from CDN.
> It works offline once Chart.js is cached, or you can vendor the script
> locally.

### Step 7 — Write the Report

Open `threat_report_template.md` and fill in the placeholder sections
with data from the analysis script output and your own observations.

---

## 📦 Dependencies

### Honeypot VM
- Ubuntu 22.04 or 24.04
- Python 3.10+
- Git, build-essential, libssl-dev, libffi-dev (installed by `setup_cowrie.sh`)
- Splunk Universal Forwarder

### Analysis workstation (can be your local machine)
- Python 3.10+
- `requests` library (`pip install requests`)

---

## 🔧 Assumptions to Double-Check

These are choices made during development that you may want to adjust:

| Assumption | Where | Notes |
|---|---|---|
| Cowrie `master` branch | `setup_cowrie.sh` | Pin a tagged release for reproducibility |
| Fake hostname `svr-prod-web04` | `setup_cowrie.sh` | Change to match your scenario |
| SSH version string `OpenSSH_7.9p1` | `setup_cowrie.sh` | Should match your fake OS |
| iptables for port NAT | `setup_cowrie.sh` | Some VMs use nftables exclusively |
| Splunk Bearer token auth | `analyze_cowrie.py` | Basic auth alternative is commented out in the script |
| SSL verification disabled | `analyze_cowrie.py` | Use `--verify-ssl` for production Splunk |
| `iplocation` available in Splunk | `analyze_cowrie.py` | Country column will be blank without GeoIP DB |
| Index name `honeypot` | `inputs.conf` | Must match what you create in Splunk |

---

## 📚 Further Reading

- [Cowrie Documentation](https://cowrie.readthedocs.io/)
- [Cowrie GitHub](https://github.com/cowrie/cowrie)
- [Splunk Universal Forwarder Docs](https://docs.splunk.com/Documentation/Forwarder)
- [MITRE ATT&CK — Initial Access](https://attack.mitre.org/tactics/TA0001/)
- [AbuseIPDB](https://www.abuseipdb.com/) — Check IPs against community reports

---

## 📝 License

This project is for **educational and defensive security purposes only**.
Use responsibly and in compliance with all applicable laws and your cloud
provider's terms of service.
