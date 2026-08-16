#!/usr/bin/env python3
"""
analyze_cowrie.py — Pull Cowrie honeypot events from Splunk and produce
                    a threat analysis summary + CSV exports.

USAGE
    export SPLUNK_HOST="https://splunk.example.com"
    export SPLUNK_PORT="8089"
    export SPLUNK_TOKEN="your-bearer-token-here"

    python3 analyze_cowrie.py
    python3 analyze_cowrie.py --earliest "-7d" --latest "now"
    python3 analyze_cowrie.py --output-dir ./reports --verify-ssl

ENVIRONMENT VARIABLES (required)
    SPLUNK_HOST   Base URL of your Splunk instance (include https://)
    SPLUNK_PORT   Splunk management port (usually 8089)
    SPLUNK_TOKEN  Splunk Bearer token (Settings → Tokens in Splunk Web)

ASSUMPTIONS — double-check these:
    • Uses token-based auth (Authorization: Bearer <token>).
      If you use basic auth, see the _basic_auth_headers() alternative below.
    • SSL verification is OFF by default (common for home labs with self-signed
      certs).  Pass --verify-ssl to enforce it.
    • GeoIP enrichment relies on Splunk's built-in `iplocation` command.
      If your instance lacks the GeoIP database the Country column will be blank.
    • The script targets index=honeypot sourcetype=cowrie.  Adjust the
      INDEX and SOURCETYPE constants below if yours differ.
"""

import argparse
import csv
import json
import os
import sys
import time
import urllib.parse
from pathlib import Path

# ---------------------------------------------------------------------------
# We only depend on `requests`.  Install it with:  pip install requests
# ---------------------------------------------------------------------------
try:
    import requests
except ImportError:
    sys.exit(
        "ERROR: The 'requests' library is required.\n"
        "       Install it:  pip install requests"
    )

# Suppress the noisy InsecureRequestWarning when SSL verification is off.
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ── Constants ────────────────────────────────────────────────────────────────
INDEX = "honeypot"
SOURCETYPE = "cowrie"
POLL_INTERVAL_SECONDS = 2      # How often to check if a Splunk search is done
MAX_POLL_ATTEMPTS = 150        # Give up after this many polls (~5 min)
DEFAULT_RESULT_COUNT = 20      # Top-N for each category


# ═══════════════════════════════════════════════════════════════════════════════
# Splunk REST API helpers
# ═══════════════════════════════════════════════════════════════════════════════

class SplunkClient:
    """Minimal wrapper around Splunk's REST search API."""

    def __init__(self, host: str, port: str, token: str, verify_ssl: bool = False):
        self.base_url = f"{host}:{port}"
        self.verify = verify_ssl
        self.headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/x-www-form-urlencoded",
        }

    # -- If you need basic auth instead of token auth, uncomment this: ------
    # @classmethod
    # def from_basic_auth(cls, host, port, username, password, verify_ssl=False):
    #     """Alternative constructor using username/password."""
    #     client = cls(host, port, token="unused", verify_ssl=verify_ssl)
    #     client.headers = {
    #         "Content-Type": "application/x-www-form-urlencoded",
    #     }
    #     client.auth = (username, password)  # requests basic auth tuple
    #     return client
    # -----------------------------------------------------------------------

    def _post(self, endpoint: str, data: dict) -> dict:
        """POST to a Splunk REST endpoint and return parsed JSON."""
        url = f"{self.base_url}{endpoint}"
        resp = requests.post(
            url,
            headers=self.headers,
            data=data,
            verify=self.verify,
        )
        resp.raise_for_status()
        return resp.json()

    def _get(self, endpoint: str, params: dict | None = None) -> dict:
        """GET from a Splunk REST endpoint and return parsed JSON."""
        url = f"{self.base_url}{endpoint}"
        resp = requests.get(
            url,
            headers=self.headers,
            params=params or {},
            verify=self.verify,
        )
        resp.raise_for_status()
        return resp.json()

    def search(self, spl_query: str, earliest: str, latest: str) -> list[dict]:
        """
        Submit a one-shot search job, poll until done, and return results.

        Parameters
        ----------
        spl_query : str
            A full SPL query string (no leading 'search' keyword needed,
            but it won't hurt).
        earliest : str
            Splunk time modifier, e.g. "-24h", "-7d@d", "2024-01-01T00:00:00".
        latest : str
            Splunk time modifier, e.g. "now", "-1h".

        Returns
        -------
        list[dict]
            Each dict is one result row.
        """
        # 1. Create the search job
        job = self._post("/services/search/jobs", {
            "search": f"search {spl_query}",
            "earliest_time": earliest,
            "latest_time": latest,
            "output_mode": "json",
        })
        sid = job["sid"]

        # 2. Poll until the job finishes
        for attempt in range(MAX_POLL_ATTEMPTS):
            status = self._get(
                f"/services/search/jobs/{sid}",
                params={"output_mode": "json"},
            )
            entry = status["entry"][0]["content"]
            if entry.get("isDone") == "1" or entry.get("isDone") is True:
                break
            time.sleep(POLL_INTERVAL_SECONDS)
        else:
            print(f"WARNING: Search job {sid} did not complete in time.", file=sys.stderr)
            return []

        # 3. Fetch results
        results_resp = self._get(
            f"/services/search/jobs/{sid}/results",
            params={"output_mode": "json", "count": "0"},  # count=0 → all rows
        )
        return results_resp.get("results", [])


# ═══════════════════════════════════════════════════════════════════════════════
# Analysis queries
# ═══════════════════════════════════════════════════════════════════════════════

def query_top_ips(client: SplunkClient, earliest: str, latest: str,
                  limit: int = DEFAULT_RESULT_COUNT) -> list[dict]:
    """Top source IPs by connection count, enriched with GeoIP country."""
    spl = f"""
        index={INDEX} sourcetype={SOURCETYPE} eventid="cowrie.session.connect"
        | iplocation src_ip
        | stats count as connections,
                values(Country) as country,
                earliest(_time) as first_seen,
                latest(_time)   as last_seen
          by src_ip
        | sort - connections
        | head {limit}
        | eval first_seen=strftime(first_seen, "%Y-%m-%d %H:%M"),
               last_seen=strftime(last_seen, "%Y-%m-%d %H:%M")
    """
    return client.search(spl, earliest, latest)


def query_top_credentials(client: SplunkClient, earliest: str, latest: str,
                          limit: int = DEFAULT_RESULT_COUNT) -> list[dict]:
    """Most-attempted username/password combinations."""
    spl = f"""
        index={INDEX} sourcetype={SOURCETYPE}
            (eventid="cowrie.login.failed" OR eventid="cowrie.login.success")
        | stats count as attempts by username, password
        | sort - attempts
        | head {limit}
    """
    return client.search(spl, earliest, latest)


def query_top_commands(client: SplunkClient, earliest: str, latest: str,
                       limit: int = DEFAULT_RESULT_COUNT) -> list[dict]:
    """Most-executed commands in the fake shell after login."""
    spl = f"""
        index={INDEX} sourcetype={SOURCETYPE} eventid="cowrie.command.input"
        | stats count as executions by input
        | sort - executions
        | head {limit}
    """
    return client.search(spl, earliest, latest)


def query_summary_stats(client: SplunkClient, earliest: str,
                        latest: str) -> dict:
    """High-level summary statistics for the report header."""
    spl = f"""
        index={INDEX} sourcetype={SOURCETYPE}
        | stats count                                           as total_events,
                dc(src_ip)                                      as unique_ips,
                dc(session)                                     as total_sessions,
                sum(eval(if(eventid="cowrie.login.failed",1,0))) as failed_logins,
                sum(eval(if(eventid="cowrie.login.success",1,0)))as successful_logins,
                earliest(_time) as first_event,
                latest(_time)   as last_event
        | eval first_event=strftime(first_event, "%Y-%m-%d %H:%M"),
               last_event=strftime(last_event, "%Y-%m-%d %H:%M")
    """
    results = client.search(spl, earliest, latest)
    return results[0] if results else {}


# ═══════════════════════════════════════════════════════════════════════════════
# Output helpers
# ═══════════════════════════════════════════════════════════════════════════════

def print_table(title: str, rows: list[dict], columns: list[str]) -> None:
    """Pretty-print a list of dicts as an aligned table."""
    if not rows:
        print(f"\n{'='*60}")
        print(f"  {title}")
        print(f"{'='*60}")
        print("  (no data)")
        return

    # Calculate column widths
    widths = {col: len(col) for col in columns}
    for row in rows:
        for col in columns:
            widths[col] = max(widths[col], len(str(row.get(col, ""))))

    # Header
    header = "  ".join(col.ljust(widths[col]) for col in columns)
    separator = "  ".join("─" * widths[col] for col in columns)

    print(f"\n{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}")
    print(f"  {header}")
    print(f"  {separator}")

    # Rows
    for row in rows:
        line = "  ".join(str(row.get(col, "")).ljust(widths[col]) for col in columns)
        print(f"  {line}")


def export_csv(filepath: Path, rows: list[dict], columns: list[str]) -> None:
    """Write rows to a CSV file."""
    filepath.parent.mkdir(parents=True, exist_ok=True)
    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    print(f"  → Exported: {filepath}")


# ═══════════════════════════════════════════════════════════════════════════════
# CLI entry point
# ═══════════════════════════════════════════════════════════════════════════════

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Analyze Cowrie honeypot events from Splunk.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--earliest", default="-24h",
        help="Splunk earliest time (default: -24h).  Examples: -7d, -1h, 2024-01-01T00:00:00",
    )
    parser.add_argument(
        "--latest", default="now",
        help="Splunk latest time (default: now).",
    )
    parser.add_argument(
        "--top", type=int, default=DEFAULT_RESULT_COUNT,
        help=f"Number of top results per category (default: {DEFAULT_RESULT_COUNT}).",
    )
    parser.add_argument(
        "--output-dir", type=Path, default=Path("./output"),
        help="Directory for CSV exports (default: ./output).",
    )
    parser.add_argument(
        "--verify-ssl", action="store_true", default=False,
        help="Verify SSL certificates (default: off for home labs).",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    # ── Read credentials from environment ────────────────────────────────
    host = os.environ.get("SPLUNK_HOST")
    port = os.environ.get("SPLUNK_PORT", "8089")
    token = os.environ.get("SPLUNK_TOKEN")

    missing = []
    if not host:
        missing.append("SPLUNK_HOST")
    if not token:
        missing.append("SPLUNK_TOKEN")
    if missing:
        sys.exit(
            f"ERROR: Missing required environment variable(s): {', '.join(missing)}\n"
            f"       Set them before running:\n"
            f"         export SPLUNK_HOST='https://your-splunk-instance'\n"
            f"         export SPLUNK_TOKEN='your-bearer-token'"
        )

    client = SplunkClient(host, port, token, verify_ssl=args.verify_ssl)

    print("╔══════════════════════════════════════════════════════════════╗")
    print("║          Cowrie Honeypot — Threat Analysis Report           ║")
    print("╠══════════════════════════════════════════════════════════════╣")
    print(f"║  Time range : {args.earliest} → {args.latest:<30s}       ║")
    print(f"║  Splunk     : {host}:{port:<30s}                          ║"[:65] + "║")
    print("╚══════════════════════════════════════════════════════════════╝")

    # ── Summary stats ────────────────────────────────────────────────────
    print("\n⏳ Fetching summary statistics…")
    summary = query_summary_stats(client, args.earliest, args.latest)
    if summary:
        print(f"\n  📊 Total events      : {summary.get('total_events', 'N/A')}")
        print(f"  🌐 Unique source IPs : {summary.get('unique_ips', 'N/A')}")
        print(f"  🔗 Total sessions    : {summary.get('total_sessions', 'N/A')}")
        print(f"  ❌ Failed logins     : {summary.get('failed_logins', 'N/A')}")
        print(f"  ✅ Successful logins : {summary.get('successful_logins', 'N/A')}")
        print(f"  🕐 First event       : {summary.get('first_event', 'N/A')}")
        print(f"  🕐 Last event        : {summary.get('last_event', 'N/A')}")
    else:
        print("  ⚠️  No events found in the specified time range.")
        print("     Check your index/sourcetype and time range.")

    # ── Top source IPs ───────────────────────────────────────────────────
    print("\n⏳ Fetching top source IPs…")
    ip_cols = ["src_ip", "connections", "country", "first_seen", "last_seen"]
    top_ips = query_top_ips(client, args.earliest, args.latest, args.top)
    print_table(f"Top {args.top} Source IPs", top_ips, ip_cols)
    export_csv(args.output_dir / "top_ips.csv", top_ips, ip_cols)

    # ── Top credentials ──────────────────────────────────────────────────
    print("\n⏳ Fetching top credential pairs…")
    cred_cols = ["username", "password", "attempts"]
    top_creds = query_top_credentials(client, args.earliest, args.latest, args.top)
    print_table(f"Top {args.top} Username/Password Pairs", top_creds, cred_cols)
    export_csv(args.output_dir / "top_credentials.csv", top_creds, cred_cols)

    # ── Top commands ─────────────────────────────────────────────────────
    print("\n⏳ Fetching top post-login commands…")
    cmd_cols = ["input", "executions"]
    top_cmds = query_top_commands(client, args.earliest, args.latest, args.top)
    print_table(f"Top {args.top} Post-Login Commands", top_cmds, cmd_cols)
    export_csv(args.output_dir / "top_commands.csv", top_cmds, cmd_cols)

    # ── Done ─────────────────────────────────────────────────────────────
    print(f"\n{'='*60}")
    print(f"  ✅ Analysis complete.  CSVs saved to: {args.output_dir.resolve()}")
    print(f"{'='*60}\n")


if __name__ == "__main__":
    main()
