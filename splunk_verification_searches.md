# Splunk Verification Searches

Run these SPL queries in **Splunk Web → Search & Reporting** to confirm
Cowrie events are landing correctly before building anything on top of the
pipeline.

> **Prerequisite:** You must have created the `honeypot` index in Splunk
> and deployed the Universal Forwarder with the configs from
> `splunk_forwarder/`.  Allow 1–2 minutes after the forwarder starts for
> events to appear.

---

## 1. Sanity Check — Are events arriving?

The most basic test.  If this returns results, your pipeline is working.

```spl
index=honeypot sourcetype=cowrie
| head 20
| table _time, eventid, src_ip, dst_port, session, message
```

**Expected:** You should see rows with `eventid` values like
`cowrie.session.connect`, `cowrie.login.failed`, etc.  If nothing comes
back, check:
- Is the forwarder running?  (`$SPLUNK_HOME/bin/splunk status`)
- Does the `honeypot` index exist?  (Settings → Indexes)
- Is the log path in `inputs.conf` correct?

---

## 2. Event Distribution — What types of events are we getting?

This tells you what Cowrie is capturing.  A healthy honeypot receiving
real traffic will show a mix of connection, login, and command events.

```spl
index=honeypot sourcetype=cowrie
| stats count by eventid
| sort - count
```

**Expected event types and what they mean:**

| eventid                      | Meaning                                    |
|------------------------------|--------------------------------------------|
| `cowrie.session.connect`     | New TCP connection to the honeypot          |
| `cowrie.login.failed`        | Failed login attempt (brute-force)          |
| `cowrie.login.success`       | Attacker "logged in" (Cowrie always allows) |
| `cowrie.command.input`       | Command typed in the fake shell             |
| `cowrie.session.closed`      | Session ended                               |
| `cowrie.client.version`      | SSH client version string sent by attacker  |
| `cowrie.direct-tcpip.request`| Tunnel/port-forward attempt                 |

---

## 3. Source IP Summary — Who's knocking?

Quick overview of unique attackers and total volume.

```spl
index=honeypot sourcetype=cowrie eventid="cowrie.session.connect"
| stats dc(src_ip) as unique_source_ips,
        count     as total_connections,
        earliest(_time) as first_seen,
        latest(_time)   as last_seen
| eval first_seen=strftime(first_seen, "%Y-%m-%d %H:%M:%S"),
       last_seen=strftime(last_seen, "%Y-%m-%d %H:%M:%S")
```

**Expected:** After even a few hours of exposure on port 22, you'll
typically see dozens of unique IPs.  If `unique_source_ips` is 0, make
sure your iptables NAT rules are active (`sudo iptables -t nat -L`).

---

## Troubleshooting Quick Reference

| Symptom                     | Likely cause                              | Fix                                      |
|-----------------------------|-------------------------------------------|-------------------------------------------|
| Zero events                 | Forwarder not running or wrong log path   | Check `splunk status`, verify path        |
| Events but wrong timestamps | `TIME_FORMAT` mismatch in `inputs.conf`   | Compare format to actual `cowrie.json`    |
| Events in `main` index      | `honeypot` index doesn't exist in Splunk  | Create the index, then re-index           |
| Only `session.connect`      | Firewall blocking responses               | Check security groups / host firewall     |
