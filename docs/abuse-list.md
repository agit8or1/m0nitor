# Abuse list

**Security → Abuse list** collects external addresses that repeatedly probed or attacked your networks, so you can
review them, export them, and let your firewalls pull them as a block list. m0nitor never changes a firewall for this
list: a firewall uses it only if you point an alias at the feed.

## What puts an address on the list

| Source | Rule (defaults, Settings on the page) |
| --- | --- |
| **Repeated blocked scans** | The firewall blocked (logged *block* or *reject*) at least **20 inbound new-connection attempts** (TCP SYN without ACK, or any other protocol) **or attempts to 3 different ports** from the address on the WAN interface in the last **24 hours**. |
| **Security findings** | The external address named in a *blocked scanning*, *IDS alert* (only when the remote side started the connection) or *failed logins* finding, unless the finding's incident was resolved as *false positive* or *expected*. |

Only globally routable addresses outside your own networks are considered (private, documentation, multicast and
your own public addresses never are).

**Held back, not listed:** an address the firewall blocked that *also* exchanged normal traffic with your network in
the same window (your networks sent it traffic). These are usually people using a service you publish on another port,
or servers you talk to sending stray packets after a connection closed. On a reference installation about 1 in 10
qualifying scanners looked like this. An IDS or failed-login finding lists such an address anyway; a blocked-scanning
finding does not, because it comes from the same firewall blocks. **List anyway** on the page overrides this per
address.

A logged block is a real drop (the firewall logs the rule that decided the packet), but the list is evidence, not
proof: addresses are shared and reassigned, so entries **expire 30 days** after their last bad activity.

## What each entry records

- **Added**: when the address was put on the list and **by whom**: *m0nitor (automatic)* (shown with your configured
  product name) when this app's own detection added it (blocked scans, inbound IDS alerts, failed logins), or
  *<user> (manual)* when someone listed it with *List anyway*. The CSV has this as `added_by`. The feed and the
  plain-text export stay one address per line, since firewalls read them as-is.
  **First / last activity**: the earliest and latest bad activity seen.
- **Why**, as a dated list (newest first), for example *"2026-12-17 09:14 firewall blocked 312 inbound connection
  attempts to 41 ports (e.g. 22, 23, 445, 3389) in 24 h; threshold 20 attempts or 3 ports"* or *"security finding
  #812 (ids_alert): IDS: ET SCAN … "*. One scan entry per day (the latest window of that day, with the day's peak
  kept) and one per finding, up to 40 entries per address.
- Attempts and ports in the latest window, the peak, sample ports, the firewall, and links to the findings.

The CSV export includes all of these (timestamps in UTC; the *why* column joins the dated reasons with `|`).

## Using it

- **Review:** the views *Listed*, *Held back*, *Excluded* and *All*, with a search box. Viewers see the entries of the
  firewalls assigned to them.
- **Export:** CSV (all fields) or plain text (listed addresses, one per line).
- **Overrides** (analysts and admins with access to every firewall): *Never list* an address or range (for example a
  partner or your monitoring service), or *List anyway* a held-back address. *Remove* deletes a record; it returns if
  the address is seen again. Every change is in the audit log.
- **Feeds for firewalls** (admins): *Create feed URLs* shows one secret token once, used by two plain-text feeds
  (one address per line, no login needed). Only a hash of the token is stored, and the token is removed from the
  access log. *Replace the token* or *Revoke* if a URL leaks.
  - **High threats** `…/feed/abuse/<token>/high`: external attackers named by inbound IDS or failed-login findings
    rated *high* or above (setting: medium, high or critical) within the expiry window. It is read from the findings
    as they are raised (cached 20 s), so a new attacker is in it within one detector run (about 5 minutes), without
    waiting for the collection pass. *Never list* overrides and findings resolved as false positive or expected are
    left out. Small, and meant for blocking in near real time.
  - **Full abuse list** `…/feed/abuse/<token>`: every listed address (cached 60 s, changes each collection pass).

m0nitor uses its existing detections as the trap: nothing is exposed to the internet for this, and the firewall
does the blocking.

### OPNsense (the firewall pulls; m0nitor never connects to it)

The Abuse list page has this guide with your URLs and the certificate to import:

1. **Trust the monitor's certificate.** With m0nitor's own certificate authority (the default), copy its public
   certificate to the data folder once so the page can show it and its fingerprint:
   `sudo install -m 644 -o 10001 /opt/netmon/caddy/data/caddy/pki/authorities/local/root.crt /opt/netmon/data/feed-ca.crt`
   (`feed_ca_file` in config.yaml changes the path; a file containing a private key is never shown). In OPNsense:
   System → Trust → Authorities → **+** → *Import an existing Certificate Authority*. Skip this with a publicly
   trusted certificate.
2. Firewall → Aliases → **+**: `m0nitor_high`, type **URL Table (IPs)**, the high-threat URL. Optionally
   `m0nitor_abuse` with the full-list URL.
3. System → Settings → Cron → **+**: every 5 minutes (`*/5`), command *Update and reload firewall aliases*, so the
   aliases refresh in near real time (URL Table aliases refresh at most hourly on their own).
4. Check under Firewall → Diagnostics → Aliases; the page shows *Last pulled … from* the firewall per feed.
5. Firewall → Rules → WAN → **+**: Block, source the alias, destination any, Log; move it to the top of the WAN
   rules (a Floating rule for several WANs).

The firewall keeps the last list it pulled, so blocking continues if the monitor is down. Anything blocked this way
can no longer reach services you publish: *Exclude* a wrongly listed address and it leaves the feeds at once.

## Settings

Admins can switch each source off, change the thresholds (attempts, ports, window), the expiry, and the collection
interval (default every 15 minutes), or run a pass now. A pass on a busy single-firewall installation (about 300,000
blocked events a day) takes a few seconds.
