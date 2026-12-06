"""The log ingest's fast paths (v1.70) give exactly what the general code gave: cached IPv4 mapping and the cached
seconds part of the ClickHouse timestamp. Before, these took most of the ingest's time on a backlog."""
import ipaddress
import random
from datetime import datetime, timezone

from netmon.logingest import _ch_ts, v6


def old_v6(ip):
    try:
        a = ipaddress.ip_address(ip.strip("[]"))
        return str(a if a.version == 6 else ipaddress.IPv6Address("::ffff:" + str(a)))
    except ValueError:
        return "::"


def old_ts(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def test_v6_matches_ipaddress():
    r = random.Random(7)
    ips = [".".join(str(r.randint(0, 255)) for _ in range(4)) for _ in range(5000)]
    ips += ["0.0.0.0", "255.255.255.255", "01.2.3.4", "256.1.1.1", "1.2.3", "[10.0.0.1]", "1.2.3.4 ", "", "x",
            "2001:DB8::1", "::ffff:1.2.3.4", "fe80::1%em0", "[2001:db8::5]"]
    assert [v6(ip) for ip in ips] == [old_v6(ip) for ip in ips]


def test_timestamp_text_matches_datetime():
    r = random.Random(7)
    ts = [r.uniform(1.7e9, 1.9e9) for _ in range(20000)] + [r.randint(1_700_000_000, 1_900_000_000) for _ in range(2000)]
    ts += [round(r.uniform(1.7e9, 1.9e9), 3) for _ in range(5000)]
    ts += [1875115492.1879995, 1776922699.9389994, 1796342399.9999996, 0, 0.5, 1796342400]   # rounding edge cases
    assert [_ch_ts(t) for t in ts] == [old_ts(t) for t in ts]
    assert _ch_ts("2026-12-06 10:00:00.000") == "2026-12-06 10:00:00.000"
