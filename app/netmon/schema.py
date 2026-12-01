"""ClickHouse tables owned by netmon (database `netmon`). Idempotent: run at startup and by `install`.

Akvorado owns `default.flows*`; everything here is netmon's own log/event storage. Retention is per table
(TTL); DNS retention is configurable (Settings -> DNS) because query names are sensitive.
"""

TABLES = {
    "fw_events": """CREATE TABLE IF NOT EXISTS netmon.fw_events (`ts` DateTime64(3, 'UTC'), `received` DateTime('UTC'),
        `site` LowCardinality(String), `rulenr` UInt32, `rid` String, `iface` LowCardinality(String), `reason` LowCardinality(String),
        `action` LowCardinality(String), `dir` LowCardinality(String), `ipver` UInt8, `proto` LowCardinality(String), `src` IPv6, `dst` IPv6,
        `sport` UInt16, `dport` UInt16, `length` UInt32, `tcpflags` LowCardinality(String))
        ENGINE = MergeTree PARTITION BY toDate(ts) ORDER BY (site, action, ts) TTL toDateTime(ts) + toIntervalDay(14)
        SETTINGS ttl_only_drop_parts = 1""",
    "ids_events": """CREATE TABLE IF NOT EXISTS netmon.ids_events (`ts` DateTime64(3, 'UTC'), `received` DateTime('UTC'),
        `site` LowCardinality(String), `sensor` LowCardinality(String), `sig_id` UInt32, `gid` UInt32, `rev` UInt32, `signature` String,
        `category` LowCardinality(String), `severity` UInt8, `action` LowCardinality(String), `proto` LowCardinality(String), `src` IPv6,
        `dst` IPv6, `sport` UInt16, `dport` UInt16, `iface` LowCardinality(String), `event_type` LowCardinality(String), `flow_id` UInt64,
        `raw` String CODEC(ZSTD(3)))
        ENGINE = MergeTree PARTITION BY toYYYYMM(ts) ORDER BY (site, ts) TTL toDateTime(ts) + toIntervalDay(90)""",
    "sys_events": """CREATE TABLE IF NOT EXISTS netmon.sys_events (`ts` DateTime64(3, 'UTC'), `received` DateTime('UTC'),
        `site` LowCardinality(String), `app` LowCardinality(String), `severity` UInt8, `kind` LowCardinality(String),
        `message` String CODEC(ZSTD(3)))
        ENGINE = MergeTree PARTITION BY toYYYYMM(ts) ORDER BY (site, app, ts) TTL toDateTime(ts) + toIntervalDay(30)""",
    "fw_hourly": """CREATE TABLE IF NOT EXISTS netmon.fw_hourly (`hour` DateTime('UTC'), `site` LowCardinality(String),
        `action` LowCardinality(String), `dir` LowCardinality(String), `iface` LowCardinality(String), `proto` LowCardinality(String),
        `dport` UInt16, `events` UInt64, `bytes` UInt64)
        ENGINE = SummingMergeTree PARTITION BY toYYYYMM(hour) ORDER BY (site, action, dir, iface, proto, dport, hour)
        TTL hour + toIntervalDay(365)""",
    "fw_hourly_mv": """CREATE MATERIALIZED VIEW IF NOT EXISTS netmon.fw_hourly_mv TO netmon.fw_hourly AS
        SELECT toStartOfHour(ts) AS hour, site, action, dir, iface, proto, dport, count() AS events, sum(length) AS bytes
        FROM netmon.fw_events GROUP BY hour, site, action, dir, iface, proto, dport""",
    # DNS: resolver query logs (Unbound log-replies: no answers) or Zeek dns.log (answers + TTLs)
    "dns_events": """CREATE TABLE IF NOT EXISTS netmon.dns_events (`ts` DateTime64(3, 'UTC'), `received` DateTime('UTC'),
        `site` LowCardinality(String), `sensor` LowCardinality(String), `source` LowCardinality(String), `client` IPv6,
        `query` String, `qtype` LowCardinality(String), `rcode` LowCardinality(String), `answers` Array(String), `ttls` Array(UInt32),
        `resolver` IPv6, `uid` String)
        ENGINE = MergeTree PARTITION BY toDate(ts) ORDER BY (site, client, ts) TTL toDateTime(ts) + toIntervalDay({dns_days})
        SETTINGS ttl_only_drop_parts = 1""",
    # answers netmon got for names in the resolver query log (dnsresolve.py): remote address -> FQDN
    "dns_resolved": """CREATE TABLE IF NOT EXISTS netmon.dns_resolved (`ts` DateTime64(3, 'UTC'), `site` LowCardinality(String),
        `query` String, `qtype` LowCardinality(String), `addr` IPv6, `ttl` UInt32, `clients` Array(IPv6), `resolver` String)
        ENGINE = MergeTree PARTITION BY toDate(ts) ORDER BY (site, addr, ts) TTL toDateTime(ts) + toIntervalDay({dns_days})
        SETTINGS ttl_only_drop_parts = 1""",
    # Zeek (optional internal sensor): conn, tls, http, notice, capture health
    "zeek_conn": """CREATE TABLE IF NOT EXISTS netmon.zeek_conn (`ts` DateTime64(3, 'UTC'), `received` DateTime('UTC'),
        `site` LowCardinality(String), `sensor` LowCardinality(String), `uid` String, `proto` LowCardinality(String),
        `service` LowCardinality(String), `orig_h` IPv6, `orig_p` UInt16, `resp_h` IPv6, `resp_p` UInt16, `duration` Float32,
        `orig_bytes` UInt64, `resp_bytes` UInt64, `conn_state` LowCardinality(String), `local_orig` UInt8, `local_resp` UInt8,
        `missed_bytes` UInt64, `history` String)
        ENGINE = MergeTree PARTITION BY toDate(ts) ORDER BY (site, sensor, ts) TTL toDateTime(ts) + toIntervalDay(14)
        SETTINGS ttl_only_drop_parts = 1""",
    "zeek_tls": """CREATE TABLE IF NOT EXISTS netmon.zeek_tls (`ts` DateTime64(3, 'UTC'), `received` DateTime('UTC'),
        `site` LowCardinality(String), `sensor` LowCardinality(String), `uid` String, `orig_h` IPv6, `resp_h` IPv6, `resp_p` UInt16,
        `version` LowCardinality(String), `server_name` String, `established` UInt8, `validation_status` String)
        ENGINE = MergeTree PARTITION BY toDate(ts) ORDER BY (site, ts) TTL toDateTime(ts) + toIntervalDay(14)""",
    "zeek_http": """CREATE TABLE IF NOT EXISTS netmon.zeek_http (`ts` DateTime64(3, 'UTC'), `received` DateTime('UTC'),
        `site` LowCardinality(String), `sensor` LowCardinality(String), `uid` String, `orig_h` IPv6, `resp_h` IPv6, `resp_p` UInt16,
        `method` LowCardinality(String), `host` String, `uri` String, `status_code` UInt16, `user_agent` String)
        ENGINE = MergeTree PARTITION BY toDate(ts) ORDER BY (site, ts) TTL toDateTime(ts) + toIntervalDay(14)""",
    "zeek_notice": """CREATE TABLE IF NOT EXISTS netmon.zeek_notice (`ts` DateTime64(3, 'UTC'), `received` DateTime('UTC'),
        `site` LowCardinality(String), `sensor` LowCardinality(String), `note` LowCardinality(String), `msg` String, `src` IPv6,
        `dst` IPv6, `p` UInt16)
        ENGINE = MergeTree PARTITION BY toYYYYMM(ts) ORDER BY (site, ts) TTL toDateTime(ts) + toIntervalDay(90)""",
    "zeek_stats": """CREATE TABLE IF NOT EXISTS netmon.zeek_stats (`ts` DateTime64(3, 'UTC'), `received` DateTime('UTC'),
        `site` LowCardinality(String), `sensor` LowCardinality(String), `kind` LowCardinality(String), `percent_lost` Float32,
        `gaps` UInt64, `acks` UInt64, `pkts_proc` UInt64, `pkts_dropped` UInt64)
        ENGINE = MergeTree PARTITION BY toYYYYMM(ts) ORDER BY (site, sensor, ts) TTL toDateTime(ts) + toIntervalDay(30)""",
    # server/application security logs forwarded by syslog (sshd, sudo, su, ...): actual events, never inferred from flows
    "auth_events": """CREATE TABLE IF NOT EXISTS netmon.auth_events (`ts` DateTime64(3, 'UTC'), `received` DateTime('UTC'),
        `site` LowCardinality(String), `host` LowCardinality(String), `sender` IPv6, `app` LowCardinality(String),
        `event` LowCardinality(String), `user` String, `src` IPv6, `method` LowCardinality(String), `message` String CODEC(ZSTD(3)))
        ENGINE = MergeTree PARTITION BY toYYYYMM(ts) ORDER BY (site, host, ts) TTL toDateTime(ts) + toIntervalDay(90)""",
    # normalized events from vendor parsers (schema = parsers.EVENT_SCHEMA); traffic decisions go to fw_events,
    # IDS to ids_events, logins also to auth_events. Unknown values stay empty: never guessed.
    "events": """CREATE TABLE IF NOT EXISTS netmon.events (`ts` DateTime64(3, 'UTC'), `received` DateTime('UTC'),
        `site` LowCardinality(String), `device` LowCardinality(String), `vendor` LowCardinality(String), `schema` UInt8,
        `category` LowCardinality(String), `action` LowCardinality(String), `outcome` LowCardinality(String), `severity` UInt8,
        `src` IPv6, `dst` IPv6, `sport` UInt16, `dport` UInt16, `proto` LowCardinality(String), `dir` LowCardinality(String),
        `rule` String, `zone_in` LowCardinality(String), `zone_out` LowCardinality(String), `iface_in` LowCardinality(String),
        `iface_out` LowCardinality(String), `user` String, `object` String, `sig_id` UInt32, `signature` String,
        `subtype` LowCardinality(String), `message` String CODEC(ZSTD(3)), `raw` String CODEC(ZSTD(3)))
        ENGINE = MergeTree PARTITION BY toYYYYMM(ts) ORDER BY (site, device, category, ts) TTL toDateTime(ts) + toIntervalDay(90)""",
}

# Additive migrations, applied in order and idempotent (ADD COLUMN IF NOT EXISTS). Version 2: owning device and vendor
# on the existing event tables; rows written before stay '' (= the site's primary firewall).
SCHEMA_VERSION = 3
MIGRATIONS = [f"ALTER TABLE netmon.{t} ADD COLUMN IF NOT EXISTS {c} LowCardinality(String) DEFAULT ''"
              for t in ("fw_events", "ids_events", "sys_events", "auth_events") for c in ("device", "vendor")]

# Version 3: insert deduplication for the tables the log and Zeek ingest write. Every ingest insert carries a token
# derived from where its lines came from (file, inode, byte range) and a hash of the rows, so an insert that is
# retried after ClickHouse stored it but the reply was lost (a timeout) is dropped instead of stored twice. Plain
# MergeTree only checks tokens when non_replicated_deduplication_window > 0. fw_hourly is the target of fw_hourly_mv:
# without the window there too, the view would count a deduplicated retry again (checked on ClickHouse 26.3).
# dns_resolved is written without tokens by dnsresolve and keeps the default (no deduplication).
DEDUP_WINDOW = 1000   # last N inserted blocks per table; ingest inserts about one block per table per second
DEDUP_TABLES = ("fw_events", "ids_events", "sys_events", "dns_events", "auth_events", "events", "zeek_conn", "zeek_tls",
                "zeek_http", "zeek_notice", "zeek_stats", "fw_hourly")
MIGRATIONS += [f"ALTER TABLE netmon.{t} MODIFY SETTING non_replicated_deduplication_window = {DEDUP_WINDOW}"
               for t in DEDUP_TABLES]


def dedup_token(source, table, body):
    """insert_deduplication_token for one ingest insert: the same lines from the same place give the same token."""
    import hashlib
    return f"{source}:{table}:{hashlib.sha256(body).hexdigest()[:32]}"


def ensure(ch, dns_days=7):
    """Create the database and any missing table, then apply the additive migrations."""
    ch.query("CREATE DATABASE IF NOT EXISTS netmon", {})
    done = []
    for name, sql in TABLES.items():
        ch.query(sql.replace("{dns_days}", str(int(dns_days))), {})
        done.append(name)
    for sql in MIGRATIONS:
        ch.query(sql, {})
    return done


def migrate_http(url, timeout=60):
    """Apply CREATE ... IF NOT EXISTS and the additive migrations over ClickHouse HTTP (the app's query client is
    read-only by design, so DDL uses its own request). Existing tables and their data are never changed otherwise."""
    import httpx
    with httpx.Client(timeout=timeout) as c:
        for sql in statements():
            r = c.post(url, content=sql.encode())
            if r.status_code != 200:
                raise RuntimeError(f"{sql[:60]}...: {r.status_code} {r.text[:200]}")


def set_dns_retention(ch, days):
    ch.query(f"ALTER TABLE netmon.dns_events MODIFY TTL toDateTime(ts) + toIntervalDay({int(days)})", {})
    ch.query(f"ALTER TABLE netmon.dns_resolved MODIFY TTL toDateTime(ts) + toIntervalDay({int(days)})", {})


def statements(dns_days=7):
    return (["CREATE DATABASE IF NOT EXISTS netmon"] + [s.replace("{dns_days}", str(int(dns_days))) for s in TABLES.values()]
            + MIGRATIONS)


if __name__ == "__main__":   # python -m netmon.schema | clickhouse-client --multiquery  (run as a ClickHouse admin)
    import sys
    days = int(sys.argv[1]) if len(sys.argv) > 1 else 7
    print(";\n".join(" ".join(x.split()) for x in statements(days)) + ";")
