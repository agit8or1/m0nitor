"""ClickHouse insert deduplication for the log and Zeek ingest (v1.67).

If ClickHouse stores an insert but the reply is lost (a timeout), the ingest retries the same batch. Every ingest
insert carries an insert_deduplication_token derived from the lines' origin and content, and the ingest tables keep
a deduplication window, so ClickHouse drops the retry instead of storing it twice.

The unit tests need nothing. The ClickHouse tests run only when NETMON_TEST_CH_URL points at a throwaway ClickHouse
(CI starts one, see tests/test_nat_scenarios.py). They use their own database `dedupt`, never `netmon`.
"""
import json
import os
import re
import time

import httpx
import pytest

from netmon import logingest, schema, zeek

URL = os.environ.get("NETMON_TEST_CH_URL", "")
needs_ch = pytest.mark.skipif(not URL, reason="needs NETMON_TEST_CH_URL (throwaway ClickHouse)")


class Recorder:
    """Fake HTTP client that records the insert parameters."""

    def __init__(self):
        self.calls = []

    def post(self, url, params, content):
        self.calls.append((params, content))
        return type("R", (), {"status_code": 200, "text": ""})()


def ingest(cfg, http):
    i = logingest.Ingest.__new__(logingest.Ingest)
    i.cfg, i.url, i.http, i.eve_seen = cfg, URL or "http://ch.invalid", http, {}
    return i


def zeek_ingest(cfg, http):
    z = zeek.ZeekIngest.__new__(zeek.ZeekIngest)
    z.cfg, z.url, z.root, z.http, z.site = cfg, URL or "http://ch.invalid", "/nonexistent", http, "site-a"
    return z


NOW = float(int(time.time()) - 3 * 86400)   # recent: the tables' TTL drops expired rows on insert
ROWS = [{"ts": NOW + i, "received": "2026-10-29 12:00:00", "site": "site-a", "action": "block",
         "dport": 22 + i, "length": 60} for i in range(3)]


def test_token_is_deterministic_and_specific():
    t = schema.dedup_token("log:f.log:1:0-100", "fw_events", b"rows")
    assert t == schema.dedup_token("log:f.log:1:0-100", "fw_events", b"rows")
    assert t != schema.dedup_token("log:f.log:1:100-200", "fw_events", b"rows")   # other lines
    assert t != schema.dedup_token("log:f.log:1:0-100", "sys_events", b"rows")    # other table
    assert t != schema.dedup_token("log:f.log:1:0-100", "fw_events", b"other")    # other content


def test_ingest_sends_the_same_token_on_retry_and_none_without_a_source(cfg):
    http = Recorder()
    i = ingest(cfg, http)
    i.insert("fw_events", ROWS, "log:a.log:7:0-300")
    i.insert("fw_events", ROWS, "log:a.log:7:0-300")
    i.insert("fw_events", ROWS)
    (p1, b1), (p2, b2), (p3, _) = http.calls
    assert p1["insert_deduplication_token"] == p2["insert_deduplication_token"] and b1 == b2
    assert "insert_deduplication_token" not in p3


def test_zeek_sends_a_token(cfg):
    http = Recorder()
    zeek_ingest(cfg, http).insert("zeek_conn", [{"ts": 1700000000, "uid": "C1"}], "zeek:s:conn:5:0-80")
    assert http.calls[0][0]["insert_deduplication_token"].startswith("zeek:s:conn:5:0-80:zeek_conn:")


def test_ingest_retry_reuses_the_batch_source(cfg, conn, tmp_path, monkeypatch):
    """The retried batch (v1.65 pending batch) is sent with the source it was read with, so the token matches."""
    log = tmp_path / "opnsense-20261029.log"
    log.write_text('1793290000 10.40.0.1 <134>Oct 29 12:21:53 fw filterlog[123]: 5,,,02f4bab031b57d1e30553ce08e0ec131,'
                   'ix0,match,block,in,4,0x0,,242,54321,0,none,6,tcp,40,198.51.100.7,203.0.113.10,51515,3389,0,S,123,,1024,,\n')
    monkeypatch.setattr(logingest, "LOG_DIR", str(tmp_path))
    monkeypatch.setattr(logingest, "ThreadLocalDB", lambda: conn)
    sources = []

    class Stop(BaseException):
        pass

    def insert(table, rows, source=None):
        if rows:
            sources.append(source)
            if len(sources) == 1:
                raise RuntimeError("timed out")   # stored, but the reply was lost
    i = ingest(cfg, None)
    i.insert = insert
    n = []

    def sleep(_s):
        n.append(1)
        if len(n) >= 3:
            raise Stop
    monkeypatch.setattr(logingest.time, "sleep", sleep)
    with pytest.raises(Stop):
        i.run()
    assert len(sources) == 2 and sources[0] == sources[1]
    assert sources[0] == f"log:{log.name}:{log.stat().st_ino}:0-{log.stat().st_size}"


def test_dedup_tables_cover_every_ingest_table_and_view_target():
    assert set(schema.DEDUP_TABLES) <= set(schema.TABLES)
    assert "dns_resolved" not in schema.DEDUP_TABLES          # written without tokens by dnsresolve
    for name, ddl in schema.TABLES.items():                    # a view fed by a deduplicated table must dedupe too
        m = re.search(r"MATERIALIZED VIEW .* TO netmon\.(\w+) .* FROM netmon\.(\w+)", " ".join(ddl.split()))
        if m and m.group(2) in schema.DEDUP_TABLES:
            assert m.group(1) in schema.DEDUP_TABLES, name
    for t in schema.DEDUP_TABLES:
        assert any(f"netmon.{t} MODIFY SETTING non_replicated_deduplication_window" in s for s in schema.MIGRATIONS)


# ------------------------------------------------------------------------------------------- real ClickHouse


def raw(sql):
    r = httpx.post(URL, params={"query": sql}, timeout=30)
    assert r.status_code == 200, r.text[:300]
    return r.text.strip()


class LostReply:
    """Real HTTP to the test ClickHouse, writing to `dedupt`; the first `lose` inserts are stored but their reply
    is lost (raised as a timeout), exactly the case deduplication exists for."""

    def __init__(self, lose=0):
        self.lose, self.c = lose, httpx.Client(timeout=30)

    def post(self, url, params, content):
        params = {**params, "query": params["query"].replace("INSERT INTO netmon.", "INSERT INTO dedupt.")}
        r = self.c.post(url, params=params, content=content)
        if self.lose and r.status_code == 200:
            self.lose -= 1
            raise httpx.ReadTimeout("timed out")
        return r


@pytest.fixture(scope="module")
def chdb():
    if not URL:
        pytest.skip("needs NETMON_TEST_CH_URL (throwaway ClickHouse)")
    raw("DROP DATABASE IF EXISTS dedupt")
    raw("CREATE DATABASE dedupt")
    for sql in [s for s in schema.statements() if s != "CREATE DATABASE IF NOT EXISTS netmon"]:
        raw(sql.replace("netmon.", "dedupt."))
    yield
    raw("DROP DATABASE IF EXISTS dedupt")


def count(table):
    return int(raw(f"SELECT count() FROM dedupt.{table}"))


@needs_ch
def test_retry_after_a_lost_reply_is_stored_once_and_counted_once_by_the_view(cfg, chdb):
    raw("TRUNCATE TABLE dedupt.fw_events")
    raw("TRUNCATE TABLE dedupt.fw_hourly")
    rows = [dict(r, ts=NOW + i * 86400) for i, r in enumerate(ROWS)]   # three days = three partitions
    i = ingest(cfg, LostReply(lose=1))
    batch = {"fw_events": [dict(r) for r in rows], "sys_events": [{"ts": NOW, "received": "2026-10-29 12:00:00",
                                                                   "site": "site-a", "app": "x", "message": "m"}]}
    src = "log:opnsense-20261029.log:1:0-999"
    with pytest.raises(httpx.ReadTimeout):
        i.flush(batch, src)
    assert "fw_events" in batch           # not confirmed, so still pending
    i.flush(batch, src)                   # the retry
    assert count("fw_events") == 3
    assert int(raw("SELECT sum(events) FROM dedupt.fw_hourly")) == 3
    assert count("sys_events") == 1


@needs_ch
def test_identical_rows_from_other_lines_are_still_stored(cfg, chdb):
    raw("TRUNCATE TABLE dedupt.fw_events")
    raw("TRUNCATE TABLE dedupt.fw_hourly")
    i = ingest(cfg, LostReply())
    i.insert("fw_events", ROWS, "log:a.log:1:0-100")
    i.insert("fw_events", ROWS, "log:a.log:1:100-200")   # same content, different lines: both are real events
    assert count("fw_events") == 6
    assert int(raw("SELECT sum(events) FROM dedupt.fw_hourly")) == 6


@needs_ch
def test_zeek_retry_after_a_lost_reply_is_stored_once(cfg, chdb):
    raw("TRUNCATE TABLE dedupt.zeek_conn")
    rows = [zeek.convert("conn", {"ts": NOW + n, "uid": f"C{n}", "id.orig_h": "198.51.100.20", "id.orig_p": 5000,
                                  "id.resp_h": "198.51.100.30", "id.resp_p": 22, "proto": "tcp"}, "site-a", "s", NOW)[1]
            for n in range(2)]
    z = zeek_ingest(cfg, LostReply(lose=1))
    batch = {"zeek_conn": rows}
    with pytest.raises(httpx.ReadTimeout):
        z.flush(batch, "zeek:s:conn:5:0-400")
    z.flush(batch, "zeek:s:conn:5:0-400")
    assert count("zeek_conn") == 2
    assert sorted(json.loads(raw("SELECT groupArray(uid) AS u FROM dedupt.zeek_conn FORMAT JSONEachRow"))["u"]) == ["C0", "C1"]
