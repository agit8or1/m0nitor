"""Log ingest never skips lines when a ClickHouse insert fails (v1.65). Before, the read position had already moved
past the batch when the insert failed, so the retry started after it and those log lines were lost."""
import pytest

from netmon import logingest
from netmon.core import get_state

LINES = [
    ('1793290000 10.40.0.1 <134>1 2026-10-29T12:21:53-04:00 fw.example filterlog 21562 - [meta sequenceId="1"] '
     '70,,,62718b3b909245529bfa6c5cc4fa06ad,ix0,match,pass,out,4,0x0,,64,0,0,DF,17,udp,80,203.0.113.9,198.51.100.33,54931,53,60'),
    ('1793290001 10.40.0.1 <134>Oct 29 12:21:53 fw filterlog[123]: 5,,,02f4bab031b57d1e30553ce08e0ec131,ix0,match,block,in,4,'
     '0x0,,242,54321,0,none,6,tcp,40,198.51.100.7,203.0.113.10,51515,3389,0,S,123,,1024,,'),
]


class Stop(BaseException):
    """Ends the loop under test (BaseException, so the loop's `except Exception` cannot swallow it)."""


class FlakyClickHouse:
    """Stores inserted rows; the first `fail` inserts raise like a ClickHouse timeout."""

    def __init__(self, fail):
        self.fail, self.calls, self.rows = fail, 0, {}

    def __call__(self, table, rows, source=None):
        if not rows:
            return
        self.calls += 1
        if self.calls <= self.fail:
            raise RuntimeError("ClickHouse insert: timed out")
        self.rows.setdefault(table, []).extend(rows)


def ingest(cfg, ch):
    i = logingest.Ingest.__new__(logingest.Ingest)
    i.cfg, i.url, i.http, i.eve_seen = cfg, "http://ch.invalid", None, {}
    i.insert = ch
    return i


def run_until(monkeypatch, i, sleeps):
    calls = []

    def sleep(s):
        calls.append(s)
        if len(calls) >= sleeps:
            raise Stop
    monkeypatch.setattr(logingest.time, "sleep", sleep)
    with pytest.raises(Stop):
        i.run()


def test_failed_insert_is_retried_not_skipped(cfg, conn, tmp_path, monkeypatch):
    log = tmp_path / "opnsense-20261029.log"
    log.write_text("\n".join(LINES) + "\n")
    monkeypatch.setattr(logingest, "LOG_DIR", str(tmp_path))
    monkeypatch.setattr(logingest, "ThreadLocalDB", lambda: conn)
    ch = FlakyClickHouse(fail=2)
    run_until(monkeypatch, ingest(cfg, ch), sleeps=4)
    fw = ch.rows.get("fw_events", [])
    assert len(fw) == 2, "both lines are stored once after two failed attempts"
    assert sorted(r["dport"] for r in fw) == [53, 3389]
    st, _ = get_state(conn, "ingest:offset", None)
    assert st == {"file": str(log), "offset": log.stat().st_size}
    stats, _ = get_state(conn, "ingest", None)
    assert stats["fw"] == 2 and stats["errors"] == 2


def test_offset_does_not_move_while_the_insert_keeps_failing(cfg, conn, tmp_path, monkeypatch):
    (tmp_path / "opnsense-20261029.log").write_text("\n".join(LINES) + "\n")
    monkeypatch.setattr(logingest, "LOG_DIR", str(tmp_path))
    monkeypatch.setattr(logingest, "ThreadLocalDB", lambda: conn)
    ch = FlakyClickHouse(fail=10 ** 6)
    run_until(monkeypatch, ingest(cfg, ch), sleeps=3)
    assert ch.rows == {}
    assert get_state(conn, "ingest:offset", None)[0] is None   # nothing recorded as read


def test_flush_retries_only_the_tables_still_missing(cfg):
    stored = []
    fails = {"sys_events": 1}

    def insert(table, rows, source=None):
        if fails.get(table):
            fails[table] -= 1
            raise RuntimeError("timed out")
        stored.append((table, len(rows)))
    i = ingest(cfg, insert)
    batch = {"fw_events": [{"x": 1}], "sys_events": [{"y": 1}], "events": [{"z": 1}]}
    with pytest.raises(RuntimeError):
        i.flush(batch)
    assert list(batch) == ["sys_events", "events"]   # fw_events is stored and leaves the batch
    i.flush(batch)
    assert stored == [("fw_events", 1), ("sys_events", 1), ("events", 1)] and batch == {}


def test_insert_leaves_rows_unchanged(cfg):
    sent = []

    class Http:
        def post(self, url, params, content):
            sent.append(content)
            return type("R", (), {"status_code": 200, "text": ""})()
    i = ingest(cfg, None)
    del i.insert   # use the real method
    i.http = Http()
    rows = [{"ts": 1793290000.5, "a": 1}]
    i.insert("fw_events", rows)
    i.insert("fw_events", rows)   # a retry sends the same rows again
    assert rows[0]["ts"] == 1793290000.5
    assert sent[0] == sent[1] and b'"ts": "2026-10-29 ' in sent[0]
