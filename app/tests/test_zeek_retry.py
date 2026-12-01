"""Zeek ingest stores each log line exactly once when a ClickHouse insert or the position write fails (v1.66).

Before, the read position was saved only after the insert, and the next pass read again from the saved position.
So if the insert succeeded but saving the position failed (for example while SQLite was locked), the same lines
were inserted again."""
import json
import sqlite3

import pytest

from netmon import zeek
from netmon.core import get_state, set_state as real_set_state

CONN = [{"ts": 1700000000 + i, "uid": f"C{i}", "id.orig_h": "198.51.100.20", "id.orig_p": 5000 + i,
         "id.resp_h": "198.51.100.30", "id.resp_p": 22, "proto": "tcp", "conn_state": "S0"} for i in range(3)]


class ClickHouse:
    def __init__(self, fail=0):
        self.fail, self.rows = fail, []

    def __call__(self, table, rows, source=None):
        if not rows:
            return
        if self.fail:
            self.fail -= 1
            raise RuntimeError("ClickHouse insert: timed out")
        self.rows.extend(rows)


def sensor(tmp_path, cfg, ch):
    d = tmp_path / "sensor-a"
    d.mkdir()
    (d / "conn.log").write_text("".join(json.dumps(r) + "\n" for r in CONN))
    z = zeek.ZeekIngest.__new__(zeek.ZeekIngest)
    z.cfg, z.url, z.root, z.http, z.site = cfg, "http://ch.invalid", str(tmp_path), None, "site-a"
    z.insert = ch
    return z, d / "conn.log"


def run(z, conn, passes):
    stats = {}
    for _ in range(passes):
        try:
            z.run_once(conn, stats)
        except (RuntimeError, sqlite3.OperationalError):
            pass


def test_position_write_failure_does_not_duplicate_rows(cfg, conn, tmp_path, monkeypatch):
    ch = ClickHouse()
    z, log = sensor(tmp_path, cfg, ch)
    fails = {"n": 1}

    def flaky_set_state(c, k, v):
        if k.startswith("zeek:offset:") and fails["n"]:
            fails["n"] -= 1
            raise sqlite3.OperationalError("database is locked")
        return real_set_state(c, k, v)
    monkeypatch.setattr(zeek, "set_state", flaky_set_state)
    run(z, conn, passes=3)
    assert [r["uid"] for r in ch.rows] == ["C0", "C1", "C2"]   # each line once
    st, _ = get_state(conn, "zeek:offset:sensor-a:conn", None)
    assert st["offset"] == log.stat().st_size


def test_failed_insert_is_retried_once_it_works(cfg, conn, tmp_path):
    ch = ClickHouse(fail=2)
    z, log = sensor(tmp_path, cfg, ch)
    run(z, conn, passes=4)
    assert [r["uid"] for r in ch.rows] == ["C0", "C1", "C2"]
    assert get_state(conn, "zeek:offset:sensor-a:conn", None)[0]["offset"] == log.stat().st_size


def test_lines_appended_after_a_failure_are_read_after_the_retry(cfg, conn, tmp_path):
    ch = ClickHouse(fail=1)
    z, log = sensor(tmp_path, cfg, ch)
    run(z, conn, passes=1)
    with open(log, "a") as fh:
        fh.write(json.dumps({**CONN[0], "uid": "C9"}) + "\n")
    run(z, conn, passes=2)
    assert [r["uid"] for r in ch.rows] == ["C0", "C1", "C2", "C9"]


def test_flush_retries_only_the_tables_still_missing(cfg, tmp_path):
    stored, fails = [], {"zeek_dns": 1}

    def insert(table, rows, source=None):
        if fails.get(table):
            fails[table] -= 1
            raise RuntimeError("timed out")
        stored.append(table)
    z, _ = sensor(tmp_path, cfg, insert)
    batch = {"zeek_conn": [{}], "zeek_dns": [{}]}
    with pytest.raises(RuntimeError):
        z.flush(batch)
    z.flush(batch)
    assert stored == ["zeek_conn", "zeek_dns"] and batch == {}
