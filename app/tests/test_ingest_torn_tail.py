"""An older day's log that ends in an incomplete line (NUL bytes after an unclean stop) no longer stalls the log ingest
(v1.69). Before, the ingest waited for that line's newline forever and never moved on to the newer files."""
import os
import time

import pytest

from netmon import logingest
from netmon.core import get_state
from test_ingest_retry import LINES, FlakyClickHouse, ingest, run_until


def _old(path, age=3600):
    t = time.time() - age
    os.utime(path, (t, t))


def test_torn_tail_of_older_file_is_skipped(cfg, conn, tmp_path, monkeypatch):
    old, new = tmp_path / "opnsense-20261202.log", tmp_path / "opnsense-20261203.log"
    old.write_bytes((LINES[0] + "\n").encode() + b"\0" * 1154)
    _old(old)
    new.write_text(LINES[1] + "\n")
    monkeypatch.setattr(logingest, "LOG_DIR", str(tmp_path))
    monkeypatch.setattr(logingest, "ThreadLocalDB", lambda: conn)
    ch = FlakyClickHouse(fail=0)
    run_until(monkeypatch, ingest(cfg, ch), sleeps=4)
    assert sorted(r["dport"] for r in ch.rows.get("fw_events", [])) == [53, 3389], "the newer file is read too"
    assert get_state(conn, "ingest:offset", None)[0] == {"file": str(new), "offset": new.stat().st_size}
    stats, _ = get_state(conn, "ingest", None)
    assert stats["torn_tail_bytes"] == 1154 and stats["torn_tail_file"] == old.name


def test_recently_written_older_file_is_still_waited_for(tmp_path):
    f = tmp_path / "opnsense-20261202.log"
    f.write_bytes(b"partial line without newline")
    assert not logingest.torn_tail(str(f), 0, f.stat().st_size)          # rsyslog may still finish it
    _old(f)
    assert logingest.torn_tail(str(f), 0, f.stat().st_size)


@pytest.mark.parametrize("tail", [b"complete\n", b"x" * (2 << 20)])
def test_complete_lines_or_large_remainders_are_not_torn(tmp_path, tail):
    f = tmp_path / "opnsense-20261202.log"
    f.write_bytes(tail)
    _old(f)
    assert not logingest.torn_tail(str(f), 0, f.stat().st_size)


def test_newest_file_is_never_skipped(cfg, conn, tmp_path, monkeypatch):
    f = tmp_path / "opnsense-20261203.log"
    f.write_bytes((LINES[0] + "\n").encode() + b"half a li")
    _old(f)
    monkeypatch.setattr(logingest, "LOG_DIR", str(tmp_path))
    monkeypatch.setattr(logingest, "ThreadLocalDB", lambda: conn)
    run_until(monkeypatch, ingest(cfg, FlakyClickHouse(fail=0)), sleeps=3)
    st, _ = get_state(conn, "ingest:offset", None)
    assert st["offset"] == len(LINES[0]) + 1    # waits for the rest of the line in the file rsyslog is writing
