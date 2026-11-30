"""Background loops survive database errors (v1.64): a storage stall made every SQLite write fail with "database is
locked"; the loops' own error-state writes raised again and ended their threads for good."""
import sqlite3
import threading
import time

import pytest

from netmon import core


class LockedConn:
    """A connection whose every statement fails the way SQLite does while another writer holds the lock."""

    def __init__(self):
        self.calls = 0

    def execute(self, *a, **k):
        self.calls += 1
        raise sqlite3.OperationalError("database is locked")

    def commit(self):
        raise sqlite3.OperationalError("database is locked")


class Stop(BaseException):
    """Ends a loop under test (BaseException, so the loops' `except Exception` cannot swallow it)."""


def stop_after(n):
    calls = []

    def sleep(_s):
        calls.append(_s)
        if len(calls) >= n:
            raise Stop
    return sleep, calls


def wait_for(cond, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.01)
    return False


def test_safe_set_state_never_raises(conn):
    assert core.safe_set_state(conn, "k", {"a": 1}) is True
    assert core.get_state(conn, "k", None)[0] == {"a": 1}
    assert core.safe_set_state(LockedConn(), "k", {"a": 2}) is False


def test_supervise_restarts_a_loop_that_raises():
    runs = []

    def flaky():
        runs.append(1)
        if len(runs) < 3:
            raise sqlite3.OperationalError("database is locked")
        threading.Event().wait()   # third run: healthy, keeps running

    core.supervise("test-flaky", flaky, backoff=(0.01, 0.02))
    assert wait_for(lambda: len(runs) >= 3)
    info = core.LOOPS["test-flaky"]
    assert info["restarts"] == 2 and "database is locked" in info["last_error"]


def test_supervise_restarts_a_loop_that_returns():
    runs = []

    def once():
        runs.append(1)
        if len(runs) >= 3:
            threading.Event().wait()   # no more restarts once it has shown it comes back

    core.supervise("test-returns", once, backoff=(0.01, 0.01))
    assert wait_for(lambda: len(runs) >= 3)
    assert core.LOOPS["test-returns"]["last_error"] == "returned"


def test_health_loop_survives_a_locked_database(monkeypatch):
    from netmon import health
    h = health.Health.__new__(health.Health)
    h.conn = LockedConn()
    runs = []

    def run_once():
        runs.append(1)
        raise sqlite3.OperationalError("database is locked")
    h.run_once = run_once
    sleep, calls = stop_after(3)
    monkeypatch.setattr(health.time, "sleep", sleep)
    with pytest.raises(Stop):
        h.loop(60)
    assert len(runs) == 3   # before v1.64 the error-state write raised and the loop ended after the first run


def test_zeek_loop_survives_a_locked_database(monkeypatch):
    from netmon import zeek
    z = zeek.ZeekIngest.__new__(zeek.ZeekIngest)
    runs = []

    def run_once(conn, stats):
        runs.append(1)
        raise sqlite3.OperationalError("locking protocol")
    z.run_once = run_once
    monkeypatch.setattr(zeek, "ThreadLocalDB", LockedConn)
    sleep, _ = stop_after(3)
    monkeypatch.setattr(zeek.time, "sleep", sleep)
    with pytest.raises(Stop):
        z.run()
    assert len(runs) == 3


def test_notify_worker_survives_a_locked_database(monkeypatch):
    from netmon import notify
    n = notify.Notifier.__new__(notify.Notifier)
    n.conn = LockedConn()
    import queue
    n.q = queue.Queue()
    for i in range(3):
        n.q.put(("alert", i, None))
    routed = []

    def route(ref):
        routed.append(ref)
        raise sqlite3.OperationalError("database is locked")
    n._route_alert = route
    real_get = n.q.get
    n.q.get = lambda: real_get_or_stop(real_get)
    with pytest.raises(Stop):
        n._worker()
    assert routed == [0, 1, 2]


def real_get_or_stop(get):
    try:
        return get(timeout=0.2)
    except Exception:
        raise Stop from None
