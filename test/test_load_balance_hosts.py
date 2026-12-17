import re
import time
from concurrent.futures import ThreadPoolExecutor

import psycopg
import pytest

from .utils import HAVE_IPV6_LOCALHOST, WINDOWS, wait_until


def reject_login_from(pg, address):
    """Make Postgres reject logins to p0 that arrive at the given address"""
    with pg.hba_path.open() as f:
        old_contents = f.read()
    with pg.hba_path.open("w") as f:
        f.write(f"host p0 bouncer {address} reject\n")
        f.write(old_contents)
    pg.reload()


async def test_load_balance_hosts_disable_good_first(bouncer):
    with bouncer.log_contains(r"127.0.0.1:\d+ new connection to server", 2):
        await bouncer.asleep(dbname="hostlist_good_first", duration=0.5, times=2)


async def test_load_balance_hosts_disable_bad_first(bouncer):
    bouncer.admin(f"set server_login_retry=1")
    with (
        bouncer.log_contains(r"closing because: server DNS lookup failed", 1),
        bouncer.log_contains(r"127.0.0.1:\d+ new connection to server", 2),
    ):
        # Execute two concurrent sleeps to force two backend connections.
        # The first connection will attempt the "bad" host and retry on
        # the "good" host.
        # The second connection will honor `load_balance_hosts` and use the
        # `disable` host.
        await bouncer.asleep(dbname="hostlist_bad_first", duration=0.5, times=2)


def test_bad_host_does_not_trigger_login_retry_backoff(bouncer):
    # If the failing first host still put the pool into its server_login_retry
    # back-off, this connection would take at least 30 seconds and fail on
    # connect_timeout.
    bouncer.admin("set server_login_retry=30")
    start = time.monotonic()
    with (
        bouncer.log_contains(r"closing because: server DNS lookup failed", 1),
        bouncer.log_contains(r"1 of 2 server candidates tried, trying next one", 1),
        bouncer.log_contains(r"backing off for server_login_retry", 0),
    ):
        bouncer.test(dbname="hostlist_bad_first", connect_timeout=10)
    assert time.monotonic() - start < 5


def test_several_bad_hosts_are_skipped_without_backoff(bouncer):
    bouncer.admin("set server_login_retry=30")
    start = time.monotonic()
    with (
        bouncer.log_contains(r"closing because: server DNS lookup failed", 2),
        bouncer.log_contains(r"1 of 3 server candidates tried, trying next one", 1),
        bouncer.log_contains(r"2 of 3 server candidates tried, trying next one", 1),
        bouncer.log_contains(r"backing off for server_login_retry", 0),
    ):
        bouncer.test(dbname="hostlist_two_bad_first", connect_timeout=10)
    assert time.monotonic() - start < 5


@pytest.mark.skipif("not HAVE_IPV6_LOCALHOST")
def test_login_error_on_one_host_does_not_kill_clients(bouncer, pg):
    # hostlist1 lists 127.0.0.1 before ::1, so the first attempt gets the
    # login error, which must not disconnect the client while ::1 is untried.
    reject_login_from(pg, "127.0.0.1/32")
    with (
        bouncer.log_contains(r"closing because: pg_hba.conf rejects connection", 1),
        bouncer.log_contains(r"1 of 2 server candidates tried, trying next one", 1),
    ):
        bouncer.test(dbname="hostlist1", connect_timeout=10)


def test_login_error_reported_when_round_ends_on_unreachable_host(bouncer, pg):
    # The login error on the first host is not sent to the waiting client
    # right away, because the second host is untried. That host turns out to
    # be unreachable, which on its own never disconnects waiting clients. The
    # client should still get the login error once the round is over, instead
    # of waiting until a timeout.
    bouncer.admin("set server_login_retry=30")
    reject_login_from(pg, "127.0.0.1/32")
    start = time.monotonic()
    with pytest.raises(
        psycopg.OperationalError, match=r"pg_hba.conf rejects connection"
    ):
        bouncer.test(dbname="hostlist_login_error_first", connect_timeout=10)
    assert time.monotonic() - start < 5


@pytest.mark.skipif(
    "WINDOWS", reason="Windows does not have SIGHUP, so reload kills the busy server"
)
def test_queued_client_kept_while_hosts_remain_untried(bouncer, pg):
    # After a round that failed on every host, a failed connect attempt early
    # in the next round must not fail the clients that are already waiting
    # while other hosts are still untried. Here the first host doesn't
    # resolve and 127.0.0.1 works again, so the waiting client should get a
    # server.
    bouncer.admin("set server_login_retry=5")
    bouncer.admin("set query_wait_timeout=30")
    dbname = "hostlist_bad_first_pool2"
    with pg.hba_path.open() as f:
        hba = f.read()
    try:
        with (
            bouncer.conn(dbname=dbname) as conn1,
            bouncer.conn(dbname=dbname) as conn2,
            ThreadPoolExecutor(max_workers=2) as executor,
        ):
            # conn1 keeps a server connection busy, so conn2 is queued
            # instead of being failed fast while the next round fails.
            sleep = executor.submit(conn1.execute, "select pg_sleep(30)")
            for _ in wait_until("conn1 has a server connection"):
                if pg.sql_value(
                    "select count(*) from pg_stat_activity"
                    " where query = 'select pg_sleep(30)'"
                ):
                    break

            # A round that fails on every host: 127.0.0.1 rejects the login
            # and the other host doesn't resolve.
            log_start = len(bouncer.log_path.read_text())
            reject_login_from(pg, "127.0.0.1/32")
            query = executor.submit(conn2.execute, "select 1")
            for _ in wait_until("connection round failed on all hosts"):
                if re.search(
                    rf"{dbname}/.*login failed on all 2 server candidates",
                    bouncer.log_path.read_text()[log_start:],
                ):
                    break

            # 127.0.0.1 works again, and the busy server connection goes away
            # before the next round starts after server_login_retry.
            with pg.hba_path.open("w") as f:
                f.write(hba)
            pg.reload()
            with bouncer.log_contains(
                rf"{dbname}/.*login failed, 1 of 2 server candidates tried"
            ):
                pg.sql(
                    "select pg_terminate_backend(pid) from pg_stat_activity"
                    " where query = 'select pg_sleep(30)'"
                )
                with pytest.raises(psycopg.OperationalError):
                    sleep.result()
                assert query.result(timeout=15).fetchone() == (1,)
    finally:
        with pg.hba_path.open("w") as f:
            f.write(hba)
        pg.reload()


def test_all_hosts_bad_triggers_login_retry_backoff(bouncer):
    bouncer.admin("set server_login_retry=30")
    bouncer.admin("set client_login_timeout=3")
    with (
        # Each host is tried exactly once before the pool backs off, so the
        # client does not cause a tight reconnect loop while it waits.
        bouncer.log_contains(r"closing because: server DNS lookup failed", 2),
        bouncer.log_contains(r"login failed on all 2 server candidates", 1),
        pytest.raises(
            psycopg.OperationalError, match=r"client_login_timeout \(server down\)"
        ),
    ):
        bouncer.test(dbname="hostlist_all_bad", connect_timeout=10)


def test_load_balance_hosts_reload(bouncer):
    with bouncer.admin_runner.cur() as cur:
        results = cur.execute("show databases").fetchall()
        result = next(r for r in results if r[0] == "load_balance_hosts_update")
        assert "disable" in result

    with bouncer.ini_path.open() as f:
        original = f.read()
    with bouncer.ini_path.open("w") as f:
        f.write(
            re.sub(
                r"^(load_balance_hosts_update.*load_balance_hosts=)disable",
                "\\1round-robin",
                original,
                flags=re.MULTILINE,
            )
        )

    bouncer.admin("reload")

    with bouncer.admin_runner.cur() as cur:
        results = cur.execute("show databases").fetchall()
        result = next(r for r in results if r[0] == "load_balance_hosts_update")
        assert "round-robin" in result
