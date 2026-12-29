import asyncio
import re
import time

import psycopg
import pytest
from psycopg.rows import dict_row

from .utils import WINDOWS


async def test_pause_resume(bouncer):
    task = bouncer.asleep(0.1, times=50, sequentially=True, connect_timeout=30)

    for _ in range(5):
        await bouncer.aadmin("pause")
        await asyncio.sleep(1)
        await bouncer.aadmin("resume")
        await asyncio.sleep(1)

    await task


def test_enable_disable(bouncer):
    bouncer.test()
    bouncer.admin("disable p0")

    with pytest.raises(
        psycopg.OperationalError,
        match=r'database "p0" is disabled',
    ):
        bouncer.test()
    bouncer.admin("enable p0")
    bouncer.test()


async def test_database_restart(pg, bouncer):
    bouncer.admin("set server_login_retry=1")
    bouncer.test()
    pg.restart()
    bouncer.test()

    tasks = []
    for i in range(1, 6):
        tasks.append(bouncer.asleep(i, dbname="p0"))
        tasks.append(bouncer.asleep(i, dbname="p1"))

    await asyncio.sleep(0.5)
    if WINDOWS:
        # The SelectorEventLoop does not support async subprocesses, so we fall
        # back to regular subprocesses here.
        pg.restart()
    else:
        await pg.arestart()
    for task in tasks:
        try:
            await task
        except psycopg.OperationalError:
            pass
    bouncer.test(dbname="p0")
    bouncer.test(dbname="p1")


def test_database_change(bouncer):
    bouncer.admin("set server_lifetime=2")
    bouncer.default_db = "p1"
    assert bouncer.sql_value("select current_database()") == "p1"

    with bouncer.ini_path.open() as f:
        original = f.read()
    with bouncer.ini_path.open("w") as f:
        f.write(original.replace("dbname=p1", "dbname=p0"))
    bouncer.admin("reload")
    time.sleep(3)

    assert bouncer.sql_value("select current_database()") == "p0"


def test_reconnect(bouncer):
    pid1 = bouncer.sql_value("select pg_backend_pid()")

    bouncer.admin("reconnect")
    time.sleep(1)

    pid2 = bouncer.sql_value("select pg_backend_pid()")
    assert pid1 != pid2


@pytest.fixture
def auto_database_bouncer(bouncer):
    """A bouncer with an auto-database entry. p7 is not in [databases]."""
    config = bouncer.ini_path.read_text()
    bouncer.ini_path.write_text(re.sub(r"^;\*", "*", config, flags=re.MULTILINE))
    bouncer.admin("reload")
    bouncer.admin("set pool_mode = session")
    return bouncer


def paused_databases(bouncer):
    databases = bouncer.admin("SHOW DATABASES", row_factory=dict_row)
    return [db["name"] for db in databases if db["paused"]]


def test_pause_idle_auto_database(auto_database_bouncer):
    bouncer = auto_database_bouncer
    bouncer.admin("PAUSE p7")

    # The next maintenance run (every 1/3 s) sees the database without
    # connections.
    time.sleep(1)
    assert paused_databases(bouncer) == ["p7"]

    bouncer.admin("RESUME p7")
    assert paused_databases(bouncer) == []
    bouncer.test(dbname="p7")


def test_kill_all_idle_auto_database(auto_database_bouncer):
    bouncer = auto_database_bouncer
    bouncer.admin("set server_idle_timeout = 1")
    bouncer.test(dbname="p7")

    # Wait until the server is closed and the database is idle. Its pool stays.
    time.sleep(3)
    bouncer.admin("KILL")
    assert "p7" in paused_databases(bouncer)


async def test_pause_auto_database_server_closed_by_timeout(auto_database_bouncer):
    bouncer = auto_database_bouncer
    bouncer.admin("set idle_transaction_timeout = 2")

    conn = bouncer.conn(dbname="p7")
    conn.execute("BEGIN")
    # The PAUSE waits for the transaction, which the maintenance run ends.
    await asyncio.wait_for(bouncer.aadmin("PAUSE p7"), 10)

    assert paused_databases(bouncer) == ["p7"]
    conn.close()
