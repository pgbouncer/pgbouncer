import asyncio
import time

import psycopg
import pytest

from .utils import WINDOWS


async def test_pause_resume(bouncer):
    task = bouncer.asleep(0.1, times=50, sequentially=True, connect_timeout=30)

    for _ in range(5):
        await bouncer.aadmin("pause")
        await asyncio.sleep(1)
        await bouncer.aadmin("resume")
        await asyncio.sleep(1)

    await task


async def test_pause_after_wait_close(bouncer):
    async with bouncer.admin_runner.acur() as admin:
        with bouncer.cur(dbname="p3x") as client:
            client.execute("BEGIN")
            pause_task = asyncio.ensure_future(admin.execute("PAUSE"))
            done, pending = await asyncio.wait([pause_task], timeout=1)
            assert done == set()
            assert pending == {pause_task}
            client.execute("COMMIT")
            await pause_task
            assert admin.statusmessage == "PAUSE"

            for command in ["RELOAD", "WAIT_CLOSE", "RESUME"]:
                await admin.execute(command)
                assert admin.statusmessage == command

            # The completed WAIT_CLOSE must not finish this PAUSE while the
            # client is still in a transaction.
            client.execute("BEGIN")
            pause_task = asyncio.ensure_future(admin.execute("PAUSE"))
            done, pending = await asyncio.wait([pause_task], timeout=1)
            assert done == set(), admin.statusmessage
            assert pending == {pause_task}
            client.execute("COMMIT")
            await pause_task
            assert admin.statusmessage == "PAUSE"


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
