import asyncio
import re
import socket
import struct
import threading
import time

import psycopg
import pytest
from psycopg.rows import dict_row

from .utils import (
    HAVE_IPV6_LOCALHOST,
    LINUX,
    LONG_PASSWORD,
    PG_MAJOR_VERSION,
    PG_SUPPORTS_SCRAM,
    PKT_BUF_SIZE,
    USE_UNIX_SOCKETS,
    WINDOWS,
    wait_until,
)


def test_login_notify_message_negative(bouncer):
    """
    Negative test for login_notify_message

    Tests that NOTICE is not connection when login_notify_message is not set.
    We are using psql here because psycopg does not seem to pick up notices that happen after
    AuthenticationOk message and before ReadyForQuery.
    """
    config = f"""
    [databases]
    postgres = host={bouncer.pg.host} port={bouncer.pg.port}

    [pgbouncer]
    listen_addr = {bouncer.host}
    admin_users = pgbouncer
    auth_file = {bouncer.auth_path}
    listen_port = {bouncer.port}
    logfile = {bouncer.log_path}
    pool_mode = session
    """

    with bouncer.run_with_config(config):
        ret = bouncer.psql(
            query="SELECT 1;", dbname="postgres", user="puser1", password="foo"
        )
        assert ret.stderr == b""
        assert ret.stdout == b" ?column? \n----------\n        1\n(1 row)\n\n"


def test_login_notify_message(bouncer):
    """
    Positive test for login_notify_message

    Tests that NOTICE is correctly raised on connection when login_notify_message is set.
    We are using psql here because psycopg does not seem to pick up notices that happen after
    AuthenticationOk message and before ReadyForQuery.
    """
    config = f"""
    [databases]
    postgres = host={bouncer.pg.host} port={bouncer.pg.port}

    [pgbouncer]
    listen_addr = {bouncer.host}
    admin_users = pgbouncer
    auth_file = {bouncer.auth_path}
    listen_port = {bouncer.port}
    logfile = {bouncer.log_path}
    pool_mode = session
    login_notify_message = You are now connected to pgbouncer
    """

    with bouncer.run_with_config(config):
        ret = bouncer.psql(
            query="SELECT 1;", dbname="postgres", user="puser1", password="foo"
        )
        assert ret.stderr == b"NOTICE:  You are now connected to pgbouncer\n"
        assert ret.stdout == b" ?column? \n----------\n        1\n(1 row)\n\n"


@pytest.mark.parametrize(
    "dbname,expected_pool_mode",
    [
        ["p6", "statement"],
        ["p3", "session"],
        ["p3x", "transaction"],
    ],
)
def test_parameter_status(bouncer, dbname, expected_pool_mode):
    """
    Test that parameter_status messages `pgbouncer.version`, `pgbouncer.max_prepared_statements`
    and `pgbouncer.pool_mode` are correctly sent to client when connecting to databases. We
    test 3 different scenarios, one for each pool mode.
    """
    conn = bouncer.conn(dbname=dbname, user="postgres")
    assert (
        conn.pgconn.parameter_status(b"pgbouncer.version").decode()
        == f"{bouncer.version()}"
    )
    assert (
        conn.pgconn.parameter_status(b"pgbouncer.max_prepared_statements").decode()
        == "200"
    )
    assert (
        conn.pgconn.parameter_status(b"pgbouncer.pool_mode").decode()
        == expected_pool_mode
    )


@pytest.mark.parametrize(
    "test_auth_type", ["trust"] if WINDOWS else ["trust", "scram-sha-256"]
)
@pytest.mark.skipif("not PG_SUPPORTS_SCRAM")
def test_scram_server(bouncer, test_auth_type):
    """
    Test that query_wait_notify setting plays nicely with scram-sha-256 authentication.

    Please note that this test does not work when using scram-sha-256 test_auth_type on
    windows. This is because windows does not allow socket connections which would allow
    connection to the admin console to reload without a password.
    """
    config = f"""
    [databases]
    p6 = port=6666 host=127.0.0.1 dbname=p6 user=scramuser1 password=foo max_db_connections=0
    postgres = host={bouncer.pg.host} port={bouncer.pg.port}

    [pgbouncer]
    listen_addr = {bouncer.host}
    admin_users = pgbouncer
    auth_type = {test_auth_type}
    auth_file = {bouncer.auth_path}
    listen_port = {bouncer.port}
    logfile = {bouncer.log_path}
    pool_mode = session
    query_wait_notify = 1

    [users]
    puser1 = max_user_connections = 1
    """
    # good password from ini
    with (
        bouncer.run_with_config(config),
        pytest.raises(psycopg.errors.ConnectionTimeout),
    ):
        if test_auth_type == "trust":
            bouncer.test(dbname="p6")
        else:
            bouncer.test(dbname="p6", password="foo", user="scramuser1")


async def test_notify_queue_negative(bouncer):
    """
    Test that wait notification will not occur when query_wait_notify
    is set to longer than the client will be waiting in the queue for.
    """
    config = f"""
    [databases]
    postgres = host={bouncer.pg.host} port={bouncer.pg.port}

    [pgbouncer]
    listen_addr = {bouncer.host}
    admin_users = pgbouncer
    auth_type = trust
    auth_file = {bouncer.auth_path}
    listen_port = {bouncer.port}
    logfile = {bouncer.log_path}
    pool_mode = statement
    query_wait_notify = 8

    [users]
    puser1 = max_user_connections=1
    """
    notices_received = []

    def log_notice(diag):
        notices_received.append(diag.message_primary)

    with bouncer.run_with_config(config):
        sleep_future = bouncer.asql(
            "SELECT pg_sleep(6)", dbname="postgres", user="puser1"
        )
        _, sleep_future = await asyncio.wait([sleep_future], timeout=1)

        conn_2: psycopg.AsyncConnection = await bouncer.aconn(
            dbname="postgres", user="puser1"
        )
        conn_2.add_notice_handler(log_notice)
        curr = await conn_2.execute("select 1;")
        await curr.fetchall()

        assert len(notices_received) == 0

        sleep_future = bouncer.asql(
            "SELECT pg_sleep(6)", dbname="postgres", user="puser1"
        )
        _, sleep_future = await asyncio.wait([sleep_future], timeout=1)

        curr = await conn_2.execute("select 1;")
        await curr.fetchall()
        assert len(notices_received) == 0

        await conn_2.close()


async def test_notify_queue(bouncer):
    """
    Test that client is notified when they are waiting for longer
    than query_wait_notify seconds. Also tests that the notification
    is correctly sent if they are waiting in a second time during the
    same connection.
    """
    config = f"""
    [databases]
    postgres = host={bouncer.pg.host} port={bouncer.pg.port}

    [pgbouncer]
    listen_addr = {bouncer.host}
    admin_users = pgbouncer
    auth_type = trust
    auth_file = {bouncer.auth_path}
    listen_port = {bouncer.port}
    logfile = {bouncer.log_path}
    pool_mode = statement
    query_wait_notify = 2

    [users]
    puser1 = max_user_connections=1
    """
    notices_received = []

    def log_notice(diag):
        notices_received.append(diag.message_primary)

    with bouncer.run_with_config(config):
        sleep_future = bouncer.asql(
            "SELECT pg_sleep(6)", dbname="postgres", user="puser1"
        )
        _, sleep_future = await asyncio.wait([sleep_future], timeout=1)

        conn_2: psycopg.AsyncConnection = await bouncer.aconn(
            dbname="postgres", user="puser1"
        )
        conn_2.add_notice_handler(log_notice)
        curr = await conn_2.execute("select 1;")
        await curr.fetchall()

        assert len(notices_received) == 1
        expected_message = (
            "No server connection available in postgres backend, client being queued"
        )
        assert expected_message == notices_received[0]

        sleep_future = bouncer.asql(
            "SELECT pg_sleep(6)", dbname="postgres", user="puser1"
        )
        _, sleep_future = await asyncio.wait([sleep_future], timeout=1)

        curr = await conn_2.execute("select 1;")
        await curr.fetchall()
        assert len(notices_received) == 2
        assert expected_message == notices_received[1]

        await conn_2.close()


@pytest.mark.skipif("not LINUX", reason="socat proxy only available on linux")
def test_server_check_query_default_negative(pg, bouncer, proxy):
    """
    Test that default server check query correctly spots bad connection.

    Bad connection is created by simulating a network failure by proxying
    postgres behind socat. The socat process is killed right before the
    postgres process is terminated, after this socat is started again.

    The expectation is that the health check query will not show up
    in the postgres log, a new connection with a new pid will be granted
    to the client without any exception being raised.
    """
    config = f"""
    [databases]
    postgres = host={proxy.host} port={proxy.port}

    [pgbouncer]
    listen_addr = {bouncer.host}
    auth_type = trust
    admin_users = pgbouncer
    auth_file = {bouncer.auth_path}
    listen_port = {bouncer.port}
    logfile = {bouncer.log_path}
    auth_dbname = postgres
    pool_mode = transaction
    server_check_delay = 0
    """
    pg.configure(config="log_statement = 'all'")
    pg.reload()

    with bouncer.run_with_config(config):
        with bouncer.cur(dbname="postgres", user="puser1") as cur:
            pid = cur.execute("SELECT pg_backend_pid()").fetchall()[0][0]

        proxy.stop()
        pg.sql(f"SELECT pg_terminate_backend({pid});")
        proxy.start()

        with (
            bouncer.cur(dbname="postgres", user="puser1") as cur,
            pg.log_contains(" LOG:  statement: \n", times=0),
        ):
            new_pid = cur.execute("SELECT pg_backend_pid()").fetchall()[0][0]

    assert new_pid != pid
    pg.configure(config="log_statement = 'none'")


@pytest.mark.skipif("not LINUX", reason="socat proxy only available on linux")
def test_server_check_query_negative(pg, bouncer, proxy):
    """
    Test that a custom server check query correctly spots bad connection.

    Bad connection is created by simulating a network failure by proxying
    postgres behind socat. The socat process is killed right before the
    postgres process is terminated, after this socat is started again.

    The expectation is that the health check query will not show up
    in the postgres log, a new connection with a new pid will be granted
    to the client without any exception being raised.
    """
    config = f"""
    [databases]
    postgres = host={proxy.host} port={proxy.port} pool_size=1

    [pgbouncer]
    listen_addr = {bouncer.host}
    auth_type = trust
    admin_users = pgbouncer
    auth_file = {bouncer.auth_path}
    listen_port = {bouncer.port}
    logfile = {bouncer.log_path}
    auth_dbname = postgres
    pool_mode = transaction
    server_check_query = SELECT 2
    server_check_delay = 0
    """
    pg.configure(config="log_statement = 'all'")
    pg.reload()

    with bouncer.run_with_config(config):
        with bouncer.cur(dbname="postgres", user="puser1") as cur:
            pid = cur.execute("SELECT pg_backend_pid()").fetchall()[0][0]

        proxy.stop()
        pg.sql(f"SELECT pg_terminate_backend({pid});")
        proxy.start()

        with (
            bouncer.cur(dbname="postgres", user="puser1") as cur,
            pg.log_contains(" LOG:  statement: SELECT 2\n", times=0),
        ):
            new_pid = cur.execute("SELECT pg_backend_pid()").fetchall()[0][0]

    assert new_pid != pid
    pg.configure(config="log_statement = 'none'")


def test_server_check_query_default(
    pg,
    bouncer,
):
    """
    Test that a default server check query correctly checks for a bad connection.

    In this case there will be no bad connection.

    The expectation is that the health check query will show up
    in the postgres log once, the previously used postgres process will be
    provided to the user as validated by the pid.
    """
    config = f"""
    [databases]
    postgres = host={pg.host} port={pg.port}

    [pgbouncer]
    listen_addr = {bouncer.host}
    auth_type = trust
    admin_users = pgbouncer
    auth_file = {bouncer.auth_path}
    listen_port = {bouncer.port}
    logfile = {bouncer.log_path}
    auth_dbname = postgres
    pool_mode = transaction
    server_check_delay = 0
    """
    pg.configure(config="log_statement = 'all'")
    pg.reload()

    with bouncer.run_with_config(config):
        with bouncer.cur(dbname="postgres", user="puser1") as cur:
            pid = cur.execute("SELECT pg_backend_pid()").fetchall()[0][0]

        with (
            bouncer.cur(dbname="postgres", user="puser1") as cur,
            pg.log_contains(" LOG:  statement: \n", times=1),
        ):
            new_pid = cur.execute("SELECT pg_backend_pid()").fetchall()[0][0]

    assert new_pid == pid
    pg.configure(config="log_statement = 'none'")


def test_server_check_query(pg, bouncer):
    """
    Test that a custom server check query correctly checks for a bad connection.

    In this case there will be no bad connection.

    The expectation is that the health check query will show up
    in the postgres log once, the previously used postgres process will be
    provided to the user as validated by the pid.
    """
    config = f"""
    [databases]
    postgres = host={bouncer.pg.host} port={bouncer.pg.port} pool_size=1

    [pgbouncer]
    listen_addr = {bouncer.host}
    auth_type = trust
    admin_users = pgbouncer
    auth_file = {bouncer.auth_path}
    listen_port = {bouncer.port}
    logfile = {bouncer.log_path}
    auth_dbname = postgres
    pool_mode = transaction
    server_check_query = SELECT 2
    server_check_delay = 0
    """
    pg.configure(config="log_statement = 'all'")
    pg.reload()

    with bouncer.run_with_config(config):
        with bouncer.cur(dbname="postgres", user="puser1") as cur:
            pid = cur.execute("SELECT pg_backend_pid()").fetchall()[0][0]

        with (
            bouncer.cur(dbname="postgres", user="puser1") as cur,
            pg.log_contains(" LOG:  statement: SELECT 2\n", times=1),
        ):
            new_pid = cur.execute("SELECT pg_backend_pid()").fetchall()[0][0]

    assert new_pid == pid
    pg.configure(config="log_statement = 'none'")


def test_connect_query(bouncer):
    # The p8 database definition in test.ini has some GUC settings
    # in connect_query.  Check that they get set.  (The particular
    # settings don't matter; just use some that are easy to set
    # and read.)

    assert bouncer.sql_value("show enable_seqscan", dbname="p8") == "off"
    assert bouncer.sql_value("show enable_nestloop", dbname="p8") == "off"


def test_fast_close(bouncer):
    with bouncer.cur(dbname="p3") as cur:
        cur.execute("select 1")
        bouncer.admin("set server_fast_close = 1")
        with bouncer.log_contains(r"closing because: database configuration changed"):
            bouncer.admin("reconnect p3")
            time.sleep(1)

            with pytest.raises(
                psycopg.OperationalError,
                match=r"database configuration changed|server closed the connection unexpectedly|Software caused connection abort",
            ):
                cur.execute("select 1")


def test_track_extra_parameters(bouncer):
    # Test that the default hardcoded list of tracked parameters are cached
    # per client.
    bouncer.admin(f"set pool_mode=transaction")

    test_set = {
        "intervalstyle": ["sql_standard", "postgres"],
        "timezone": ["'Europe/Amsterdam'", "'Europe/Rome'"],
        "datestyle": ["PostgreSQL,European", "ISO,US"],
        "application_name": ["client1", "client2"],
    }

    test_expected = {
        "intervalstyle": ["sql_standard", "postgres"],
        "timezone": ["Europe/Amsterdam", "Europe/Rome"],
        "datestyle": ["Postgres, DMY", "ISO, MDY"],
        "application_name": ["client1", "client2"],
    }

    if not WINDOWS:
        test_set["client_encoding"] = ["LATIN1", "LATIN5"]
        test_expected["client_encoding"] = ["LATIN1", "LATIN5"]

    # standard_conforming_strings was removed in server version 19
    if PG_MAJOR_VERSION <= 18:
        test_set["standard_conforming_strings"] = ["ON", "OFF"]
        test_expected["standard_conforming_strings"] = ["on", "off"]

    # default_transaction-read_only was not marked as GUC_REPORT until server version 14
    if PG_MAJOR_VERSION >= 14:
        test_set["default_transaction_read_only"] = ["true", "false"]
        test_expected["default_transaction_read_only"] = ["on", "off"]

    # scram_iterations was not marked as GUC_REPORT until server version 16
    if PG_MAJOR_VERSION >= 16:
        test_set["scram_iterations"] = ["1000", "2000"]
        test_expected["scram_iterations"] = ["1000", "2000"]

    # search_path was not marked as GUC_REPORT until server version 18
    if PG_MAJOR_VERSION >= 18:
        test_set["search_path"] = ["a, b", "c, d"]
        test_expected["search_path"] = ["a, b", "c, d"]

    with bouncer.cur(dbname="p1") as cur1, bouncer.cur(dbname="p1") as cur2:
        for key in test_set:
            stmt1 = "SET " + key + " TO " + test_set[key][0]
            stmt2 = "SET " + key + " TO " + test_set[key][1]
            cur1.execute(stmt1)
            cur2.execute(stmt2)

            stmt = "SHOW " + key
            cur1.execute(stmt)
            cur2.execute(stmt)

            result1 = cur1.fetchone()[0]
            expected1 = test_expected[key][0]
            assert result1 == expected1, (
                f'parameter {key}, expected "{expected1}", got "{result1}"'
            )

            result2 = cur2.fetchone()[0]
            expected2 = test_expected[key][1]
            assert result2 == expected2, (
                f'parameter {key}, expected "{expected2}", got "{result2}"'
            )


async def test_wait_close(bouncer):
    with bouncer.cur(dbname="p3") as cur:
        cur.execute("select 1")
        await bouncer.aadmin("reconnect p3")
        wait_close_task = bouncer.aadmin("wait_close p3")

        # We wait for 1 second to show that wait_close continues unless the
        # connection is closed.
        done, pending = await asyncio.wait([wait_close_task], timeout=1)
        assert done == set()
        assert pending == {wait_close_task}
    await wait_close_task


def test_auto_database(bouncer):
    with bouncer.ini_path.open() as f:
        original = f.read()
    with bouncer.ini_path.open("w") as f:
        # uncomment the auto-database line
        f.write(re.sub(r"^;\*", "*", original, flags=re.MULTILINE))

    bouncer.admin("reload")
    with bouncer.log_contains(r"registered new auto-database"):
        # p7 is not defined in test.ini
        bouncer.test(dbname="p7")


# This test checks database specifications with host lists.  The way
# we test this here is to have a host list containing an IPv4 and an
# IPv6 representation of localhost, and then we check the log that
# both connections were made.  Some CI environments don't have IPv6
# localhost configured.  Therefore, this test is skipped by default
# and needs to be enabled explicitly by setting HAVE_IPV6_LOCALHOST to
# non-empty.
@pytest.mark.skipif("not HAVE_IPV6_LOCALHOST")
async def test_host_list(bouncer):
    with (
        bouncer.log_contains(r"new connection to server \(from 127.0.0.1", times=1),
        bouncer.log_contains(r"new connection to server \(from \[::1\]", times=1),
    ):
        await bouncer.asleep(1, dbname="hostlist1", times=2)


# This is the same test as above, except it doesn't use any IPv6
# addresses.  So we can't actually tell apart that two separate
# connections are made.  But the test is useful to get some test
# coverage (valgrind etc.) of the host list code on systems without
# IPv6 enabled.
async def test_host_list_dummy(bouncer):
    with bouncer.log_contains(r"new connection to server \(from 127.0.0.1", times=2):
        await bouncer.asleep(1, dbname="hostlist2", times=2)


def _send_startup_message(bouncer, parameters):
    payload = struct.pack("!I", 0x30000) + parameters

    with socket.create_connection((bouncer.host, bouncer.port)) as sock:
        sock.sendall(struct.pack("!I", len(payload) + 4) + payload)
        with sock.makefile("rb") as stream:
            message_type = stream.read(1)
            message_length = struct.unpack("!I", stream.read(4))[0]
            return message_type, stream.read(message_length - 4)


def _startup_packet(user, database):
    parameters = b"\0".join((b"user", user, b"database", database, b"", b""))
    payload = struct.pack("!I", 0x30000) + parameters
    return struct.pack("!I", len(payload) + 4) + payload


def _read_message(stream):
    message_type = stream.read(1)
    message_length = struct.unpack("!I", stream.read(4))[0]
    return message_type, stream.read(message_length - 4)


@pytest.mark.parametrize("database", [b"p0", b"nonexistent_db"])
def test_second_startup_message_rejected(bouncer, database):
    # An unknown database doesn't get a pool, which used to let a second
    # StartupMessage through and switch identity mid-authentication.
    bouncer.admin("set auth_type = md5")

    with socket.create_connection((bouncer.host, bouncer.port)) as sock:
        sock.sendall(_startup_packet(b"puser1", database))
        with sock.makefile("rb") as stream:
            message_type, _ = _read_message(stream)
            assert message_type == b"R"

            with bouncer.log_contains("client re-sent startup pkt"):
                sock.sendall(_startup_packet(b"pgbouncer", b"pgbouncer"))
                message_type, message = _read_message(stream)
            assert message_type == b"E"
            assert b"client re-sent startup pkt" in message


def test_copy_data_outside_copy_after_query_completes(bouncer):
    # CopyData outside of COPY is forwarded to the server without being
    # tracked as an outstanding request. In transaction pooling the
    # ReadyForQuery for the query before it used to release the server while
    # the client was still in the middle of sending that CopyData; the rest of
    # it then went to whichever connection reused the server's PgSocket, even
    # one of another pool. Both connections have to be closed instead.
    query = b"Q" + struct.pack("!I", 4 + len(b"select 1\0")) + b"select 1\0"
    copy_data_header = b"d" + struct.pack("!I", 4 + 64 * 1024 * 1024)

    with socket.create_connection((bouncer.host, bouncer.port)) as sock:
        sock.settimeout(5)
        sock.sendall(_startup_packet(b"bouncer", b"p3x"))
        with sock.makefile("rb") as stream:
            while _read_message(stream)[0] != b"Z":
                pass

            with bouncer.log_contains(
                "closing because: unexpected data from client after query completed",
                times=2,
            ):
                sock.sendall(query + copy_data_header)
                while _read_message(stream)[0] != b"Z":
                    pass
                message_type, message = _read_message(stream)
                assert message_type == b"E"
                assert b"unexpected data from client after query completed" in message
                assert stream.read(1) == b""

    # The server that got the start of the CopyData was closed, so this opens
    # a new one instead of waiting for the rest of that packet.
    bouncer.sql("select 1", dbname="p3x")


def test_protocol_extension_negotiation(bouncer):
    protocol_version = 0x30000
    extension = b"_pq_.test_protocol_negotiation"
    parameters = (
        b"\0".join(
            (
                b"user",
                b"puser1",
                b"database",
                b"p0",
                extension,
                b"",
                b"",
            )
        )
        + b"\0"
    )
    message_type, message = _send_startup_message(bouncer, parameters)

    assert message_type == b"v"
    negotiated_version, extension_count = struct.unpack("!II", message[:8])
    assert negotiated_version == protocol_version
    assert extension_count == 1
    assert message[8:] == extension + b"\0"

    parameters = (
        b"\0".join(
            (
                b"user",
                b"puser1",
                extension,
                b"",
                b"unsupported",
                b"value",
                b"",
            )
        )
        + b"\0"
    )
    message_type, message = _send_startup_message(bouncer, parameters)

    assert message_type == b"E"
    assert b"unsupported startup parameter: unsupported\0" in message


def test_options_startup_param(bouncer):
    assert (
        bouncer.sql_value("SHOW datestyle", options="  -c    datestyle=German,\\ YMD")
        == "German, YMD"
    )

    assert (
        bouncer.sql_value(
            "SHOW datestyle",
            options="-c timezone=Europe/Lisbon  -c    datestyle=German,\\ YMD",
        )
        == "German, YMD"
    )

    assert (
        bouncer.sql_value(
            "SHOW timezone",
            options="-c timezone=Europe/Lisbon  -c    datestyle=German,\\ YMD",
        )
        == "Europe/Lisbon"
    )

    assert (
        bouncer.sql_value(
            "SHOW timezone",
            options="-ctimezone=Europe/Lisbon  -cdatestyle=German,\\ YMD",
        )
        == "Europe/Lisbon"
    )

    assert (
        bouncer.sql_value(
            "SHOW timezone",
            options="--timezone=Europe/Lisbon  --datestyle=German,\\ YMD",
        )
        == "Europe/Lisbon"
    )

    assert (
        bouncer.sql_value(
            "SHOW timezone",
            options="-c t\\imezone=\\E\\u\\r\\o\\pe/Lisbon  -c    dat\\estyle\\=\\Ge\\rman,\\ YMD",
        )
        == "Europe/Lisbon"
    )

    # extra_float_digits is in ignore_startup_parameters so setting it has no
    # effect, and the default of 1 will still be used.
    assert (
        bouncer.sql_value("SHOW extra_float_digits", options="-c extra_float_digits=2")
        == "1"
    )

    with pytest.raises(
        psycopg.OperationalError,
        match="unsupported options startup parameter: only '-c config=val' and '--config=val' are allowed",
    ):
        bouncer.test(options="-d")

    with pytest.raises(
        psycopg.OperationalError,
        match="unsupported options startup parameter: only '-c config=val' and '--config=val' are allowed",
    ):
        bouncer.test(options="-c timezone")

    with pytest.raises(
        psycopg.OperationalError,
        match="unsupported startup parameter in options: enable_seqscan",
    ):
        bouncer.test(options="-c enable_seqscan=false")

    # An option with an empty parameter name should be rejected.
    with pytest.raises(
        psycopg.OperationalError,
        match="unsupported startup parameter in options:",
    ):
        bouncer.test(options="-c=")

    bouncer.admin("set ignore_startup_parameters = options")
    # Unsupported values should be ignored, so it shouldn't error but it should
    # have its default value instead.
    assert (
        bouncer.sql_value(
            "SHOW enable_seqscan",
            options="-c enable_seqscan=false",
        )
        == "on"
    )

    # Even though we have options in ignore_startup_parameters, we still parse
    # and configure any values in it that we support
    assert (
        bouncer.sql_value(
            "SHOW timezone",
            options="-ctimezone=Europe/Lisbon  -cdatestyle=German,\\ YMD",
        )
        == "Europe/Lisbon"
    )

    # The empty-parameter-name case must also not hang when "options" is in
    # ignore_startup_parameters; here it is simply ignored rather than rejected.
    bouncer.test(options="-c=")


def test_ignore_tracked_startup_parameter(bouncer):
    """A parameter listed in ignore_startup_parameters is ignored, even if it's
    one that PgBouncer tracks by default."""
    default = bouncer.sql_value("SHOW search_path")
    assert bouncer.sql_value("SHOW search_path", options="-c search_path=foo") == "foo"

    bouncer.admin("set ignore_startup_parameters = search_path")
    assert (
        bouncer.sql_value("SHOW search_path", options="-c search_path=foo") == default
    )


def test_startup_message_larger_than_pktbuf(bouncer):
    long_string = "1" * PKT_BUF_SIZE
    bouncer.test(options=f"-c extra_float_digits={long_string}")


def test_empty_application_name(bouncer):
    with bouncer.cur(dbname="p1", application_name="") as cur:
        assert cur.execute("SHOW application_name").fetchone()[0] == ""
        cur.execute("SET application_name = test")
        assert cur.execute("SHOW application_name").fetchone()[0] == "test"

    with bouncer.cur(dbname="p1", application_name="") as cur:
        assert cur.execute("SHOW application_name").fetchone()[0] == ""
        cur.execute("SET application_name = test")
        assert cur.execute("SHOW application_name").fetchone()[0] == "test"


def test_equivalent_startup_param(bouncer):
    bouncer.admin("set verbose=2")

    canonical_expected_times = 1 if PG_MAJOR_VERSION >= 14 else 0
    with (
        bouncer.cur(options="-c DateStyle=ISO") as cur,
        bouncer.log_contains("varcache_apply: .*SET DateStyle='ISO'", times=1),
        bouncer.log_contains(
            "varcache_set_canonical: setting DateStyle to its canonical version ISO -> ISO, MDY",
            times=canonical_expected_times,
        ),
    ):
        cur.execute("SELECT 1")
        cur.execute("SELECT 1")


@pytest.mark.skipif(
    "PG_MAJOR_VERSION < 14",
    reason="default_transaction_read_only was not marked as GUC_REPORT before PG14",
)
def test_default_transaction_read_only(bouncer):
    """
    Test that "SET default_transaction_read_only = true" in one client connection
    doesn't poison the pool with a read-only connection.
    """
    bouncer.admin(f"set pool_mode=transaction")

    with bouncer.cur() as rocur:
        rocur.execute("SET default_transaction_read_only = true")
        assert rocur.execute("SHOW transaction_read_only").fetchone()[0] == "on"

    with bouncer.cur() as rwcur:
        assert rwcur.execute("SHOW transaction_read_only").fetchone()[0] == "off"


async def test_search_path_case_sensitive(bouncer):
    bouncer.write_ini("track_extra_parameters = search_path\ndefault_pool_size = 1")
    await bouncer.restart()
    bouncer.admin("set pool_mode=transaction")

    with (
        bouncer.cur(dbname="p1", options='-c search_path="Foo"') as cur1,
        bouncer.cur(dbname="p1", options='-c search_path="foo"') as cur2,
    ):
        pid1 = cur1.execute("SELECT pg_backend_pid()").fetchone()[0]
        pid2 = cur2.execute("SELECT pg_backend_pid()").fetchone()[0]
        assert pid1 == pid2

        for _ in range(2):
            sp1 = cur1.execute("SHOW search_path").fetchone()[0]
            sp2 = cur2.execute("SHOW search_path").fetchone()[0]
            assert sp1 != sp2
            assert "Foo" in sp1
            assert "foo" in sp2


@pytest.mark.skipif("WINDOWS", reason="Windows doesn't support sending SIGTERM")
async def test_repeated_sigterm(bouncer):
    with bouncer.cur() as cur:
        cur.execute("SELECT 1")
        bouncer.sigterm()

        # Single sigterm should wait for clients
        await asyncio.sleep(1)
        cur.execute("SELECT 1")
        assert bouncer.running()

        # Second sigterm should cause fast exit
        bouncer.sigterm()
        await bouncer.wait_for_exit()
        with pytest.raises(
            psycopg.OperationalError,
            match="database removed|server closed the connection unexpectedly",
        ):
            cur.execute("SELECT 1")
        assert not bouncer.running()


@pytest.mark.skipif("WINDOWS", reason="Windows doesn't support sending SIGINT")
async def test_repeated_sigint(bouncer):
    bouncer.admin(f"set pool_mode=session")
    with bouncer.cur() as cur:
        cur.execute("SELECT 1")
        bouncer.sigint()

        # Single sigint should wait for servers to be released
        await asyncio.sleep(1)
        cur.execute("SELECT 1")
        assert bouncer.running()

        # But new clients should be rejected, because we stopped listening for
        # new connections.
        with pytest.raises(psycopg.OperationalError, match="Connection refused"):
            bouncer.test()

        # Second sigint should cause fast exit
        bouncer.sigint()
        await bouncer.wait_for_exit()
        with pytest.raises(
            psycopg.OperationalError,
            match="database removed|server closed the connection unexpectedly",
        ):
            cur.execute("SELECT 1")
        assert not bouncer.running()


def test_newly_paused_client_during_wait_for_servers_shutdown(bouncer):
    bouncer.admin(f"set pool_mode=transaction")
    with bouncer.transaction() as cur1, bouncer.cur() as cur2:
        cur1.execute("SELECT 1")
        bouncer.admin("SHUTDOWN WAIT_FOR_SERVERS")
        # Still in the same transaction, so this should work
        cur1.execute("SELECT 1")
        # New transaction so this should fail
        with (
            bouncer.log_contains(r"closing because: server shutting down"),
            pytest.raises(psycopg.OperationalError),
        ):
            cur2.execute("SELECT 1")


async def test_already_paused_client_during_wait_for_servers_shutdown(bouncer):
    bouncer.admin(f"set pool_mode=transaction")
    bouncer.admin(f"set default_pool_size=1")
    bouncer.default_db = "p1"
    with bouncer.transaction() as cur1:
        conn2 = await bouncer.aconn()
        cur2 = conn2.cursor()

        cur1.execute("SELECT 1")
        # start the request before the shutdown
        task = asyncio.ensure_future(cur2.execute("SELECT 1"))
        # We wait so that the client goes to CL_WAITING state
        done, pending = await asyncio.wait([task], timeout=3)
        assert done == set()
        assert pending == {task}

        # Unlike a client that's idle at shutdown, a client that's already
        # waiting for a server is closed as a direct consequence of the
        # SHUTDOWN command itself. So the log_contains needs to wrap the
        # SHUTDOWN, not just the await of the failing task. Otherwise the
        # "server shutting down" line can be written before log_contains seeks
        # to the end of the log, causing it to be missed.
        with bouncer.log_contains(r"closing because: server shutting down"):
            bouncer.admin("SHUTDOWN WAIT_FOR_SERVERS")
            # Still in the same transaction, so this should work
            cur1.execute("SELECT 1")
            # New transaction so this should fail
            with pytest.raises(psycopg.OperationalError):
                await task


@pytest.mark.skipif(
    "not USE_UNIX_SOCKETS", reason="This test does not apply to non unix sockets"
)
def test_shutdown_wait_for_servers(bouncer):
    """
    Test that after issuing `SHUTDOWN WAIT_FOR_SERVERS` pgbouncer
    is no longer accessible via 127.0.0.1 but is still accessible
    on UNIX socket until the last client leaves the pgbouncer instance.
    """

    socket_directory = bouncer.config_dir if LINUX else "/tmp"
    with bouncer.cur() as cur, bouncer.admin_runner.cur():

        def run_blocked_query():
            cur.execute("SELECT pg_sleep(5)")
            cur.fetchone()

        thread = threading.Thread(target=run_blocked_query)
        thread.start()

        # Wait until the blocked query is actually running on a server before
        # shutting down. Otherwise SHUTDOWN WAIT_FOR_SERVERS can race ahead of
        # the query reaching the server, find only an idle server connection
        # (released immediately in pause mode) and exit right away, tearing
        # down the admin socket before the assertions below can run.
        for _ in wait_until("blocked query did not reach a server"):
            servers = bouncer.admin("SHOW SERVERS", row_factory=dict_row)
            if any(server["state"] == "active" for server in servers):
                break

        bouncer.admin("SHUTDOWN WAIT_FOR_SERVERS")

        time.sleep(2)

        with pytest.raises(psycopg.errors.OperationalError):
            bouncer.test(host=bouncer.config_dir)

        bouncer.admin("SHOW VERSION", host=socket_directory)

        with pytest.raises(psycopg.errors.OperationalError):
            bouncer.test(host="127.0.0.1")

        thread.join(timeout=10)

    # Wait for janitor to close unix socket
    time.sleep(2)

    with pytest.raises(psycopg.errors.OperationalError):
        bouncer.test(host=socket_directory)


@pytest.mark.skipif(
    "not USE_UNIX_SOCKETS", reason="This test does not apply to non unix sockets"
)
def test_shutdown_wait_for_clients(bouncer):
    """
    Test that after issuing `SHUTDOWN WAIT_FOR_CLIENTS` pgbouncer
    is no longer accessible via 127.0.0.1 but is still accessible
    on UNIX socket until the last client leaves the pgbouncer instance.
    """
    socket_directory = bouncer.config_dir if LINUX else "/tmp"
    with bouncer.cur() as cur, bouncer.admin_runner.cur():
        cur.execute(";")
        bouncer.admin("SHUTDOWN WAIT_FOR_CLIENTS")

        time.sleep(2)

        with pytest.raises(psycopg.errors.OperationalError):
            bouncer.test(host=bouncer.config_dir)

        bouncer.admin("SHOW VERSION", host=socket_directory)

        with pytest.raises(psycopg.errors.OperationalError):
            bouncer.test(host="127.0.0.1")

    # Wait for janitor to close unix socket
    time.sleep(2)

    with pytest.raises(psycopg.errors.OperationalError):
        bouncer.test(host=socket_directory)


def test_resume_during_shutdown(bouncer):
    with bouncer.cur() as cur, bouncer.admin_runner.cur() as admin_cur:
        cur.execute("SELECT 1")
        bouncer.admin("SHUTDOWN WAIT_FOR_CLIENTS")

        with pytest.raises(
            psycopg.errors.ProtocolViolation, match="pooler is shutting down"
        ):
            admin_cur.execute("RESUME")


def test_sigusr2_during_shutdown(bouncer):
    with bouncer.cur() as cur:
        cur.execute("SELECT 1")
        bouncer.admin("SHUTDOWN WAIT_FOR_CLIENTS")

        if not WINDOWS:
            with bouncer.log_contains(r"got SIGUSR2 while shutting down, ignoring"):
                bouncer.sigusr2()
                time.sleep(1)


def test_issue_1104(bouncer):
    # regression test for GitHub issue #1104 [PgCredentials objects are freed incorrectly]

    for i in range(1, 15):
        config = """
            [databases]
        """

        for j in range(1, 10 * i):
            config += f"""
                testdb_{i}_{j} = host={bouncer.pg.host} port={bouncer.pg.port} user=dummy_user_{i}_{j}
            """

        config += f"""
            [pgbouncer]
            listen_addr = {bouncer.host}
            listen_port = {bouncer.port}

            auth_type = trust
            auth_file = {bouncer.auth_path}

            admin_users = pgbouncer

            logfile = {bouncer.log_path}
        """

        with bouncer.run_with_config(config):
            bouncer.admin("RELOAD")


async def test_server_login_large_packets(bouncer):
    """Test that server login works when packets exceed the small pkt_buf.

    This tests the fix for handling large packets during server login phase
    (handle_server_startup). By shrinking pkt_buf to a tiny value, normal
    server login packets like ParameterStatus exceed the buffer and trigger
    dynamic packet buffering.

    pkt_buf is CF_NO_RELOAD, so it can only be changed by restarting pgbouncer
    rather than with a RELOAD.
    """
    bouncer.write_ini("pkt_buf = 75")
    await bouncer.restart()

    # Simply connecting exercises the server login path: the server sends
    # ParameterStatus, BackendKeyData, ReadyForQuery etc.
    bouncer.test()


async def test_unreported_param_startup(bouncer):
    """Startup parameters tracked via track_extra_parameters are applied and
    isolated per client.

    When track_extra_parameters includes a parameter that PostgreSQL does not report
    via ParameterStatus (such as enable_seqscan), PgBouncer stores client->vars
    from the startup options, but server->vars remains NULL. Consequently,
    apply_var() must apply the variable when sval is NULL and reset it when a
    client without the variable connects. Clients that are active concurrently
    must each keep their own value and never inherit another client value.
    """
    bouncer.write_ini("track_extra_parameters = enable_seqscan\ndefault_pool_size = 1")
    await bouncer.restart()
    bouncer.admin("set pool_mode=transaction")
    bouncer.admin("set verbose=2")

    # Client 1 sets enable_seqscan=off in startup options.
    # It should emit SET enable_seqscan='off' only once across multiple transactions.
    with (
        bouncer.log_contains(r"varcache_apply: .*SET enable_seqscan='off'", times=1),
        bouncer.cur(dbname="p1", options="-c enable_seqscan=off") as cur1,
    ):
        assert cur1.execute("SHOW enable_seqscan").fetchone()[0] == "off"
        assert cur1.execute("SHOW enable_seqscan").fetchone()[0] == "off"

    # Client 2 connects without startup options to the same pool (default_pool_size=1).
    # The server connection should have enable_seqscan reset to DEFAULT ('on').
    with (
        bouncer.log_contains(r"varcache_apply: .*RESET enable_seqscan;", times=1),
        bouncer.cur(dbname="p1") as cur2,
    ):
        assert cur2.execute("SHOW enable_seqscan").fetchone()[0] == "on"
        assert cur2.execute("SHOW enable_seqscan").fetchone()[0] == "on"

    # Client 1 connects again and should still have 'off' applied.
    with (
        bouncer.log_contains(r"varcache_apply: .*SET enable_seqscan='off'", times=1),
        bouncer.cur(dbname="p1", options="-c enable_seqscan=off") as cur1,
    ):
        assert cur1.execute("SHOW enable_seqscan").fetchone()[0] == "off"

    # Verify that clients which are active concurrently each keep their own
    # value, rather than inheriting another client value through the shared
    # server connection. Each statement is its own transaction (autocommit), so
    # the single pooled server is switched between the clients.
    with (
        bouncer.cur(dbname="p1", options="-c enable_seqscan=off") as cur_x,
        bouncer.cur(dbname="p1", options="-c enable_seqscan=on") as cur_z,
        bouncer.cur(dbname="p1") as cur_y,
    ):
        assert cur_x.execute("SHOW enable_seqscan").fetchone()[0] == "off"
        assert cur_z.execute("SHOW enable_seqscan").fetchone()[0] == "on"
        # cur_x must still see its own value after cur_z used the connection.
        assert cur_x.execute("SHOW enable_seqscan").fetchone()[0] == "off"
        # A client that passes no value gets the server default.
        assert cur_y.execute("SHOW enable_seqscan").fetchone()[0] == "on"
        # cur_z must still see its own value, undisturbed by the other clients.
        assert cur_z.execute("SHOW enable_seqscan").fetchone()[0] == "on"


async def test_session_authorization_tracked(bouncer):
    """Test that SET SESSION AUTHORIZATION does not leak to other clients.

    session_authorization is in the static list of tracked parameters. A
    superuser client that changes it in transaction mode should get it
    re-applied on every transaction, and other clients sharing the same server
    connection should get it reset to the login user.
    """
    bouncer.write_ini("default_pool_size = 1")
    await bouncer.restart()
    bouncer.admin("set pool_mode=transaction")
    bouncer.admin("set verbose=2")

    conn_args = {
        "dbname": "user_passthrough",
        "user": "pswcheck",
        "password": "pgbouncer-check",
    }

    with bouncer.cur(**conn_args) as cur1, bouncer.cur(**conn_args) as cur2:
        assert cur1.execute("SHOW session_authorization").fetchone()[0] == "pswcheck"
        assert cur2.execute("SHOW session_authorization").fetchone()[0] == "pswcheck"

        cur1.execute("SET SESSION AUTHORIZATION someuser")
        assert cur1.execute("SHOW session_authorization").fetchone()[0] == "someuser"

        # cur2 shares the single server connection, so PgBouncer has to switch
        # session_authorization back and forth between the two clients.
        with bouncer.log_contains(
            r"varcache_apply: .*SET session_authorization='pswcheck'", times=1
        ):
            assert (
                cur2.execute("SHOW session_authorization").fetchone()[0] == "pswcheck"
            )
        with bouncer.log_contains(
            r"varcache_apply: .*SET session_authorization='someuser'", times=1
        ):
            assert (
                cur1.execute("SHOW session_authorization").fetchone()[0] == "someuser"
            )

        cur1.execute("RESET SESSION AUTHORIZATION")
        assert cur1.execute("SHOW session_authorization").fetchone()[0] == "pswcheck"
        assert cur2.execute("SHOW session_authorization").fetchone()[0] == "pswcheck"


@pytest.mark.skipif(
    "PG_MAJOR_VERSION < 18",
    reason="search_path was not marked as GUC_REPORT before PG18",
)
async def test_empty_search_path_replayed(bouncer):
    """
    An empty search_path, as set by pg_dump with
    set_config('search_path', '', false), must be replayed correctly and not
    as the invalid SET search_path=; (issue #1663).
    """
    bouncer.write_ini("default_pool_size = 1")
    await bouncer.restart()
    bouncer.admin("set pool_mode=transaction")

    with bouncer.cur(dbname="p1") as cur1, bouncer.cur(dbname="p1") as cur2:
        cur1.execute("SELECT pg_catalog.set_config('search_path', '', false)")
        assert cur1.execute("SELECT current_schemas(false)").fetchone()[0] == []

        # cur2 shares the single server connection, so PgBouncer has to reset
        # search_path for it and then re-apply the empty value for cur1.
        assert cur2.execute("SELECT current_schemas(false)").fetchone()[0] != []
        assert cur1.execute("SELECT current_schemas(false)").fetchone()[0] == []


# PostgreSQL only checks the syntax of each search_path element, which allows
# semicolons and comments inside an unquoted element. So this is a valid
# search_path, that runs a CREATE TABLE if it's replayed without quoting.
SEARCH_PATH_INJECTION = "x;create/**/table/**/public.search_path_injected();--"


def assert_search_path_not_executed(pg):
    assert (
        pg.sql_value("SELECT to_regclass('public.search_path_injected')", dbname="p1")
        is None
    )


@pytest.mark.parametrize(
    "value",
    [SEARCH_PATH_INJECTION, '""', '"Foo"', "it's", "a" * 200],
    ids=["injection", "empty-quoted", "mixed-case", "single-quote", "long-identifier"],
)
async def test_startup_search_path_replayed_verbatim(bouncer, pg, value):
    """
    A search_path startup parameter is not checked by PostgreSQL before
    PgBouncer replays it, so the replay must pass it on exactly as given.
    """
    bouncer.write_ini("default_pool_size = 1")
    await bouncer.restart()
    bouncer.admin("set pool_mode=transaction")

    # cur2 shares the single server connection, so every query on cur1 is
    # preceded by a replay of cur1's search_path.
    with (
        bouncer.cur(dbname="p1", options=f"-c search_path={value}") as cur1,
        bouncer.cur(dbname="p1") as cur2,
    ):
        for _ in range(2):
            assert cur1.execute("SHOW search_path").fetchone()[0] == value
            assert cur2.execute("SHOW search_path").fetchone()[0] != value

    assert_search_path_not_executed(pg)


@pytest.mark.skipif(
    "PG_MAJOR_VERSION < 18",
    reason="search_path was not marked as GUC_REPORT before PG18",
)
@pytest.mark.parametrize(
    "value",
    [SEARCH_PATH_INJECTION, '""', '"Foo", foo', "it's", "a\\b", "a" * 200],
    ids=[
        "injection",
        "empty-quoted",
        "list",
        "single-quote",
        "backslash",
        "long-identifier",
    ],
)
async def test_set_config_search_path_replayed_verbatim(bouncer, pg, value):
    """
    A search_path set with set_config() must end up on the server exactly as
    the client set it when PgBouncer replays it on another connection.
    """
    bouncer.write_ini("default_pool_size = 1")
    await bouncer.restart()
    bouncer.admin("set pool_mode=transaction")

    with bouncer.cur(dbname="p1") as cur1, bouncer.cur(dbname="p1") as cur2:
        cur1.execute("SELECT pg_catalog.set_config('search_path', %s, false)", (value,))
        for _ in range(2):
            assert cur2.execute("SHOW search_path").fetchone()[0] != value
            assert cur1.execute("SHOW search_path").fetchone()[0] == value

    assert_search_path_not_executed(pg)


async def test_long_parameter_value_replayed(bouncer):
    """
    A long value must still be replayed, instead of silently leaving the
    previous client's value in place on the server connection.
    """
    bouncer.write_ini("default_pool_size = 1")
    await bouncer.restart()
    bouncer.admin("set pool_mode=transaction")

    value = "a" * 200
    with (
        bouncer.cur(dbname="p1", application_name=value) as cur1,
        bouncer.cur(dbname="p1", application_name="other") as cur2,
    ):
        for _ in range(2):
            assert cur2.execute("SHOW application_name").fetchone()[0] == "other"
            # The server truncates application_name to NAMEDATALEN - 1
            assert cur1.execute("SHOW application_name").fetchone()[0] == value[:63]
