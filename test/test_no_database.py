import re
import socket
import struct
import time

import psycopg
import pytest


def test_no_database(bouncer):
    with (
        bouncer.log_contains(r"closing because: no such database: nosuchdb"),
        pytest.raises(psycopg.OperationalError, match="no such database: nosuchdb"),
    ):
        bouncer.test(dbname="nosuchdb")


def test_no_database_authfail(bouncer):
    bouncer.admin(f"set auth_type='md5'")
    with (
        bouncer.log_contains(r"closing because: password authentication failed"),
        pytest.raises(psycopg.OperationalError, match="password authentication failed"),
    ):
        bouncer.test(dbname="nosuchdb", password="wrong")


def test_no_database_auth_user(bouncer):
    bouncer.admin(f"set auth_user='pswcheck'")
    bouncer.admin(f"set auth_type='md5'")
    with (
        bouncer.log_contains(r"closing because: password authentication failed"),
        pytest.raises(psycopg.OperationalError, match="password authentication failed"),
    ):
        bouncer.test(dbname="nosuchdb", user="someuser", password="wrong")


def test_no_database_pg(bouncer):
    with (
        bouncer.log_contains(
            r'server login failed: FATAL database "non_existing_pg_db" does not exist'
        ),
        bouncer.log_contains(
            r'closing because: database "non_existing_pg_db" does not exist'
        ),
        pytest.raises(
            psycopg.OperationalError,
            match='database "non_existing_pg_db" does not exist',
        ),
    ):
        bouncer.test(dbname="non_existing_pg_db")


def test_no_database_auto_database(bouncer):
    with bouncer.ini_path.open() as f:
        original = f.read()
    with bouncer.ini_path.open("w") as f:
        # uncomment the auto-database line
        f.write(re.sub(r"^;\*", "*", original, flags=re.MULTILINE))

    bouncer.admin("reload")

    with (
        bouncer.log_contains(
            r'server login failed: FATAL database "nosuchdb" does not exist'
        ),
        bouncer.log_contains(r'closing because: database "nosuchdb" does not exist'),
        pytest.raises(
            psycopg.OperationalError, match='database "nosuchdb" does not exist'
        ),
    ):
        bouncer.test(dbname="nosuchdb")


def test_no_database_auto_database_auth_user(bouncer):
    with bouncer.ini_path.open() as f:
        original = f.read()
    with bouncer.ini_path.open("w") as f:
        # uncomment the auto-database line
        f.write(re.sub(r"^;\*", "*", original, flags=re.MULTILINE))

    bouncer.admin("reload")
    bouncer.admin(f"set auth_user='pswcheck'")
    bouncer.admin(f"set auth_type='md5'")

    with (
        bouncer.log_contains(
            r'server login failed: FATAL database "nosuchdb" does not exist'
        ),
        bouncer.log_contains(r'closing because: database "nosuchdb" does not exist'),
        pytest.raises(
            psycopg.OperationalError, match='database "nosuchdb" does not exist'
        ),
    ):
        bouncer.test(dbname="nosuchdb", user="nonexistinguser")


def test_no_database_md5_auth_scram_pw_success(bouncer):
    # Testing what happens on successful SCRAM auth connection to non-existent
    # DB Segfaults have been seen after mock authentication was put in place
    # with md5 auth and a scram PW when saving SCRAM credentials. Including
    # this test to check for the condition repeating.
    bouncer.admin(f"set auth_type='md5'")
    with (
        bouncer.log_contains(r"closing because: no such database: nosuchdb"),
        pytest.raises(psycopg.OperationalError, match="no such database: nosuchdb"),
    ):
        bouncer.test(dbname="nosuchdb", user="scramuser1", password="foo")


def test_no_database_scram_auth_scram_pw_success(bouncer):
    # Testing what happens on successful SCRAM auth with a SCRAM PW connection
    # to non-existent DB. Segfaults have been seen after mock authentication
    # was put in place with md5 auth and a scram PW. Including this test for
    # completeness.
    bouncer.admin(f"set auth_type='scram-sha-256'")
    with (
        bouncer.log_contains(r"closing because: no such database: nosuchdb"),
        pytest.raises(psycopg.OperationalError, match="no such database: nosuchdb"),
    ):
        bouncer.test(dbname="nosuchdb", user="scramuser1", password="foo")


@pytest.mark.md5
def test_no_database_md5_auth_md5_pw_success(bouncer):
    # Testing what happens on successful MD5 auth with a MD5 pw connection to
    # non-existent DB Segfaults have been seen after mock authentication was
    # put in place with md5 auth and a scram PW. Including this test for
    # completeness.
    bouncer.admin(f"set auth_type='md5'")
    with (
        bouncer.log_contains(r"closing because: no such database: nosuchdb"),
        pytest.raises(psycopg.OperationalError, match="no such database: nosuchdb"),
    ):
        bouncer.test(dbname="nosuchdb", user="muser1", password="foo")


def _startup_error_fields(bouncer, dbname, timeout):
    """Log in with a raw StartupMessage and return the fields of the
    ErrorResponse that PgBouncer sends, keyed by field type ("C" is the
    SQLSTATE, "M" the message). psycopg doesn't expose the SQLSTATE of an error
    that happens while the connection is established."""
    parameters = b"\0".join(
        (b"user", b"postgres", b"database", dbname.encode(), b"", b"")
    )
    payload = struct.pack("!I", 0x30000) + parameters
    with socket.create_connection(
        (bouncer.host, bouncer.port), timeout=timeout
    ) as sock:
        sock.sendall(struct.pack("!I", len(payload) + 4) + payload)
        with sock.makefile("rb") as stream:
            while True:
                message_type = stream.read(1)
                assert message_type, "connection closed without an ErrorResponse"
                length = struct.unpack("!I", stream.read(4))[0]
                body = stream.read(length - 4)
                assert message_type != b"Z", "login succeeded unexpectedly"
                if message_type == b"E":
                    return {
                        field[:1].decode(): field[1:].decode()
                        for field in body.split(b"\0")
                        if field
                    }


def test_no_database_pg_fails_fast(bouncer):
    """
    A pool that has never had a server connection has no welcome message yet,
    so a client that logs in to it waits for a new server login. When the
    server rejected the previous login, PgBouncer doesn't try again within
    server_login_retry. The client must get the error right away instead of
    waiting for the next login attempt.
    """
    bouncer.admin("set server_login_retry=10")
    with pytest.raises(
        psycopg.OperationalError, match='database "non_existing_pg_db" does not exist'
    ):
        bouncer.test(dbname="non_existing_pg_db")

    start = time.monotonic()
    with pytest.raises(
        psycopg.OperationalError, match='database "non_existing_pg_db" does not exist'
    ):
        bouncer.test(dbname="non_existing_pg_db", connect_timeout=20)
    assert time.monotonic() - start < 3


def test_no_database_pg_keeps_sqlstate(bouncer):
    """
    Both the client whose login made the server login fail and a client that
    logs in within server_login_retry get the server's SQLSTATE (3D000
    invalid_catalog_name), not PgBouncer's generic 08P01.
    """
    bouncer.admin("set server_login_retry=10")
    for _ in range(2):
        fields = _startup_error_fields(bouncer, "non_existing_pg_db", timeout=20)
        assert fields["C"] == "3D000"
        assert 'database "non_existing_pg_db" does not exist' in fields["M"]


def test_no_database_pg_fast_fail_keeps_sqlstate(pg, bouncer):
    """
    A logged-in client that needs a server while the pool's server logins
    fail and it has no server connection left is failed right away with the
    cached error (check_fast_fail). It must get the server's SQLSTATE too.
    """
    pg.sql("drop database if exists fast_fail_db")
    pg.sql("create database fast_fail_db")
    bouncer.write_ini(
        f"[databases]\nfast_fail_db = host=127.0.0.1 port={pg.port} dbname=fast_fail_db"
    )
    bouncer.admin("reload")
    bouncer.admin("set server_login_retry=10")

    # The pool gets its welcome message, so later clients log in right away.
    bouncer.test(dbname="fast_fail_db")
    pg.sql("drop database fast_fail_db with (force)")
    # Give PgBouncer time to notice that its idle server connection is gone.
    time.sleep(1)

    with bouncer.conn(dbname="fast_fail_db") as conn:
        with pytest.raises(psycopg.Error) as exc_info:
            conn.execute(";")
        assert exc_info.value.sqlstate == "3D000"

    with bouncer.conn(dbname="fast_fail_db") as conn:
        start = time.monotonic()
        with pytest.raises(
            psycopg.Error, match="server login has been failing"
        ) as exc_info:
            conn.execute(";")
        assert time.monotonic() - start < 3
        assert 'database "fast_fail_db" does not exist' in str(exc_info.value)
        assert exc_info.value.sqlstate == "3D000"


def test_no_database_pg_created_later(pg, bouncer):
    """
    Failing fast stops once server_login_retry has passed: the next client
    makes PgBouncer try to log in again, which succeeds once the database
    exists.
    """
    pg.sql("drop database if exists created_later_db")
    bouncer.write_ini(
        f"[databases]\ncreated_later_db = host=127.0.0.1 port={pg.port} dbname=created_later_db"
    )
    bouncer.admin("reload")
    bouncer.admin("set server_login_retry=2")

    with pytest.raises(
        psycopg.OperationalError, match='database "created_later_db" does not exist'
    ):
        bouncer.test(dbname="created_later_db")

    pg.sql("create database created_later_db")
    try:
        time.sleep(2.5)
        bouncer.test(dbname="created_later_db", connect_timeout=10)
    finally:
        pg.sql("drop database created_later_db with (force)")
