import asyncio
import getpass
import hashlib
import re
import socket
import struct
import subprocess
import time

import psycopg
import pytest

from .utils import (
    FREEBSD,
    LDAP_SUPPORT,
    LONG_PASSWORD,
    MACOS,
    PG_SUPPORTS_SCRAM,
    TLS_SUPPORT,
    WINDOWS,
    wait_until,
)


@pytest.fixture
def test_message_fixture(bouncer, pg):
    yield bouncer, pg
    pg.sql("ALTER USER test_error_message_user WITH LOGIN;")


@pytest.mark.skipif("FREEBSD", reason="FreeBSD error reporting broken")
@pytest.mark.skipif("WINDOWS", reason="Windows error reporting broken")
def test_message(test_message_fixture):
    bouncer, pg = test_message_fixture
    test_user = "test_error_message_user"
    connection_params = {"user": test_user, "dbname": "p0a"}
    # Connect to database as User, creates existing pool
    _ = bouncer.conn(**connection_params)

    # Change user to nologin
    pg.sql(f"ALTER USER {test_user} WITH NOLOGIN;")

    # Kill process on postgres
    terminate_string = f"""
    SELECT pg_terminate_backend(pid)
    FROM pg_stat_activity
    WHERE
      pid <> pg_backend_pid()
      AND usename = '{test_user}'
    """
    pg.sql(terminate_string)

    # The connection opened above leaves a server connection in the pool that
    # pg_terminate_backend just killed. PgBouncer only notices when it next uses
    # it, so the first reconnect can surface "terminating connection due to
    # administrator command" before PgBouncer opens a fresh server connection
    # that hits the NOLOGIN rejection. Tolerate only that specific transient
    # error until the login is rejected with the expected message.
    for _ in wait_until("login rejected with the NOLOGIN error"):
        with pytest.raises(psycopg.OperationalError) as exc_info:
            bouncer.test(**connection_params)
        message = str(exc_info.value)
        if "is not permitted to log in" in message:
            break
        assert "terminating connection due to administrator command" in message, message

    # Logging in again must keep reporting the same error.
    with pytest.raises(psycopg.OperationalError, match=r"is not permitted to log in"):
        bouncer.test(**connection_params)


@pytest.mark.md5
def test_auth_user(pg, bouncer):
    bouncer.default_db = "authdb"
    bouncer.admin(f"set auth_type='md5'")
    bouncer.test(user="someuser", password="anypasswd")

    with pytest.raises(psycopg.OperationalError, match="no such user"):
        bouncer.test(user="nouser", password="anypasswd")

    with pytest.raises(
        psycopg.OperationalError, match="(SASL|password) authentication failed"
    ):
        bouncer.test(user="someuser", password="badpasswd")

    pg.sql("ALTER USER someuser VALID UNTIL '1999-01-01'")

    with pytest.raises(
        psycopg.OperationalError, match="password authentication failed"
    ):
        bouncer.test(user="someuser", password="anypasswd")

    pg.sql("ALTER USER someuser VALID UNTIL 'infinity'")
    bouncer.test(user="someuser", password="anypasswd")


@pytest.fixture
def optional_cache_counts(bouncer):
    def counts():
        rows = {row[0]: int(row[2]) for row in bouncer.admin("show mem")}
        return (rows["user_cache"], rows["credentials_cache"]) if rows else None

    return counts


@pytest.fixture
def cache_counts(optional_cache_counts):
    if optional_cache_counts() is None:
        pytest.skip("SHOW MEM slab accounting is unavailable in this build")
    return optional_cache_counts


@pytest.mark.md5
@pytest.mark.parametrize("forced", [False, True])
def test_auth_cache_idle_timeout_behavior(bouncer, forced, optional_cache_counts):
    dbname = "authdb"
    if forced:
        with bouncer.ini_path.open() as ini:
            config = ini.read()
        with bouncer.ini_path.open("w") as ini:
            ini.write(
                re.sub(
                    r"^(authdb = .*)$",
                    rf"\1\nauthforced = port={bouncer.pg.port} host=127.0.0.1 dbname=p1 auth_user=pswcheck user=bouncer",
                    config,
                    flags=re.MULTILINE,
                )
            )
        bouncer.admin("reload")
        dbname = "authforced"
    bouncer.admin("set auth_type=md5")
    bouncer.admin("set auth_cache_idle_timeout=0")
    bouncer.admin("set server_idle_timeout=1")
    bouncer.test(dbname=dbname, user="someuser", password="anypasswd")
    baseline = optional_cache_counts()
    time.sleep(2)
    assert any(row[0] == "someuser" for row in bouncer.admin("show users"))
    if baseline is not None:
        assert optional_cache_counts() == baseline

    bouncer.admin("set auth_cache_idle_timeout=1")
    with bouncer.conn(dbname=dbname, user="someuser", password="anypasswd") as conn:
        time.sleep(2)
        assert any(row[0] == "someuser" for row in bouncer.admin("show users"))
        if baseline is not None:
            assert optional_cache_counts() == baseline
        assert conn.execute("select 1").fetchone() == (1,)

    for _ in wait_until("dynamic user evicted", timeout=8):
        if all(row[0] != "someuser" for row in bouncer.admin("show users")):
            break
    if baseline is not None:
        assert optional_cache_counts() == (baseline[0] - 1, baseline[1] - 1)
    bouncer.test(dbname=dbname, user="someuser", password="anypasswd")
    if baseline is not None:
        assert optional_cache_counts() == baseline


@pytest.mark.md5
@pytest.mark.parametrize("configured_first", [False, True])
def test_auth_cache_configured_user_survives(
    bouncer, configured_first, optional_cache_counts
):
    bouncer.admin("set auth_type=md5")
    if not configured_first:
        bouncer.test(dbname="authdb", user="someuser", password="anypasswd")
    bouncer.write_ini("[users]\nsomeuser = pool_mode=session")
    bouncer.admin("reload")
    bouncer.admin("set auth_type=md5")
    bouncer.admin("set pool_idle_timeout=0")
    bouncer.admin("set server_idle_timeout=1")
    bouncer.admin("set auth_cache_idle_timeout=1")
    bouncer.test(dbname="authdb", user="someuser", password="anypasswd")
    baseline = optional_cache_counts()
    for _ in wait_until("dynamic credential pool removed", timeout=8):
        if all(
            row[:2] != ("authdb", "someuser") for row in bouncer.admin("show pools")
        ):
            break
    assert any(row[0] == "someuser" for row in bouncer.admin("show users"))
    if baseline is not None:
        assert optional_cache_counts() == (baseline[0], baseline[1] - 1)
    bouncer.test(dbname="authdb", user="someuser", password="anypasswd")
    if baseline is not None:
        assert optional_cache_counts() == baseline


@pytest.mark.md5
def test_auth_cache_shared_user_survives(bouncer, optional_cache_counts):
    bouncer.admin("set auth_type=md5")
    bouncer.admin("set auth_dbname=authdb")
    bouncer.admin("set auth_user=pswcheck")
    bouncer.admin("set auth_cache_idle_timeout=1")
    bouncer.admin("set pool_idle_timeout=0")
    bouncer.admin("set server_idle_timeout=1")
    with bouncer.conn(dbname="p7b", user="someuser", password="anypasswd") as conn:
        bouncer.test(dbname="p7a", user="someuser", password="anypasswd")
        baseline = optional_cache_counts()
        for _ in wait_until("first credential pool removed", timeout=8):
            if all(
                row[:2] != ("p7a", "someuser") for row in bouncer.admin("show pools")
            ):
                break
        assert any(row[0] == "someuser" for row in bouncer.admin("show users"))
        if baseline is not None:
            assert optional_cache_counts() == (baseline[0], baseline[1] - 1)
        assert conn.execute("select 1").fetchone() == (1,)
    for _ in wait_until("shared user evicted", timeout=8):
        if all(row[0] != "someuser" for row in bouncer.admin("show users")):
            break
    if baseline is not None:
        assert optional_cache_counts() == (baseline[0] - 1, baseline[1] - 2)
    bouncer.test(dbname="p7b", user="someuser", password="anypasswd")
    bouncer.test(dbname="p7a", user="someuser", password="anypasswd")
    if baseline is not None:
        assert optional_cache_counts() == baseline


@pytest.mark.md5
def test_auth_cache_idle_timeout_preserves_login_retry(pg, bouncer):
    pg.sql("create user auth_cache_sentinel with password 'cache-pass'")
    bouncer.write_ini(
        "[databases]\n"
        f"authreject = host=127.0.0.1 port={pg.port} dbname=non_existing_pg_db "
        "auth_user=pswcheck auth_dbname=authdb"
    )
    bouncer.admin("reload")
    bouncer.admin("set auth_type=md5")
    bouncer.admin("set auth_cache_idle_timeout=1")
    bouncer.admin("set pool_idle_timeout=0")
    bouncer.admin("set server_idle_timeout=1")
    bouncer.admin("set server_login_retry=60")
    bouncer.admin("set query_wait_timeout=2")

    started = time.monotonic()
    with pytest.raises(psycopg.OperationalError, match="does not exist"):
        bouncer.test(dbname="authreject", user="someuser", password="anypasswd")
    bouncer.test(dbname="authdb", user="auth_cache_sentinel", password="cache-pass")

    # A later-created idle user proves that an eviction sweep has run.
    for _ in wait_until("sentinel user evicted", timeout=8):
        if all(row[0] != "auth_cache_sentinel" for row in bouncer.admin("show users")):
            break
    assert time.monotonic() - started < 60
    with (
        pg.log_contains('database "non_existing_pg_db" does not exist', times=0),
        pytest.raises(
            psycopg.OperationalError,
            match="query_wait_timeout|cached error: .*server_login_retry",
        ),
    ):
        bouncer.test(
            dbname="authreject",
            user="someuser",
            password="anypasswd",
            connect_timeout=10,
        )

    bouncer.admin("set server_login_retry=0")
    for _ in wait_until("failed-login user evicted", timeout=8):
        if all(row[0] != "someuser" for row in bouncer.admin("show users")):
            break


@pytest.mark.md5
@pytest.mark.parametrize("pool_idle_timeout", [0, 1])
def test_auth_cache_idle_timeout(pg, bouncer, pool_idle_timeout, cache_counts):
    bouncer.admin("set auth_type='md5'")
    bouncer.admin("set server_idle_timeout=1")
    config = bouncer.admin("show config")
    timeout_config = next(row for row in config if row[0] == "auth_cache_idle_timeout")
    assert re.fullmatch(r"0(?:\.0+)?", timeout_config[1])
    bouncer.admin(f"set pool_idle_timeout={pool_idle_timeout}")

    bouncer.test(dbname="authdb", user="pswcheck", password="pgbouncer-check")
    bouncer.test(dbname="authdb", user="someuser", password="anypasswd")
    baseline = cache_counts()
    bouncer.write_ini(
        f"auth_type = md5\nauth_cache_idle_timeout = 0\n"
        f"server_idle_timeout = 1\npool_idle_timeout = {pool_idle_timeout}"
    )
    bouncer.admin("reload")
    # Reloading a disabled setting retains the dynamic objects after their pool goes idle.
    time.sleep(2)
    assert cache_counts() == baseline

    bouncer.admin("set auth_cache_idle_timeout=1")
    # A client connection protects its credential even past the timeout.
    with bouncer.conn(dbname="authdb", user="someuser", password="anypasswd"):
        time.sleep(2)
        assert cache_counts() == baseline

    bouncer.admin("set auth_cache_idle_timeout=0")
    time.sleep(2)
    assert cache_counts() == baseline
    bouncer.admin("set auth_cache_idle_timeout=1")

    expected = (baseline[0] - 1, baseline[1] - 1)
    deadline = time.monotonic() + 8
    while cache_counts() != expected and time.monotonic() < deadline:
        time.sleep(0.1)
    assert cache_counts() == expected
    assert all(row[1] != "someuser" for row in bouncer.admin("show pools"))
    assert pg.connection_count(dbname="p1", users=("someuser",)) == 0

    # Eviction makes the next login query the backend again and rebuilds both
    # the per-database credential and its global user.
    bouncer.test(dbname="authdb", user="someuser", password="anypasswd")
    assert cache_counts() == baseline
    bouncer.test(dbname="authdb", user="pswcheck", password="pgbouncer-check")


@pytest.mark.md5
def test_auth_cache_idle_timeout_idle_autodb(pg, bouncer, optional_cache_counts):
    with bouncer.ini_path.open() as ini:
        config = ini.read()
    with bouncer.ini_path.open("w") as ini:
        ini.write(
            re.sub(
                r"^;\* = .*?$",
                f"* = port={bouncer.pg.port} host=127.0.0.1 auth_user=pswcheck",
                config,
                flags=re.MULTILINE,
            )
        )

    bouncer.admin("reload")
    bouncer.admin("set auth_type=md5")
    bouncer.admin("set auth_cache_idle_timeout=60")
    bouncer.admin("set server_idle_timeout=1")
    bouncer.admin("set pool_idle_timeout=1")
    bouncer.admin("set autodb_idle_timeout=3600")

    with bouncer.conn(dbname="p7", user="someuser", password="anypasswd"):
        assert any(row[0] == "p7" for row in bouncer.admin("show databases"))
        assert any(row[:2] == ("p7", "someuser") for row in bouncer.admin("show pools"))
    baseline = optional_cache_counts()

    # SHOW DATABASES lists active databases, not the idle auto-database tree.
    for _ in wait_until("p7 database and pools became idle", timeout=8):
        if all(row[0] != "p7" for row in bouncer.admin("show databases")) and all(
            row[0] != "p7" for row in bouncer.admin("show pools")
        ):
            break
    idle_since = time.monotonic()
    for _ in wait_until("idle credential exceeded shorter timeout", timeout=8):
        if time.monotonic() - idle_since > 3:
            break
    assert any(row[0] == "someuser" for row in bouncer.admin("show users"))
    if baseline is not None:
        assert optional_cache_counts() == baseline

    bouncer.admin("set auth_cache_idle_timeout=3")
    for _ in wait_until("idle auto-database user evicted", timeout=8):
        if all(row[0] != "someuser" for row in bouncer.admin("show users")):
            break
    if baseline is not None:
        assert optional_cache_counts() == (baseline[0] - 1, baseline[1] - 1)

    # The idle auto-database remains registered after its pool and auth cache
    # are reclaimed; reactivation must therefore safely run auth_query again.
    bouncer.test(dbname="p7", user="someuser", password="anypasswd")
    if baseline is not None:
        assert optional_cache_counts() == baseline


@pytest.mark.md5
def test_auth_cache_idle_timeout_shared_user_across_databases(bouncer, cache_counts):
    bouncer.admin("set auth_type=md5")
    bouncer.admin("set auth_dbname=authdb")
    bouncer.admin("set auth_user=pswcheck")
    bouncer.admin("set auth_cache_idle_timeout=3")
    bouncer.admin("set server_idle_timeout=1")

    with bouncer.conn(dbname="p7a", user="someuser", password="anypasswd"):
        refresh_until = time.monotonic() + 3.2
        while time.monotonic() < refresh_until:
            bouncer.test(dbname="p7b", user="someuser", password="anypasswd")
            time.sleep(1)
        shared_counts = cache_counts()

    # The old p7a credential expires first, but p7b still references the
    # shared global user and refreshed its credential more recently.
    expected = (shared_counts[0], shared_counts[1] - 1)
    deadline = time.monotonic() + 8
    while cache_counts() != expected and time.monotonic() < deadline:
        time.sleep(0.1)
    assert cache_counts() == expected
    assert any(row[0] == "someuser" for row in bouncer.admin("show users"))
    bouncer.test(dbname="p7b", user="someuser", password="anypasswd")


@pytest.mark.md5
def test_auth_cache_idle_timeout_active_idle_pool(bouncer, cache_counts):
    bouncer.admin("set auth_type=md5")
    bouncer.admin("set auth_cache_idle_timeout=1")
    bouncer.admin("set server_idle_timeout=60")
    bouncer.test(dbname="authdb", user="someuser", password="anypasswd")
    baseline = cache_counts()

    time.sleep(2)
    assert cache_counts() == baseline
    pool = next(
        row
        for row in bouncer.admin("show pools")
        if row[0] == "authdb" and row[1] == "someuser"
    )
    assert pool[2] == 0 and pool[9] > 0

    bouncer.admin("set server_idle_timeout=1")
    expected = (baseline[0] - 1, baseline[1] - 1)
    deadline = time.monotonic() + 8
    while cache_counts() != expected and time.monotonic() < deadline:
        time.sleep(0.1)
    assert cache_counts() == expected


@pytest.mark.md5
def test_auth_cache_idle_timeout_many_users(pg, bouncer, cache_counts):
    bouncer.admin("set auth_type=md5")
    bouncer.admin("set auth_cache_idle_timeout=0")
    bouncer.admin("set server_idle_timeout=1")
    bouncer.admin("set pool_idle_timeout=0")
    baseline = cache_counts()

    usernames = {f"auth_cache_user_{i}" for i in range(20)}
    for username in sorted(usernames):
        pg.sql(f"create user {username} with password 'cache-pass'")
        bouncer.test(dbname="authdb", user=username, password="cache-pass")

    for _ in wait_until("all user sockets closed", timeout=10):
        if all(row[1] not in usernames for row in bouncer.admin("show sockets")):
            break
    time.sleep(2)
    assert cache_counts() == (baseline[0] + 20, baseline[1] + 20)
    bouncer.admin("set auth_cache_idle_timeout=1")
    deadline = time.monotonic() + 10
    while cache_counts() != baseline and time.monotonic() < deadline:
        time.sleep(0.1)
    assert cache_counts() == baseline


@pytest.mark.md5
async def test_auth_cache_idle_timeout_cancel_pending_auth_query(
    pg, bouncer, optional_cache_counts
):
    bouncer.admin("set auth_type=md5")
    bouncer.test(dbname="authdb", user="someuser", password="anypasswd")

    baseline = optional_cache_counts()
    bouncer.admin("set auth_cache_idle_timeout=1")
    bouncer.admin("set server_idle_timeout=1")
    bouncer.admin(
        "set auth_query='WITH delay AS (SELECT pg_sleep(5)) "
        "SELECT usename, passwd FROM pg_shadow, delay WHERE usename=$1'"
    )

    params = b"user\0someuser\0database\0authdb\0\0"
    startup = struct.pack("!I", 196608) + params
    with socket.create_connection((bouncer.host, bouncer.port)) as sock:
        source_port = sock.getsockname()[1]
        sock.sendall(struct.pack("!I", len(startup) + 4) + startup)
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            running = await pg.asql(
                "SELECT 1 FROM pg_stat_activity WHERE usename = 'pswcheck' "
                "AND state = 'active' AND wait_event = 'PgSleep' "
                "AND query LIKE 'WITH delay AS (SELECT pg_sleep(5))%'"
            )
            if running:
                break
            await asyncio.sleep(0.1)
        else:
            pytest.fail("delayed auth query did not start")

        assert any(
            row[0] == "C" and row[4] == "cl_login" and row[6] == source_port
            for row in bouncer.admin("show sockets")
        )

    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if all(
            row[0] != "C" or row[6] != source_port
            for row in bouncer.admin("show sockets")
        ):
            break
        await asyncio.sleep(0.1)
    else:
        pytest.fail("cancelled frontend login did not disappear")

    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if all(row[0] != "someuser" for row in bouncer.admin("show users")):
            break
        await asyncio.sleep(0.1)
    else:
        pytest.fail("dynamic user was not evicted after cancelled auth query")
    if baseline is not None:
        assert optional_cache_counts() == (baseline[0] - 1, baseline[1] - 1)

    bouncer.admin(
        "set auth_query='SELECT usename, passwd FROM pg_shadow WHERE usename=$1'"
    )
    await bouncer.asql(";", dbname="authdb", user="someuser", password="anypasswd")
    if baseline is not None:
        assert optional_cache_counts() == baseline


@pytest.mark.md5
def test_auth_cache_idle_timeout_waiting_for_password(pg, bouncer):
    pg.sql(
        "set password_encryption = 'md5'; "
        "create user auth_wait_user with password 'anypasswd'"
    )
    bouncer.admin("set auth_type=md5")
    bouncer.admin("set auth_cache_idle_timeout=1")
    bouncer.admin("set pool_idle_timeout=0")
    bouncer.admin("set server_idle_timeout=1")

    def recv_exact(sock, length):
        data = b""
        while len(data) < length:
            chunk = sock.recv(length - len(data))
            assert chunk
            data += chunk
        return data

    params = b"user\0auth_wait_user\0database\0authdb\0\0"
    startup = struct.pack("!I", 196608) + params
    with socket.create_connection((bouncer.host, bouncer.port)) as sock:
        sock.settimeout(5)
        sock.sendall(struct.pack("!I", len(startup) + 4) + startup)

        salt = None
        while salt is None:
            msg_type = recv_exact(sock, 1)
            msg_length = struct.unpack("!I", recv_exact(sock, 4))[0]
            body = recv_exact(sock, msg_length - 4)
            if msg_type == b"R":
                auth_type = struct.unpack("!I", body[:4])[0]
                assert auth_type == 5
                salt = body[4:8]

        # The cache entry is expired now, while this login is paused after
        # PgBouncer's password challenge and is not yet counted as a pool client.
        time.sleep(2)
        inner = hashlib.md5(b"anypasswdauth_wait_user").hexdigest().encode()
        password = b"md5" + hashlib.md5(inner + salt).hexdigest().encode()
        sock.sendall(b"p" + struct.pack("!I", len(password) + 5) + password + b"\0")

        while True:
            msg_type = recv_exact(sock, 1)
            msg_length = struct.unpack("!I", recv_exact(sock, 4))[0]
            body = recv_exact(sock, msg_length - 4)
            if msg_type == b"R":
                assert struct.unpack("!I", body[:4])[0] == 0
                break


@pytest.mark.md5
def test_auth_query_null_password_is_not_md5(pg, bouncer):
    """
    Regression test for the NULL-password authentication bypass (md5).

    When auth_query returns a SQL NULL password, PgBouncer used to store the
    literal string "md5" as the user's password. Because "md5" is not a valid
    35-byte MD5 secret it was classified as a plaintext password, so a client
    offering the password "md5" authenticated successfully. A NULL password is
    returned by the default auth_query for an expired role (defeating the
    CVE-2025-2291 fix) and for any passwordless role, so an attacker who only
    knew such a role name could log in with the password "md5".

    authdb uses auth_user=pswcheck and the default auth_query, which returns
    NULL for both of the roles below.
    """
    bouncer.default_db = "authdb"

    # A passwordless role: rolpassword is NULL.
    pg.sql("CREATE USER nopwuser LOGIN")
    # someuser has a real password but is expired, so the default auth_query
    # returns NULL for it too.
    pg.sql("ALTER USER someuser VALID UNTIL '1999-01-01'")

    try:
        bouncer.admin("set auth_type='md5'")

        # The sentinel string itself must never be accepted as a password.
        for user in ["nopwuser", "someuser"]:
            with pytest.raises(
                psycopg.OperationalError,
                match="(SASL|password) authentication failed",
            ):
                bouncer.test(user=user, password="md5")

        # A NULL password must reject every password, not just "md5".
        for user in ["nopwuser", "someuser"]:
            with pytest.raises(
                psycopg.OperationalError,
                match="(SASL|password) authentication failed",
            ):
                bouncer.test(user=user, password="anypasswd")
    finally:
        pg.sql("ALTER USER someuser VALID UNTIL 'infinity'")
        pg.sql("DROP USER nopwuser")


@pytest.mark.skipif("not PG_SUPPORTS_SCRAM")
def test_auth_query_null_password_is_not_scram(pg, bouncer):
    """
    Regression test for the NULL-password authentication bypass (scram-sha-256).

    Similar to test_auth_query_null_password_is_not_md5 but using scram-sha-256.
    """
    bouncer.default_db = "authdb"

    # A passwordless role: rolpassword is NULL.
    pg.sql("CREATE USER nopwuser LOGIN")
    # someuser has a real password but is expired, so the default auth_query
    # returns NULL for it too.
    pg.sql("ALTER USER someuser VALID UNTIL '1999-01-01'")

    try:
        bouncer.admin("set auth_type='scram-sha-256'")

        # The sentinel string itself must never be accepted as a password.
        for user in ["nopwuser", "someuser"]:
            with pytest.raises(
                psycopg.OperationalError,
                match="(SASL|password) authentication failed",
            ):
                bouncer.test(user=user, password="md5")

        # A NULL password must reject every password, not just "md5".
        for user in ["nopwuser", "someuser"]:
            with pytest.raises(
                psycopg.OperationalError,
                match="(SASL|password) authentication failed",
            ):
                bouncer.test(user=user, password="anypasswd")
    finally:
        pg.sql("ALTER USER someuser VALID UNTIL 'infinity'")
        pg.sql("DROP USER nopwuser")


@pytest.mark.md5
def test_auth_dbname_global(bouncer):
    bouncer.admin(f"set auth_dbname='authdb'")
    bouncer.admin(f"set auth_user='pswcheck'")
    bouncer.admin(f"set auth_type='md5'")

    bouncer.test(dbname="p7a", user="someuser", password="anypasswd")
    bouncer.test(dbname="p7a", user="pswcheck", password="pgbouncer-check")


@pytest.mark.md5
def test_auth_dbname_global_invalid(bouncer):
    bouncer.admin(f"set auth_dbname='p_unconfigured_auth_dbname'")
    bouncer.admin(f"set auth_type='md5'")

    with (
        bouncer.log_contains(
            'authentication database "p_unconfigured_auth_dbname" is not configured'
        ),
        pytest.raises(psycopg.OperationalError, match="bouncer config error"),
    ):
        bouncer.test(dbname="authdb", user="someuser", password="anypasswd")

    # test if auth_dbname specified in connection string takes precedence over
    # global setting. This automatically tests that the local logic works.
    bouncer.test(dbname="pauthz", user="someuser", password="anypasswd")


def test_auth_dbname_disabled(bouncer):
    bouncer.admin("disable authdb")
    bouncer.admin(f"set auth_type='md5'")

    with pytest.raises(
        psycopg.OperationalError, match='authentication database "authdb" is disabled'
    ):
        bouncer.test(dbname="pauthz", user="someuser", password="anypasswd")


@pytest.mark.md5
def test_auth_dbname_with_auto_database(bouncer):
    with bouncer.ini_path.open() as f:
        original = f.read()
    with bouncer.ini_path.open("w") as f:
        # uncomment the auto-database line and add auth_dbname to it
        new = re.sub(
            r"^;\* = ", "* = auth_dbname=authdb ", original, flags=re.MULTILINE
        )
        print(new)
        f.write(new)
    bouncer.admin("reload")
    bouncer.admin("set verbose=2")
    bouncer.admin("set auth_user='pswcheck'")
    bouncer.admin(f"set auth_type='md5'")
    # postgres is not defined in test.ini
    bouncer.test(dbname="postgres", user="someuser", password="anypasswd")
    bouncer.test(dbname="postgres", user="pswcheck", password="pgbouncer-check")


@pytest.mark.md5
def test_unconfigured_auth_database_with_auto_database(bouncer):
    """
    Tests the scenario where the authentication database does not
    have a connection string configured under [databases] section.
    However, there is an auto-datatabase, '*', configured. The expectation
    is to use the wild card connection string for the auth_database.
    """
    with bouncer.ini_path.open() as f:
        original = f.read()
        assert (
            re.search(r"^unconfigured_auth_database", original, flags=re.MULTILINE)
            is None
        )
    with bouncer.ini_path.open("w") as f:
        # uncomment the auto-database line
        new = re.sub(r"^;\* = ", "* = ", original, flags=re.MULTILINE)
        print(new)
        f.write(new)
    # configure the auth_dbname to a database that is not configured
    # expected behavior is to fallback to auto-database and auto-register.
    bouncer.admin("set auth_dbname=unconfigured_auth_database")
    bouncer.admin("reload")
    bouncer.admin("set auth_user='pswcheck'")
    bouncer.admin(f"set auth_type='md5'")

    # test a database that does not exist on the server, it should fail.
    # but this error will only surface when we attempt to make the connection to client's
    # database. Hence, we can conclude that we were able to look up the password using
    # auth_dbname
    with pytest.raises(
        psycopg.OperationalError,
        match='database "this_database_doesnt_exist" does not exist',
    ):
        bouncer.test(dbname="this_database_doesnt_exist", user="muser1", password="foo")
    # do a final sanity check that we can connect.
    bouncer.test(user="muser1", password="foo")


def run_server_auth_test(bouncer, dbname):
    bouncer.admin(f"set auth_type='trust'")
    # good password from ini
    bouncer.test(dbname=dbname)
    # bad password from ini
    with pytest.raises(
        psycopg.OperationalError, match="password authentication failed"
    ):
        bouncer.test(dbname=f"{dbname}x")
    # good password from auth_file
    bouncer.test(dbname=f"{dbname}y")
    # bad password from auth_file
    with pytest.raises(
        psycopg.OperationalError, match="password authentication failed"
    ):
        bouncer.test(dbname=f"{dbname}z")


# Test plain-text password authentication from PgBouncer to PostgreSQL server
#
# The PostgreSQL server no longer supports storing plain-text
# passwords, so the server-side user actually uses md5 passwords in
# this test case, but the communication is still in plain text.
def test_password_server(bouncer):
    run_server_auth_test(bouncer, "p4")
    # long password from auth_file
    bouncer.test(dbname="p4l")


@pytest.mark.md5
def test_md5_server(bouncer):
    run_server_auth_test(bouncer, "p5")


@pytest.mark.skipif("not PG_SUPPORTS_SCRAM")
def test_scram_server(bouncer):
    # good password from ini
    bouncer.test(dbname="p6")
    # bad password from ini
    with pytest.raises(
        psycopg.OperationalError, match="password authentication failed"
    ):
        bouncer.test(dbname="p6x")
    # good password from auth_file, but it is not supported with SCRAM
    with pytest.raises(psycopg.OperationalError, match="wrong password type"):
        bouncer.test(dbname="p6y")
    # bad password from auth_file
    with pytest.raises(psycopg.OperationalError, match="wrong password type"):
        bouncer.test(dbname="p6z")


@pytest.mark.md5
def connect_with_password_client_users(bouncer):
    # good password
    bouncer.test(user="puser1", password="foo")
    # bad password
    with pytest.raises(
        psycopg.OperationalError, match="(password|SASL) authentication failed"
    ):
        bouncer.test(user="puser1", password="wrong")


def connect_with_md5_client_users(bouncer):
    # good password
    bouncer.test(user="muser1", password="foo")
    # bad password
    with pytest.raises(
        psycopg.OperationalError, match="password authentication failed"
    ):
        bouncer.test(user="muser1", password="wrong")


def connect_with_scram_client_users(bouncer):
    # users with a stored SCRAM password
    bouncer.test(user="scramuser1", password="foo")
    # bad password
    with pytest.raises(
        psycopg.OperationalError, match="(password|SASL) authentication failed"
    ):
        bouncer.test(user="scramuser1", password="wrong")


# Test plain-text password authentication from client to PgBouncer
@pytest.mark.md5
def test_password_client(bouncer):
    bouncer.admin(f"set auth_type='plain'")
    connect_with_password_client_users(bouncer)
    connect_with_md5_client_users(bouncer)
    connect_with_scram_client_users(bouncer)

    # long password
    bouncer.test(user="longpass", password=LONG_PASSWORD)
    # too long password
    with pytest.raises(
        psycopg.OperationalError, match="password authentication failed"
    ):
        bouncer.test(user="longpass", password="X" + LONG_PASSWORD)
    # too long password against a stored SCRAM secret must be rejected
    # before it is fed into the SCRAM password hashing
    with pytest.raises(
        psycopg.OperationalError, match="password authentication failed"
    ):
        bouncer.test(user="scramuser1", password="X" + LONG_PASSWORD)
    bouncer.test(user="scramuser1", password="foo")


@pytest.mark.md5
def test_md5_client(bouncer):
    bouncer.admin(f"set auth_type='md5'")
    connect_with_password_client_users(bouncer)
    connect_with_md5_client_users(bouncer)
    connect_with_scram_client_users(bouncer)


def test_scram_client(bouncer):
    bouncer.admin(f"set auth_type='scram-sha-256'")
    connect_with_password_client_users(bouncer)
    connect_with_scram_client_users(bouncer)

    # cannot authenticate to MD5 stored passwords with SCRAM auth
    # good password
    with pytest.raises(
        psycopg.OperationalError, match="(password|SASL) authentication failed"
    ):
        bouncer.test(user="muser1", password="foo")
    # bad password
    with pytest.raises(
        psycopg.OperationalError, match="(password|SASL) authentication failed"
    ):
        bouncer.test(user="muser1", password="wrong")


@pytest.mark.skipif("not PG_SUPPORTS_SCRAM")
def test_scram_both(bouncer):
    bouncer.admin(f"set auth_type='scram-sha-256'")

    # plain-text password in userlist.txt
    bouncer.test(dbname="p61", user="scramuser3", password="baz")

    # SCRAM password in userlist.txt
    bouncer.test(dbname="p62", user="scramuser1", password="foo")


@pytest.mark.skipif("not PG_SUPPORTS_SCRAM")
def test_scram_both_reauthentication_using_cache(bouncer):
    bouncer.admin(f"set auth_type='scram-sha-256'")

    # Make multiple connections to exercise the SCRAM secrets cache logic
    for _ in range(1, 10):
        # plain-text password in userlist.txt
        bouncer.test(dbname="p61", user="scramuser3", password="baz")

        # SCRAM password in userlist.txt
        bouncer.test(dbname="p62", user="scramuser1", password="foo")


@pytest.mark.skipif("not PG_SUPPORTS_SCRAM")
def test_scram_cached_adhoc_secrets_after_reconnect(bouncer):
    """
    Regression test for issue #1418.

    Tests that cached adhoc SCRAM secrets work correctly when server connections
    are recycled. Uses plaintext password in userlist.txt with SCRAM auth to both
    pgbouncer and PostgreSQL.
    """
    bouncer.admin(f"set auth_type='scram-sha-256'")
    bouncer.admin(f"set pool_mode='transaction'")

    # First connection - caches adhoc secrets
    bouncer.test(dbname="p62", user="scramuser3", password="baz")

    # Kill server connections to force reconnection
    bouncer.admin("reconnect")

    # Second connection - reuses cached secrets and reconnects to server
    bouncer.test(dbname="p62", user="scramuser3", password="baz")


@pytest.mark.skipif("not PG_SUPPORTS_SCRAM")
def test_scram_passthrough_after_reconnect(bouncer):
    """
    Regression test: SCRAM pass-through with a SCRAM hash in userlist.txt
    must work after server reconnection.

    Verifier secrets are cached for both plaintext and SCRAM hash passwords, but
    only a plaintext-derived (scram_adhoc) verifier should be prevented from
    saving pass-through keys. With a real SCRAM hash, the extracted
    ClientKey/ServerKey must be saved as pass-through keys even on subsequent
    connections.
    """
    bouncer.admin(f"set auth_type='scram-sha-256'")
    bouncer.admin(f"set pool_mode='transaction'")

    # First connection - parses SCRAM secret, caches it, extracts keys
    bouncer.test(dbname="p62", user="scramuser1", password="foo")

    # Kill server connections to force reconnection
    bouncer.admin("reconnect")

    # Second connection - must still work with pass-through keys
    bouncer.test(dbname="p62", user="scramuser1", password="foo")


@pytest.mark.skipif("not PG_SUPPORTS_SCRAM")
def test_scram_forced_user_with_different_password(bouncer):
    """
    Regression test: wrong SCRAM pass-through with forced user.

    When a database forces a backend user with its own (different) password,
    and the client authenticates to PgBouncer with a genuine SCRAM secret for a
    *different* user/password, PgBouncer must not reuse the client SCRAM keys
    for the backend connection.

    If it is a forced user and the client SCRAM exchange completes, the client
    keys *must not* overwrite the forced user cached credentials and mark them
    as a valid SCRAM pass-through. The backend authentication should derive
    fresh keys from the forced user.
    """
    with bouncer.ini_path.open() as f:
        original = f.read()
    with bouncer.ini_path.open("w") as f:
        f.write(
            re.sub(
                r"^(p62=.*dbname=p6)$",
                # Forced user with its own (correct) password, distinct
                # from the client identity used to connect below.
                rf"\1\np6forced= port={bouncer.pg.port} host=127.0.0.1 dbname=p6 user=scramuser3 password=baz",
                original,
                flags=re.MULTILINE,
            )
        )
    bouncer.admin("reload")
    bouncer.admin(f"set auth_type='scram-sha-256'")

    # scramuser1 entry (userlist.txt) is a genuine SCRAM-SHA-256 secret
    # (not derived on the fly from a plaintext password), so the keys
    # PgBouncer extracts from this client login are not "adhoc" and are
    # eligible to be (wrongly) cached as a pass-through for the pool.
    #
    # Absent the bug, this should behave exactly like connecting directly
    # to scramuser3/baz: the forced user password is correct, so
    # backend authentication should succeed regardless of which client
    # identity logged in.
    bouncer.test(dbname="p6forced", user="scramuser1", password="foo")


@pytest.mark.skipif("WINDOWS", reason="Windows does not have SIGHUP")
def test_auth_dbname_usage(
    bouncer,
):
    """
    Check that the pgbouncer handles correctly the reserved pgbouncer
    database usage as an authentication database
    """

    config = f"""
        [databases]
        pgbouncer_test = host={bouncer.pg.host} port={bouncer.pg.port} auth_dbname=pgbouncer
        * = host={bouncer.host} port={bouncer.port} auth_dbname=pgbouncer
        [pgbouncer]
        auth_query = SELECT usename, passwd FROM pg_shadow where usename = $1
        auth_user = pswcheck
        stats_users = stats
        listen_addr = {bouncer.host}
        admin_users = pswcheck
        auth_type = md5
        auth_file = {bouncer.auth_path}
        listen_port = {bouncer.port}
        logfile = {bouncer.log_path}
    """

    # We expect that stats user does not exist in userlist.txt
    with (
        bouncer.log_contains(
            'cannot use the reserved "pgbouncer" database as an auth_dbname', 3
        ),
        bouncer.run_with_config(config),
    ):
        #     Check the pgbouncer does not crash when we connect to pgbouncer admin db
        with pytest.raises(psycopg.OperationalError, match="bouncer config error"):
            bouncer.sql(
                query="show stats",
                user="stats",
                password="stats",
                dbname="pgbouncer",
            )

        #     Check the pgbouncer does not crash when explicitly pgbouncer database
        #     (admin DB) was set in auth_dbname in the databases definition section
        with pytest.raises(psycopg.OperationalError, match="bouncer config error"):
            bouncer.sql(
                query="show stats",
                user="stats",
                password="stats",
                dbname="pgbouncer_test",
            )

        #     Check the pgbouncer does not crash when explicitly pgbouncer database
        #     (admin DB) was set in auth_dbname in the autodb definition
        with pytest.raises(psycopg.OperationalError, match="bouncer config error"):
            bouncer.sql(query="show stats", user="stats", password="stats", dbname="p4")


@pytest.mark.skipif("WINDOWS", reason="Windows does not have SIGHUP")
def test_auth_dbname_usage_global_setting(
    bouncer,
):
    """
    Check that the pgbouncer does not apply config which contains
    explicitly "pgbouncer" database (admin DB) set in [pgbouncer] section
    """

    config = f"""
        [databases]
        * = host={bouncer.host} port={bouncer.port}
        [pgbouncer]
        auth_query = SELECT usename, passwd FROM pg_shadow where usename = $1
        auth_user = pswcheck
        stats_users = stats
        listen_addr = {bouncer.host}
        admin_users = pswcheck
        auth_type = md5
        auth_file = {bouncer.auth_path}
        listen_port = {bouncer.port}
        logfile = {bouncer.log_path}
        auth_dbname = pgbouncer
    """

    with (
        bouncer.log_contains(
            'cannot use the reserved "pgbouncer" database as an auth_dbname', 1
        ),
        pytest.raises(psycopg.DatabaseError),
        bouncer.run_with_config(config),
    ):
        pass


@pytest.mark.skipif("WINDOWS", reason="Windows does not have SIGHUP")
def test_auth_query_database_setting(
    bouncer,
):
    """
    Check the pgbouncer can use auth_query in database section to get password
    """

    config = f"""
        [databases]
        postgres = auth_query='SELECT usename, passwd FROM pg_shadow where usename = $1'\
            host={bouncer.pg.host} port={bouncer.pg.port}
        [pgbouncer]
        auth_query = SELECT 1
        auth_user = pswcheck
        stats_users = stats
        listen_addr = {bouncer.host}
        admin_users = pgbouncer
        auth_type = md5
        auth_file = {bouncer.auth_path}
        listen_port = {bouncer.port}
        logfile = {bouncer.log_path}
        auth_dbname = postgres
    """

    with bouncer.run_with_config(config), bouncer.run_with_config(config):
        bouncer.sql(
            query="select version()",
            user="stats",
            password="stats",
            dbname="postgres",
        )

    config = f"""
        [databases]
        postgres = auth_query='SELECT usename, substring(passwd,1,3) FROM pg_shadow where usename = $1'\
            host={bouncer.pg.host} port={bouncer.pg.port}
        [pgbouncer]
        auth_query = SELECT usename, passwd FROM pg_shadow where usename = $1
        auth_user = pswcheck
        stats_users = stats
        listen_addr = {bouncer.host}
        admin_users = pgbouncer
        auth_type = md5
        auth_file = {bouncer.auth_path}
        listen_port = {bouncer.port}
        logfile = {bouncer.log_path}
        auth_dbname = postgres
    """

    with (
        bouncer.run_with_config(config),
        pytest.raises(psycopg.OperationalError, match="password authentication failed"),
        bouncer.run_with_config(config),
    ):
        bouncer.sql(
            query="select version()",
            user="stats",
            password="stats",
            dbname="postgres",
        )


@pytest.mark.skipif("WINDOWS", reason="Windows does not have SIGHUP")
def test_auth_query_works_with_configured_users(bouncer):
    """
    Check that when a user is configured with per-user options, but missing from auth_file
    pgBouncer will still attempt to valididate passwords if auth_query is configured.
    """

    config = f"""
        [databases]
        postgres = host={bouncer.pg.host} port={bouncer.pg.port}
        [pgbouncer]
        auth_query = SELECT usename, passwd FROM pg_shadow where usename = $1
        auth_user = pswcheck
        stats_users = stats
        listen_addr = {bouncer.host}
        admin_users = pgbouncer
        auth_type = md5
        auth_file = {bouncer.auth_path}
        listen_port = {bouncer.port}
        logfile = {bouncer.log_path}
        auth_dbname = postgres
        pool_mode = session
        [users]
        puser1 = pool_mode=statement
    """

    # As a sanity check, make sure that a user with a password in auth_file cannot run transactions
    # while configured to be in statement pooling mode
    with (
        bouncer.run_with_config(config),
        pytest.raises(psycopg.OperationalError),
        bouncer.log_contains(
            "closing because: transaction blocks not allowed in statement pooling mode"
        ),
    ):
        bouncer.sql(
            query="begin",
            user="puser1",
            password="foo",
            dbname="postgres",
        )

    config = f"""
        [databases]
        postgres = host={bouncer.pg.host} port={bouncer.pg.port}
        [pgbouncer]
        auth_query = SELECT usename, passwd FROM pg_shadow where usename = $1
        auth_user = pswcheck
        stats_users = stats
        listen_addr = {bouncer.host}
        admin_users = pgbouncer
        auth_type = md5
        auth_file = {bouncer.auth_path}
        listen_port = {bouncer.port}
        logfile = {bouncer.log_path}
        auth_dbname = postgres
        pool_mode = session
        [users]
        stats = pool_mode=statement
    """

    # While pgbouncer is set to use session mode by default, the stats user
    # is set to use statement pooling. pgBouncer should fail to allow a begin
    # statement while in statement pooling mode, but still be able to authenticate
    # using auth_query.
    with (
        bouncer.run_with_config(config),
        pytest.raises(psycopg.OperationalError),
        bouncer.log_contains(
            "closing because: transaction blocks not allowed in statement pooling mode"
        ),
    ):
        bouncer.sql(
            query="begin",
            user="stats",
            password="stats",
            dbname="postgres",
        )


@pytest.mark.skipif("WINDOWS", reason="Windows does not have SIGHUP")
def test_auth_query_logs_server_error(
    bouncer,
):
    """
    Check that when the auth_query response has an error, pgbouncer logs
    the error message provided by postgres.
    """

    config = f"""
        [databases]
        postgres = auth_query='SELECT usename, passwd FROM not_pg_shadow where usename = $1'\
            host={bouncer.pg.host} port={bouncer.pg.port}
        [pgbouncer]
        auth_query = SELECT 1
        auth_user = pswcheck
        stats_users = stats
        listen_addr = {bouncer.host}
        admin_users = pgbouncer
        auth_type = md5
        auth_file = {bouncer.auth_path}
        listen_port = {bouncer.port}
        logfile = {bouncer.log_path}
        auth_dbname = postgres
    """

    with (
        bouncer.log_contains('"not_pg_shadow" does not exist'),
        bouncer.run_with_config(config),
        pytest.raises(psycopg.OperationalError, match="bouncer config error"),
    ):
        bouncer.sql(
            query="select version()",
            user="stats",
            password="stats",
            dbname="postgres",
        )


@pytest.mark.skipif("WINDOWS", reason="Windows does not have SIGHUP")
@pytest.mark.md5
def test_auth_dbname_works_fine(
    bouncer,
):
    """
    Check that we handle correctly all positive cases of auth_dbname usage
    """

    config = f"""
        [databases]
        postgres_authdb1 = host={bouncer.pg.host} port={bouncer.pg.port} dbname=postgres auth_dbname=postgres
        postgres_authdb2 = host={bouncer.pg.host} port={bouncer.pg.port} dbname=postgres auth_dbname=postgres
        pgbouncer2pgbpouncer = host={bouncer.host} port={bouncer.port} dbname=pgbouncer auth_dbname=postgres_authdb2
        pgbouncer2pgbpouncer_global = host={bouncer.host} port={bouncer.port} dbname=pgbouncer
        postgres_test = host={bouncer.host} port={bouncer.port}
        * = host={bouncer.pg.host} port={bouncer.pg.port} auth_dbname=postgres
        [pgbouncer]
        auth_query = SELECT usename, passwd FROM pg_shadow where usename = $1
        auth_user = pswcheck
        stats_users = stats
        listen_addr = {bouncer.host}
        admin_users = pgbouncer
        auth_type = md5
        auth_file = {bouncer.auth_path}
        listen_port = {bouncer.port}
        logfile = {bouncer.log_path}
        auth_dbname = postgres_authdb1
    """

    with bouncer.run_with_config(config):
        # The client connects to pgbouncer (admin DB) using userlist.txt file match
        bouncer.sql(
            query="show stats", user="pgbouncer", password="fake", dbname="pgbouncer"
        )

        # The client connects to pgbouncer (admin DB) using auth_query, pgbouncer must
        # use postgres_authdb1 as an auth DB, that defined in [pgbouncer] section
        bouncer.sql(
            query="show stats", user="stats", password="stats", dbname="pgbouncer"
        )

        # The client connects to pgbouncer2pgbpouncer DB which redirects
        # to pgbouncer (admin DB) itself, pgbouncer must use postgres_authdb2, which
        # is defined in the database definition
        bouncer.sql(
            query="show stats",
            user="stats",
            password="stats",
            dbname="pgbouncer2pgbpouncer",
        )

        # The client connects to pgbouncer2pgbpouncer_global DB which redirects
        # to pgbouncer (admin DB) itself, pgbouncer must use postgres_authdb1, which
        # is defined in [pgbouncer] section
        bouncer.sql(
            query="show stats",
            user="stats",
            password="stats",
            dbname="pgbouncer2pgbpouncer_global",
        )

        # The client connects to admin DB directly
        # pgbouncer must use postgres_authdb1, which is defined in [pgbouncer] section
        bouncer.sql(
            query="show stats", user="stats", password="stats", dbname="pgbouncer"
        )

        # The client connects to postgres DB that matches with autodb
        # pgbouncer must use postgres_authdb1, which is defined in [pgbouncer] section
        bouncer.test(user="stats", password="stats", dbname="postgres")


def test_hba_leak(bouncer):
    """
    Don't actually check if HBA auth works, but check that it doesn't leak
    memory when using the feature.
    """
    bouncer.write_ini(f"auth_type = hba")
    bouncer.write_ini(f"auth_hba_file = hba_test.rules")

    bouncer.admin("reload")

    bouncer.write_ini(f"auth_type = trust")

    bouncer.admin("reload")

    bouncer.write_ini(f"auth_type = hba")

    bouncer.admin("reload")
    bouncer.admin("reload")


async def test_change_server_password_reconnect(bouncer, pg):
    bouncer.default_db = "p4"
    bouncer.admin(f"set default_pool_size=1")
    bouncer.admin(f"set pool_mode=transaction")
    try:
        # good password, opens connection
        bouncer.test()
        pg.sql("ALTER USER puser1 PASSWORD 'bar'")
        # works fine because server connection is still open
        bouncer.test()
        with bouncer.transaction() as cur1:
            # Claim the connection
            cur1.execute("select 1")
            # Because of our fast client closure on server auth failures (see
            # kill_pool_logins), we should only have one connection failing at
            # the postgres side. But we should still have 3 failing at the
            # pgbouncer side.
            with (
                pg.log_contains(r"password authentication failed", times=1),
                bouncer.log_contains(
                    r"closing because: password authentication failed for user", times=4
                ),
            ):
                result1 = bouncer.atest()
                result2 = bouncer.atest()
                result3 = bouncer.atest()

                # Mark the old connection as dirty
                bouncer.admin("reconnect")
                # Trigger new connection creation
                bouncer.admin(f"set default_pool_size=2")
                with pytest.raises(
                    psycopg.OperationalError, match="password authentication failed"
                ):
                    await result1
                with pytest.raises(
                    psycopg.OperationalError, match="password authentication failed"
                ):
                    await result2
                with pytest.raises(
                    psycopg.OperationalError, match="password authentication failed"
                ):
                    await result3
                await asyncio.sleep(3)
    finally:
        pg.sql("ALTER USER puser1 PASSWORD 'foo'")


async def test_change_server_password_server_lifetime(bouncer, pg):
    bouncer.default_db = "p4"
    bouncer.admin(f"set default_pool_size=1")
    bouncer.admin(f"set pool_mode=transaction")
    bouncer.admin(f"set server_lifetime=1")
    try:
        # good password, opens connection
        bouncer.test()
        pg.sql("ALTER USER puser1 PASSWORD 'bar'")
        # wait until server disconnect
        await asyncio.sleep(3)

        # Because of our fast client closure on server auth failures (see
        # kill_pool_logins), we should only have one connection failing at
        # the postgres side. But we should still have 3 failing at the
        # pgbouncer side.
        with (
            pg.log_contains(r"password authentication failed", times=1),
            bouncer.log_contains(
                r"closing because: password authentication failed for user", times=4
            ),
        ):
            result1 = bouncer.atest()
            result2 = bouncer.atest()
            result3 = bouncer.atest()

            with pytest.raises(psycopg.OperationalError):
                await result1
            with pytest.raises(psycopg.OperationalError):
                await result2
            with pytest.raises(psycopg.OperationalError):
                await result3
            await asyncio.sleep(3)
    finally:
        pg.sql("ALTER USER puser1 PASSWORD 'foo'")


@pytest.mark.skipif("MACOS", reason="SSL tests are broken on OSX in CI #1031")
@pytest.mark.skipif("WINDOWS", reason="Windows does not have SIGHUP")
@pytest.mark.skipif(not TLS_SUPPORT, reason="pgbouncer is built without TLS support")
def test_client_hba_cert(bouncer, cert_dir):
    root = cert_dir / "TestCA1" / "ca.crt"
    key = cert_dir / "TestCA1" / "sites" / "01-localhost.key"
    cert = cert_dir / "TestCA1" / "sites" / "01-localhost.crt"

    bouncer.write_ini(f"client_tls_key_file = {key}")
    bouncer.write_ini(f"client_tls_cert_file = {cert}")
    bouncer.write_ini(f"client_tls_ca_file = {root}")
    bouncer.write_ini(f"client_tls_sslmode = require")
    bouncer.write_ini(f"auth_type = hba")
    bouncer.write_ini(
        f"auth_query = SELECT usename, passwd FROM pg_shadow where usename = $1"
    )
    bouncer.write_ini(f"auth_user = pswcheck")
    bouncer.write_ini(f"auth_file = {bouncer.auth_path}")
    bouncer.write_ini(f"auth_hba_file = pgbouncer_hba.conf")
    bouncer.write_ini(f"auth_ident_file = pgident.conf")

    bouncer.admin("reload")

    client_key = cert_dir / "TestCA1" / "sites" / "04-pgbouncer.acme.org.key"
    client_cert = cert_dir / "TestCA1" / "sites" / "04-pgbouncer.acme.org.crt"

    # The client connects to p0x using a client certificate with CN=pgbouncer.acme.org.
    # hba_eval returns the following line:
    #    hostssl p0x    all        0.0.0.0/0               cert    map=test
    # where "test" map is defined in pgident.conf as
    #    test            pgbouncer.acme.org      someuser
    #    test            pgbouncer.acme.org      anotheruser
    # hence the test succeeds.
    bouncer.psql_test(
        dbname="p0x",
        host="localhost",
        user="someuser",
        sslmode="verify-full",
        sslkey=client_key,
        sslcert=client_cert,
        sslrootcert=root,
    )

    bouncer.pg.sql("create user anotheruser with login;")

    # The client connects to p0x using a client certificate with CN=pgbouncer.acme.org.
    # hba_eval returns the following line:
    #    hostssl p0x    all        0.0.0.0/0               cert    map=test
    # where "test" map is defined in pgident.conf as
    #    test            pgbouncer.acme.org      someuser
    #    test            pgbouncer.acme.org      anotheruser
    # hence the test succeeds.
    bouncer.psql_test(
        dbname="p0x",
        host="localhost",
        user="anotheruser",
        sslmode="verify-full",
        sslkey=client_key,
        sslcert=client_cert,
        sslrootcert=root,
    )

    # The client connects to p0x using a client certificate with CN=pgbouncer.acme.org.
    # hba_eval returns the following line:
    #    hostssl p0x    all        0.0.0.0/0               cert    map=test
    # where "test" map is defined in pgident.conf as
    #    test            pgbouncer.acme.org      someuser
    #    test            pgbouncer.acme.org      anotheruser
    # the username 'bouncer' does not match any mapped pg-username.
    # hence the test fails.
    with (
        pytest.raises(
            subprocess.CalledProcessError,
        ),
        bouncer.log_contains(
            "p0x/bouncer@127.0.0.1:43544 ident map: test does not have a match"
        ),
    ):
        bouncer.psql_test(
            dbname="p0x",
            host="localhost",
            user="bouncer",
            sslmode="verify-full",
            sslkey=client_key,
            sslcert=client_cert,
            sslrootcert=root,
        )

    client_key = cert_dir / "TestCA1" / "sites" / "02-bouncer.key"
    client_cert = cert_dir / "TestCA1" / "sites" / "02-bouncer.crt"

    # The client connects to p0 using a client certificate with CN=bouncer.
    # hba_eval returns the following line:
    #    hostssl p0              bouncer         0.0.0.0/0               cert
    # CN expected in map is "bouncer" which matches the CN in the client cert
    # hence the test succeeds.
    bouncer.psql_test(
        dbname="p0",
        host="localhost",
        user="bouncer",
        sslmode="verify-full",
        sslkey=client_key,
        sslcert=client_cert,
        sslrootcert=root,
    )

    # The client connects to p0y using a client certificate with CN=bouncer.
    # hba_eval returns the following line:
    #    hostssl p0y             all             0.0.0.0/0               cert    map=test2
    # where
    #   test2           bouncer                 all
    #   test2           pgbouncer.acme.org      "anotheruser"
    # test2 mapping allows any client with CN="bouncer" to connect using any user name.
    # Hence the test succeeds.
    bouncer.psql_test(
        dbname="p0y",
        host="localhost",
        user="someuser",
        sslmode="verify-full",
        sslkey=client_key,
        sslcert=client_cert,
        sslrootcert=root,
    )

    client_key = cert_dir / "TestCA1" / "sites" / "04-pgbouncer.acme.org.key"
    client_cert = cert_dir / "TestCA1" / "sites" / "04-pgbouncer.acme.org.crt"

    # The client connects to p0y using a client certificate with CN=pgbouncer.acme.org.
    # hba_eval returns the following line:
    #    hostssl p0y             all             0.0.0.0/0               cert    map=test2
    # where
    #   test2           bouncer                 all
    #   test2           pgbouncer.acme.org      "anotheruser"
    # for CN=pgbouncer.acme.org, test2 allows to use anotheruser. Hence the test fails.

    with (
        pytest.raises(
            subprocess.CalledProcessError,
        ),
        bouncer.log_contains(
            "p0y/someuser@127.0.0.1:39712 ident map: test2 does not have a match"
        ),
    ):
        bouncer.psql_test(
            dbname="p0y",
            host="localhost",
            user="someuser",
            sslmode="verify-full",
            sslkey=client_key,
            sslcert=client_cert,
            sslrootcert=root,
        )

    # The client connects to p0y using a client certificate with CN=pgbouncer.acme.org.
    # hba_eval returns the following line:
    #    hostssl p0y             all             0.0.0.0/0               cert    map=test2
    # where
    #   test2           bouncer                 all
    #   test2           pgbouncer.acme.org      "anotheruser"
    # for CN=pgbouncer.acme.org, test2 allows to use anotheruser. Hence the test succeeds.

    bouncer.psql_test(
        dbname="p0y",
        host="localhost",
        user="anotheruser",
        sslmode="verify-full",
        sslkey=client_key,
        sslcert=client_cert,
        sslrootcert=root,
    )


@pytest.mark.skipif("WINDOWS", reason="Windows does not have peer authentication")
def test_peer_auth_ident_map(bouncer):
    cur_user = getpass.getuser()

    ident_conf_file = bouncer.config_dir / "ident.conf"
    hba_conf_file = bouncer.config_dir / "hba.conf"

    with open(ident_conf_file, "w") as f:
        f.write(f"mymap {cur_user} postgres\n")
        f.write(f"mymap {cur_user} someuser\n")

    with open(hba_conf_file, "w") as f:
        f.write(f"local   all  all peer map=mymap")

    bouncer.write_ini(f"auth_type = hba")
    bouncer.write_ini(
        f"auth_query = SELECT usename, passwd FROM pg_shadow where usename = $1"
    )
    bouncer.write_ini(f"auth_user = pswcheck")
    bouncer.write_ini(f"auth_file = {bouncer.auth_path}")
    bouncer.write_ini(f"auth_hba_file = {hba_conf_file}")
    bouncer.write_ini(f"auth_ident_file = {ident_conf_file}")

    bouncer.admin("reload")

    bouncer.psql_test(
        dbname="p0y",
        host=f"{bouncer.admin_host}",
        user="postgres",
    )

    bouncer.psql_test(
        dbname="p0y",
        host=f"{bouncer.admin_host}",
        user="someuser",
    )

    with (
        pytest.raises(
            subprocess.CalledProcessError,
        ),
        bouncer.log_contains(
            "p0y/bouncer@unix(6202):10202 ident map mymap cannot be matched"
        ),
    ):
        bouncer.psql_test(
            dbname="p0y",
            host=f"{bouncer.admin_host}",
            user="bouncer",
        )

    with open(ident_conf_file, "w") as f:
        f.write(f"mymap {cur_user} all")

    bouncer.admin("reload")

    bouncer.psql_test(
        dbname="p0",
        host=f"{bouncer.admin_host}",
        user="bouncer",
    )


async def test_auth_user_trust_auth_without_auth_file_set(bouncer) -> None:
    """
    This is a regression test for issue #1116, using the SET command
    """
    bouncer.admin("set auth_user='pswcheck_not_in_auth_file'")
    bouncer.admin("set auth_type='trust'")
    with (
        bouncer.conn(
            dbname="p7a",
            user="pswcheck_not_in_auth_file",
        ) as cn,
        cn.cursor() as cur,
    ):
        cur.execute("select 1")


def test_auth_user_trust_auth_without_auth_file_reload(bouncer) -> None:
    """
    This is a regression test for issue #1116, using the RELOAD command
    """
    config = f"""
        [databases]
        postgres = host={bouncer.pg.host} dbname=postgres port={bouncer.pg.port} min_pool_size=2

        [pgbouncer]
        listen_addr = {bouncer.host}
        listen_port = {bouncer.port}
        auth_type = trust
        auth_user = pswcheck_not_in_auth_file
        auth_dbname = postgres
        admin_users = pgbouncer
        logfile = {bouncer.log_path}
        auth_file = {bouncer.auth_path}
    """

    with (
        bouncer.run_with_config(config),
        bouncer.conn(
            dbname="postgres",
            user="postgres",
        ) as cn,
        cn.cursor() as cur,
    ):
        cur.execute("select 1")


def test_auth_user_at_db_level_trust_auth_without_auth_file_reload(bouncer) -> None:
    """
    This is a regression test for issue #1116, when auth_user was set at the
    database level
    """
    config = f"""
        [databases]
        postgres = host={bouncer.pg.host} dbname=postgres port={bouncer.pg.port} min_pool_size=2 auth_user=pswcheck_not_in_auth_file

        [pgbouncer]
        listen_addr = {bouncer.host}
        listen_port = {bouncer.port}
        auth_type = trust
        auth_dbname = postgres
        admin_users = pgbouncer
        logfile = {bouncer.log_path}
        auth_file = {bouncer.auth_path}
    """

    with (
        bouncer.run_with_config(config),
        bouncer.conn(
            dbname="postgres",
            user="pswcheck_not_in_auth_file",
        ) as cn,
        cn.cursor() as cur,
    ):
        cur.execute("select 1")


def test_auth_user_with_same_forced_user(bouncer):
    """
    Check that the pgbouncer correctly handles multiple credentials with the
    same name with a global auth_user (isue #1103).
    """

    config = f"""
        [databases]
        * = host={bouncer.pg.host} port={bouncer.pg.port} user=postgres min_pool_size=2
        [pgbouncer]
        listen_addr = {bouncer.host}
        listen_port = {bouncer.port}
        auth_type = trust
        auth_user = postgres
        auth_dbname = postgres
        admin_users = pgbouncer
        logfile = {bouncer.log_path}
        auth_file = {bouncer.auth_path}
    """

    with bouncer.run_with_config(config):
        # Let's get an error "no such user"
        with pytest.raises(psycopg.OperationalError, match="no such user"):
            bouncer.conn(dbname="dummydb2", user="dummyuser2", password="dummypswd2")
        # Let's wait a few seconds for the janitor to kick in and crash pgbouncer
        time.sleep(2)
        # Now we will try to connect with OK parameters
        with (
            bouncer.conn(dbname="p3", user="postgres", password="asdasd") as cn,
            cn.cursor() as cur,
        ):
            cur.execute("select 1")


def test_auth_user_at_db_level_with_same_forced_user(bouncer):
    """
    Check that the pgbouncer correctly handles multiple credentials with the
    same name with auth_user for the specific database (isue #1103).
    """

    config = f"""
        [databases]
        * = host={bouncer.pg.host} port={bouncer.pg.port} auth_user=postgres user=postgres min_pool_size=2
        [pgbouncer]
        listen_addr = {bouncer.host}
        listen_port = {bouncer.port}
        auth_type = trust
        auth_dbname = postgres
        admin_users = pgbouncer
        logfile = {bouncer.log_path}
        auth_file = {bouncer.auth_path}
    """

    with bouncer.run_with_config(config):
        # Let's get an error "no such user"
        with pytest.raises(psycopg.OperationalError, match="no such user"):
            bouncer.conn(dbname="dummydb2", user="dummyuser2", password="dummypswd2")
        # Let's wait a few seconds for the janitor to kick in and crash pgbouncer
        time.sleep(2)
        # Now we will try to connect with OK parameters
        with (
            bouncer.conn(dbname="p3", user="postgres", password="asdasd") as cn,
            cn.cursor() as cur,
        ):
            cur.execute("select 1")


@pytest.mark.skipif("WINDOWS", reason="Windows does not have SIGHUP")
def test_auth_query_no_set_commands(bouncer, pg):
    """
    Test that SET commands from client variables are not sent over the
    auth_query connection. This prevents unauthenticated clients from
    potentially affecting the auth_query execution via track_extra_parameters.
    """
    # Create a custom auth query that will fail if search_path is set incorrectly
    # We'll use a function that checks current_setting('search_path')
    pg.sql("""
        CREATE OR REPLACE FUNCTION auth_check_search_path(username TEXT)
        RETURNS TABLE(usename name, passwd text) AS $$
        BEGIN
            -- This auth query will fail if search_path contains 'malicious_schema'
            IF current_setting('search_path') LIKE '%malicious_schema%' THEN
                RAISE EXCEPTION 'malicious search_path detected in auth query';
            END IF;
            RETURN QUERY SELECT u.usename, u.passwd FROM pg_shadow u WHERE u.usename = username;
        END;
        $$ LANGUAGE plpgsql SECURITY DEFINER;
    """)

    config = f"""
        [databases]
        postgres = host={bouncer.pg.host} port={bouncer.pg.port} auth_query='SELECT * FROM auth_check_search_path($1)'
        [pgbouncer]
        auth_query = SELECT * FROM auth_check_search_path($1)
        auth_user = pswcheck
        stats_users = stats
        listen_addr = {bouncer.host}
        admin_users = pgbouncer
        auth_type = md5
        auth_file = {bouncer.auth_path}
        listen_port = {bouncer.port}
        logfile = {bouncer.log_path}
        auth_dbname = postgres
        track_extra_parameters = search_path
    """

    try:
        with bouncer.run_with_config(config):
            # Connect with a malicious search_path in the startup parameters
            # With the fix, this should succeed because SET commands are not sent
            # over the auth_query connection
            # Without the fix, this would cause the auth query to fail
            bouncer.sql(
                query="SELECT 1",
                user="stats",
                password="stats",
                dbname="postgres",
                options="-c search_path=malicious_schema,public",
            )
    finally:
        pg.sql("DROP FUNCTION IF EXISTS auth_check_search_path(TEXT)")


@pytest.mark.md5
@pytest.mark.skipif(
    "psycopg.pq.version() < 180000", reason="libpq 18+ required for protocol 3.2"
)
def test_auth_query_protocol_negotiation(bouncer, pg):
    """
    Test that protocol version negotiation works correctly with auth_query.
    This is a regression test for GitHub issue #1459 where clients connecting
    with protocol version 3.2 would receive duplicate NegotiateProtocolVersion
    messages when auth_query was needed.

    The bug occurred because decide_startup_pool() sends the
    NegotiateProtocolVersion message, but when auth_query is needed, the
    startup packet would be reprocessed after auth_query completes, potentially
    calling decide_startup_pool() again and sending a duplicate message.
    """
    bouncer.default_db = "authdb"
    bouncer.admin("set auth_type='md5'")

    # First, kill all server connections to ensure a cold pool. This is
    # important because the bug only manifests when auth_query needs to
    # actually run (first connection), not when user is already cached.
    bouncer.admin("reconnect authdb")

    # If the bug is present, this will fail with
    # "received duplicate protocol negotiation message"
    bouncer.sql(
        "SELECT 1",
        dbname="authdb",
        user="someuser",
        password="anypasswd",
        max_protocol_version="3.2",
    )


@pytest.mark.skipif("WINDOWS", reason="We do not expect to support ldap on Windows")
@pytest.mark.skipif(not LDAP_SUPPORT, reason="pgbouncer is built without LDAP support")
def test_ldap_auth(bouncer_with_openldap):
    openldap = bouncer_with_openldap.ldap
    # 1 test "simple bind"
    hba_conf_file = bouncer_with_openldap.config_dir / "ldap_hba.conf"
    with open(hba_conf_file, "w") as f:
        f.write(
            "host all ldapuser1 0.0.0.0/0 ldap ldapserver=127.0.0.1 "
            f'ldapport={openldap.ldap_port} ldapprefix="uid=" '
            f'ldapsuffix=",dc=example,dc=net"\n'
        )
    bouncer_with_openldap.write_ini(f"auth_type = hba")
    bouncer_with_openldap.write_ini(f"auth_hba_file = {hba_conf_file}")
    bouncer_with_openldap.admin("reload")
    # The first LDAP bind in PgBouncer's process is slow on macOS (a one-time
    # resolver cost; later binds reuse it and are fast), enough to exceed the
    # default 3s connect_timeout. Give just this first login extra time.
    bouncer_with_openldap.test(user="ldapuser1", password="secret1", connect_timeout=30)
    # 2 test "search+bind"
    with open(hba_conf_file, "w") as f:
        f.write(
            f'host all ldapuser1 0.0.0.0/0 ldap ldapserver=127.0.0.1 ldapport={openldap.ldap_port} ldapbasedn="dc=example,dc=net"'
        )
    bouncer_with_openldap.admin("reload")
    bouncer_with_openldap.test(user="ldapuser1", password="secret1")
    # 3 test "multiple servers"
    with open(hba_conf_file, "w") as f:
        f.write(
            f'host all ldapuser1 0.0.0.0/0 ldap ldapserver=127.0.0.1 ldapport={openldap.ldap_port} ldapbasedn="dc=example,dc=net"'
        )
    bouncer_with_openldap.admin("reload")
    bouncer_with_openldap.test(user="ldapuser1", password="secret1")
    # 4 test "LDAP URLs"
    with open(hba_conf_file, "w") as f:
        f.write(
            f'host all ldapuser1 0.0.0.0/0 ldap ldapurl="ldap://127.0.0.1:{openldap.ldap_port}/dc=example,dc=net?uid?sub"'
        )
    bouncer_with_openldap.admin("reload")
    bouncer_with_openldap.test(user="ldapuser1", password="secret1")
    # 5 test "ldapsearchattribute"
    with open(hba_conf_file, "w") as f:
        f.write(
            f"host all ldapuser1 0.0.0.0/0 ldap ldapserver=127.0.0.1 ldapport={openldap.ldap_port} "
            f'ldapbasedn="dc=example,dc=net" ldapsearchattribute=uid'
        )
    bouncer_with_openldap.admin("reload")
    bouncer_with_openldap.test(user="ldapuser1", password="secret1")
    # 6 test "search filters"
    with open(hba_conf_file, "w") as f:
        f.write(
            f"host all ldapuser1 0.0.0.0/0 ldap ldapserver=127.0.0.1 ldapport={openldap.ldap_port} "
            f'ldapbasedn="dc=example,dc=net" ldapsearchfilter="uid=$username"'
        )
    bouncer_with_openldap.admin("reload")
    bouncer_with_openldap.test(user="ldapuser1", password="secret1")
    # 7 test "search filters in LDAP URLs"
    with open(hba_conf_file, "w") as f:
        f.write(
            f"host all ldapuser1 0.0.0.0/0 ldap "
            f'ldapurl="ldap://127.0.0.1:{openldap.ldap_port}/dc=example,dc=net??sub?(|(uid=$username)(mail=$username))"'
        )
    bouncer_with_openldap.admin("reload")
    bouncer_with_openldap.test(user="ldapuser1", password="secret1")
    # 8 test ldaps
    # 8.1 test "search filters in LDAP URLs"
    with open(hba_conf_file, "w") as f:
        f.write(
            f"host all ldapuser1 0.0.0.0/0 ldap "
            f'ldapurl="ldaps://127.0.0.1:{openldap.ldaps_port}/dc=example,dc=net??sub?(|(uid=$username)(mail=$username))"'
        )
    bouncer_with_openldap.admin("reload")
    bouncer_with_openldap.test(user="ldapuser1", password="secret1")
    # 8.2 test "simple bind"
    with open(hba_conf_file, "w") as f:
        f.write(
            "host all ldapuser1 0.0.0.0/0 ldap ldapserver=127.0.0.1 "
            f'ldapport={openldap.ldap_port} ldapprefix="uid=" '
            f'ldapsuffix=",dc=example,dc=net" ldaptls=1\n'
        )
    bouncer_with_openldap.admin("reload")
    bouncer_with_openldap.test(user="ldapuser1", password="secret1")
    # 8.3 test "search+bind"
    with open(hba_conf_file, "w") as f:
        f.write(
            f'host all ldapuser1 0.0.0.0/0 ldap ldapserver=127.0.0.1 ldapport={openldap.ldap_port} ldapbasedn="dc=example,dc=net" ldaptls=1'
        )
    bouncer_with_openldap.admin("reload")
    bouncer_with_openldap.test(user="ldapuser1", password="secret1")
    # 8.4 test "LDAP URLs"
    with open(hba_conf_file, "w") as f:
        f.write(
            f'host all ldapuser1 0.0.0.0/0 ldap ldapurl="ldaps://127.0.0.1:{openldap.ldaps_port}/dc=example,dc=net?uid?sub"'
        )
    bouncer_with_openldap.admin("reload")
    bouncer_with_openldap.test(user="ldapuser1", password="secret1")
    # 8.5 test "search filters in LDAP URLs"
    with open(hba_conf_file, "w") as f:
        f.write(
            f"host all ldapuser1 0.0.0.0/0 ldap ldapserver=127.0.0.1 ldapport={openldap.ldap_port} "
            f'ldapbasedn="dc=example,dc=net" ldapsearchfilter="uid=$username" ldaptls=1'
        )
    bouncer_with_openldap.admin("reload")
    bouncer_with_openldap.test(user="ldapuser1", password="secret1")
    # 8.6 test ldaps with normal ldap port, connection failed
    with open(hba_conf_file, "w") as f:
        f.write(
            f"host all ldapuser1 0.0.0.0/0 ldap "
            f'ldapurl="ldaps://127.0.0.1:{openldap.ldap_port}/dc=example,dc=net??sub?(|(uid=$username)(mail=$username))"'
        )
    bouncer_with_openldap.admin("reload")
    with pytest.raises(psycopg.OperationalError, match="connection failed"):
        bouncer_with_openldap.test(user="ldapuser1", password="secret1")
    # 8.7 test ldap with ldaptls=1 with ldap ssl port, connection failed, compared with 8.2
    with open(hba_conf_file, "w") as f:
        f.write(
            "host all ldapuser1 0.0.0.0/0 ldap ldapserver=127.0.0.1 "
            f'ldapport={openldap.ldaps_port} ldapprefix="uid=" '
            f'ldapsuffix=",dc=example,dc=net" ldaptls=1\n'
        )
    bouncer_with_openldap.admin("reload")
    with pytest.raises(psycopg.OperationalError, match="connection failed"):
        bouncer_with_openldap.test(user="ldapuser1", password="secret1")
    # 8.8 test ldap with ldaps:// and ldaptls=1 both set with ldap port, connection failed
    with open(hba_conf_file, "w") as f:
        f.write(
            f"host all ldapuser1 0.0.0.0/0 ldap "
            f'ldapurl="ldaps://127.0.0.1:{openldap.ldaps_port}/dc=example,dc=net??sub?(|(uid=$username)(mail=$username))" ldaptls=1'
        )
    bouncer_with_openldap.admin("reload")
    with pytest.raises(psycopg.OperationalError, match="connection failed"):
        bouncer_with_openldap.test(user="ldapuser1", password="secret1")
    # 8.9 test ldap with ldaps:// and ldaptls=1 both set with ldap ssl port, connection failed
    with open(hba_conf_file, "w") as f:
        f.write(
            f"host all ldapuser1 0.0.0.0/0 ldap "
            f'ldapurl="ldaps://127.0.0.1:{openldap.ldap_port}/dc=example,dc=net??sub?(|(uid=$username)(mail=$username))" ldaptls=1'
        )
    bouncer_with_openldap.admin("reload")
    with pytest.raises(psycopg.OperationalError, match="connection failed"):
        bouncer_with_openldap.test(user="ldapuser1", password="secret1")
    # 9 test "hba format"
    with open(hba_conf_file, "w") as f:
        f.write(
            f'host all ldapuser1 0.0.0.0/0 ldap ldapserver=127.0.0.1 "ldapport"={openldap.ldap_port} '
            f'ldapbasedn="dc=example,dc=net" ,ldapsearchfilter="uid=$username"'
        )
    bouncer_with_openldap.admin("reload")
    bouncer_with_openldap.test(user="ldapuser1", password="secret1")
    # 10 test ldap auth_type
    bouncer_with_openldap.write_ini(f"auth_type = ldap")
    bouncer_with_openldap.write_ini(
        f'auth_ldap_options = ldapurl="ldap://127.0.0.1:{openldap.ldap_port}/dc=example,dc=net?uid?sub"'
    )
    bouncer_with_openldap.admin("reload")
    bouncer_with_openldap.test(user="ldapuser1", password="secret1")
    # 11 test ldap auth_type with very long dn
    bouncer_with_openldap.write_ini(f"auth_type = ldap")
    bouncer_with_openldap.write_ini(
        f'auth_ldap_options = ldapurl="ldap://127.0.0.1:{openldap.ldap_port}/dc=example,dc=net?uid?sub"'
    )
    bouncer_with_openldap.admin("reload")
    bouncer_with_openldap.test(user="ldapuser2", password="secret2")


def test_client_login_count(bouncer):
    bouncer.admin(f"set auth_type='plain'")

    def get_client_login_count():
        stats = bouncer.admin("SHOW STATS", row_factory=psycopg.rows.dict_row)
        p3_stats = next(s for s in stats if s["database"] == "p3")
        assert p3_stats is not None
        return p3_stats["total_client_login_count"]

    # Successful auth should increase counter
    bouncer.test(dbname="p3", user="puser1", password="foo")
    bouncer.test(dbname="p3", user="puser1", password="foo")
    bouncer.test(dbname="p3", user="puser1", password="foo")
    assert get_client_login_count() == 3

    # Failed auth should not increase counter
    with pytest.raises(
        psycopg.OperationalError, match="password authentication failed"
    ):
        bouncer.test(dbname="p3", user="puser1", password="wrong")
    assert get_client_login_count() == 3


async def test_auth_query_login_large_packets(bouncer):
    """Login via auth_query works when auth packets exceed the small pkt_buf.

    This is the trickiest variant of the large-packet login path: with
    auth_query pgbouncer pauses the client after the StartupMessage, runs the
    query on a server connection, and then resumes and re-processes the same
    StartupMessage. Shrinking pkt_buf below both the startup and password sizes
    forces both packets through the dynamic packet buffering path, so it checks
    that the V2/V3 framing is tracked correctly across that pause/resume. The
    password itself is fetched from pg_shadow by the auth_query rather than the
    auth_file.
    """
    bouncer.write_ini("auth_type = plain")
    bouncer.write_ini("auth_user = pswcheck")
    bouncer.write_ini(
        "auth_query = SELECT usename, passwd FROM pg_shadow where usename = $1"
    )
    bouncer.write_ini("pkt_buf = 75")
    await bouncer.restart()

    bouncer.test(user="longpass", password=LONG_PASSWORD)
    with pytest.raises(psycopg.OperationalError, match="authentication failed"):
        bouncer.test(user="longpass", password="X" + LONG_PASSWORD)
