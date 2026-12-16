import asyncio
import getpass
import re
import subprocess
import time

import psycopg
import pytest

from .utils import (
    FREEBSD,
    LDAP_SUPPORT,
    LONG_PASSWORD,
    MACOS,
    PAM_START_CONFDIR_SUPPORT,
    PAM_SUPPORT,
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


@pytest.mark.skipif(not PAM_SUPPORT, reason="pgbouncer is built without PAM support")
@pytest.mark.skipif(
    not PAM_START_CONFDIR_SUPPORT,
    reason="pgbouncer is built without pam_start_confdir support",
)
def test_pam_negative(bouncer_with_pam):
    """
    Negative test of pgbouncer PAM authentication system

    This test uses the pam_deny.so submodule to execute a basic negative test of
    the pgbouncer PAM system. pam_deny basically just returns "no" to any authentication
    request so we just assume that we are not able to connect.
    """

    pam_config_file = """
auth     required pam_deny.so
account  required pam_deny.so
"""
    bouncer_with_pam.pam.create_pam_service_file(pam_config_file)

    config = f"""
        [databases]
        postgres = auth_query='SELECT usename, passwd FROM pg_shadow where usename = $1'\
            host={bouncer_with_pam.pg.host} port={bouncer_with_pam.pg.port}
        [pgbouncer]
        auth_query = SELECT 1
        auth_user = pswcheck
        stats_users = stats
        listen_addr = {bouncer_with_pam.host}
        admin_users = pgbouncer_with_pam
        auth_type = pam
        auth_file = {bouncer_with_pam.auth_path}
        listen_port = {bouncer_with_pam.port}
        logfile = {bouncer_with_pam.log_path}
        auth_dbname = postgres
        auth_pam_confdir = {bouncer_with_pam.pam.pam_config_dir}
    """
    with (
        bouncer_with_pam.run_with_config(config),
        bouncer_with_pam.log_contains(
            re_string="WARNING pam_authenticate\\(\\) failed: Authentication failure",
            times=1,
        ),
        pytest.raises(
            psycopg.OperationalError, match="FATAL:  PAM authentication failed"
        ),
    ):
        bouncer_with_pam.test(
            user="postgres",
            dbname="postgres",
            password="fakepass",
        )


@pytest.mark.skipif(not PAM_SUPPORT, reason="pgbouncer is built without PAM support")
@pytest.mark.skipif(
    not PAM_START_CONFDIR_SUPPORT,
    reason="pgbouncer is built without pam_start_confdir support",
)
def test_pam_negative_pam_start(bouncer_with_pam):
    """
    Negative test of pam_start execption handling

    Test forces a pam_start_confdir to exit with a non PAM_SUCCESS return code.
    It does this by creating a pam.d directory in the tests temp path, pointing
    pam_start_confdir to this directory, but then not putting a pgbouncer service file
    in the directory.
    """

    # Leave out pam service file to instigate pam_start failure

    config = f"""
        [databases]
        postgres = auth_query='SELECT usename, passwd FROM pg_shadow where usename = $1'\
            host={bouncer_with_pam.pg.host} port={bouncer_with_pam.pg.port}
        [pgbouncer]
        auth_query = SELECT 1
        auth_user = pswcheck
        stats_users = stats
        listen_addr = {bouncer_with_pam.host}
        admin_users = pgbouncer_with_pam
        auth_type = pam
        auth_file = {bouncer_with_pam.auth_path}
        listen_port = {bouncer_with_pam.port}
        logfile = {bouncer_with_pam.log_path}
        auth_dbname = postgres
        auth_pam_confdir = {bouncer_with_pam.pam.pam_config_dir}
    """
    with (
        bouncer_with_pam.run_with_config(config),
        bouncer_with_pam.log_contains(
            re_string="WARNING pam_start\\(\\) failed: Critical error",
            times=1,
        ),
        pytest.raises(
            psycopg.OperationalError, match="FATAL:  PAM authentication failed"
        ),
    ):
        bouncer_with_pam.test(
            user="postgres",
            dbname="postgres",
            password="fakepass",
        )


@pytest.mark.skipif(not PAM_SUPPORT, reason="pgbouncer is built without PAM support")
@pytest.mark.skipif(
    not PAM_START_CONFDIR_SUPPORT,
    reason="pgbouncer is built without pam_start_confdir support",
)
def test_pam_negative_account(bouncer_with_pam):
    """
    Negative test of pam_acct_mgmt execption handling

    Test forces a non PAM_SUCCESS return code from pam_acct_mgmt by setting up the
    pgbouncer pam service to permit all auth but deny all account.
    """
    pam_config_file = """
auth     required pam_permit.so
account  required pam_deny.so
"""
    bouncer_with_pam.pam.create_pam_service_file(pam_config_file)

    config = f"""
        [databases]
        postgres = auth_query='SELECT usename, passwd FROM pg_shadow where usename = $1'\
            host={bouncer_with_pam.pg.host} port={bouncer_with_pam.pg.port}
        [pgbouncer]
        auth_query = SELECT 1
        auth_user = pswcheck
        stats_users = stats
        listen_addr = {bouncer_with_pam.host}
        admin_users = pgbouncer_with_pam
        auth_type = pam
        auth_file = {bouncer_with_pam.auth_path}
        listen_port = {bouncer_with_pam.port}
        logfile = {bouncer_with_pam.log_path}
        auth_dbname = postgres
        auth_pam_confdir = {bouncer_with_pam.pam.pam_config_dir}
    """
    with (
        bouncer_with_pam.run_with_config(config),
        bouncer_with_pam.log_contains(
            "WARNING pam_acct_mgmt\\(\\) failed: Authentication failure"
        ),
        pytest.raises(
            psycopg.OperationalError, match="FATAL:  PAM authentication failed"
        ),
    ):
        bouncer_with_pam.test(
            user="postgres",
            dbname="postgres",
            password="fakepass",
        )


@pytest.mark.skipif(not PAM_SUPPORT, reason="pgbouncer is built without PAM support")
@pytest.mark.skipif(
    not PAM_START_CONFDIR_SUPPORT,
    reason="pgbouncer is built without pam_start_confdir support",
)
def test_pam_positive(bouncer_with_pam):
    """
    Positive test of pgbouncer PAM authentication system

    This test uses the pam_permit.so submodule to execute a basic positive test of
    the pgbouncer PAM system. pam_permit basically just returns "yes" to any authentication
    request so we just assume that we are able to connect.
    """
    pam_config_file = """
auth     required pam_permit.so
account  required pam_permit.so
    """
    bouncer_with_pam.pam.create_pam_service_file(pam_config_file)

    config = f"""
        [databases]
        postgres = auth_query='SELECT usename, passwd FROM pg_shadow where usename = $1'\
            host={bouncer_with_pam.pg.host} port={bouncer_with_pam.pg.port}
        [pgbouncer]
        auth_query = SELECT 1
        auth_user = pswcheck
        stats_users = stats
        listen_addr = {bouncer_with_pam.host}
        admin_users = pgbouncer_with_pam
        auth_type = pam
        auth_file = {bouncer_with_pam.auth_path}
        listen_port = {bouncer_with_pam.port}
        logfile = {bouncer_with_pam.log_path}
        auth_dbname = postgres
        auth_pam_confdir = {bouncer_with_pam.pam.pam_config_dir}
        verbose = 1
    """
    with (
        bouncer_with_pam.run_with_config(config),
        bouncer_with_pam.log_contains(
            "DEBUG pam_auth_worker\\(\\): authentication completed, status=2",
            1,
        ),
    ):
        bouncer_with_pam.test(
            user="postgres",
            dbname="postgres",
            host="localhost",
            password="fakepass",
        )


@pytest.mark.skipif(not PAM_SUPPORT, reason="pgbouncer is built without PAM support")
@pytest.mark.skipif(
    not PAM_START_CONFDIR_SUPPORT,
    reason="pgbouncer is built without pam_start_confdir support",
)
def test_pam_exec(bouncer_with_pam, tmp_path):
    """
    Test PAM auth functionality via pam_exec module

    This test executes fine grained tests of the PAM auth system via the pam_exec.so
    module. This module allows you to use a shell script (or any binary) for authentication.
    In this case we are just validating some of the items that we expect pgbouncer to pass
    from the client to PAM such as username and password.
    """
    pam_exec_script_sh = tmp_path / "pam_exec_script.sh"
    with open(pam_exec_script_sh, "w") as of_pam_exec_script_sh:
        of_pam_exec_script_sh.write("""#! /bin/sh

set -x

read pam_passwd

if [ "$PAM_RUSER" != "" ]; then
    exit 1
elif [ "$PAM_SERVICE" != "pgbouncer" ]; then
    exit 2
elif [ "$PAM_TTY" != "" ]; then
    exit 3
elif [ "$PAM_TYPE" != "auth" ]; then
    exit 4
elif [ "$PAM_RHOST" != "127.0.0.1" ]; then
    exit 5
elif [ "$PAM_USER" != "postgres" ]; then
    exit 6
elif [ "$pam_passwd" != "password3" ]; then
    exit 7
fi
exit 0
""")

    pam_service_file_contents = f"""
auth     required pam_exec.so debug expose_authtok log={tmp_path}/pam.log /bin/sh {pam_exec_script_sh}
account  required pam_permit.so
"""

    bouncer_with_pam.pam.create_pam_service_file(pam_service_file_contents)

    config = f"""
        [databases]
        postgres = auth_query='SELECT usename, passwd FROM pg_shadow where usename = $1'\
            host={bouncer_with_pam.pg.host} port={bouncer_with_pam.pg.port}
        [pgbouncer]
        auth_query = SELECT 1
        auth_user = pswcheck
        stats_users = stats
        listen_addr = {bouncer_with_pam.host}
        admin_users = pgbouncer_with_pam
        auth_type = pam
        auth_file = {bouncer_with_pam.auth_path}
        listen_port = {bouncer_with_pam.port}
        logfile = {bouncer_with_pam.log_path}
        auth_dbname = postgres
        auth_pam_confdir = {bouncer_with_pam.pam.pam_config_dir}
        verbose = 1
    """
    with bouncer_with_pam.run_with_config(config):
        with bouncer_with_pam.log_contains(
            "DEBUG pam_auth_worker\\(\\): authentication completed, status=2",
            1,
        ):
            bouncer_with_pam.test(
                user="postgres",
                dbname="postgres",
                password="password3",
            )

        with (
            bouncer_with_pam.log_contains(
                "WARNING pam_conversation\\(\\): PAM error: /bin/sh failed: exit code 7",
                1,
            ),
            pytest.raises(
                psycopg.OperationalError, match="FATAL:  PAM authentication failed"
            ),
        ):
            bouncer_with_pam.test(
                user="postgres",
                dbname="postgres",
                password="badpassword",
            )
        with (
            bouncer_with_pam.log_contains(
                "WARNING pam_conversation\\(\\): PAM error: /bin/sh failed: exit code 6",
                1,
            ),
            pytest.raises(
                psycopg.OperationalError, match="FATAL:  PAM authentication failed"
            ),
        ):
            bouncer_with_pam.test(
                user="baduser",
                dbname="postgres",
                password="badpassword",
            )
