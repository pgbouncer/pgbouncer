import random
import time

import psycopg
import pytest
from psycopg import pq, sql
from psycopg.rows import dict_row

from .utils import LIBPQ_SUPPORTS_PIPELINING, LINUX, PKT_BUF_SIZE, USE_SUDO


def test_prepared_statement(bouncer):
    bouncer.admin(f"set pool_mode=transaction")
    prepared_query = "SELECT 1"
    with bouncer.cur() as cur1, bouncer.cur() as cur2:
        # prepare query on server 1 and client 1
        cur1.execute(prepared_query, prepare=True)
        # Run the prepared query again on same server and client
        cur1.execute(prepared_query)
        with cur2.connection.transaction():
            # Claim server 1 with client 2
            cur2.execute("SELECT 2")
            # Client 1 now runs the prepared query, and it's automatically
            # prepared on server 2
            cur1.execute(prepared_query)
            # Client 2 now prepares the same query that was already
            # prepared on server 1. And PgBouncer reuses that already
            # prepared query for this different client.
            cur2.execute(prepared_query, prepare=True)


def test_prepared_statement_params(bouncer):
    bouncer.admin(f"set pool_mode=transaction")
    prepared_query = "SELECT %s"
    with bouncer.cur() as cur1, bouncer.cur() as cur2:
        # prepare query on server 1 and client 1
        cur1.execute(prepared_query, params=(1,), prepare=True)
        # Run the prepared query again on same server and client
        cur1.execute(prepared_query, params=(1,))
        with cur2.connection.transaction():
            # Claim server 1 with client 2
            cur2.execute("SELECT 2")
            # Client 1 now runs the prepared query, and it's automatically
            # prepared on server 2
            cur1.execute(prepared_query, params=(1,))
            # Client 2 now prepares the same query that was already
            # prepared on server 1. And PgBouncer reuses that already
            # prepared query for this different client.
            cur2.execute(prepared_query, params=(1,), prepare=True)


@pytest.mark.parametrize("command", ["DISCARD ALL", "DEALLOCATE ALL"])
def test_discard_or_deallocate_all(bouncer, command):
    """
    Client sends a "DEALLOCATE ALL" command (or "DISCARD ALL", which has the
    same effect). pgbouncer recognizes it and resets the client's prepared
    statement cache. This scenario is implemented with raw libpq calls to
    bypass psycopg's special DISCARD ALL handling.
    """
    bouncer.admin(f"set pool_mode=transaction")
    with bouncer.conn() as conn1, bouncer.conn() as conn2:
        # prepare and execute query on client 1
        result = conn1.pgconn.prepare(b"mystmt", b"SELECT 1")
        assert result.status == pq.ExecStatus.COMMAND_OK

        result = conn1.pgconn.exec_prepared(b"mystmt", ())
        assert result.status == pq.ExecStatus.TUPLES_OK
        assert result.get_value(0, 0) == b"1"

        # prepare and execute query on client 2
        result = conn2.pgconn.prepare(b"mystmt", b"SELECT 2")
        assert result.status == pq.ExecStatus.COMMAND_OK

        result = conn2.pgconn.exec_prepared(b"mystmt", ())
        assert result.status == pq.ExecStatus.TUPLES_OK
        assert result.get_value(0, 0) == b"2"

        # execute DISCARD / DEALLOCATE ALL on client 1
        result = conn1.pgconn.exec_(command.encode("utf-8"))
        assert result.status == pq.ExecStatus.COMMAND_OK

        # Execute the prepared query again on client 2
        result = conn2.pgconn.exec_prepared(b"mystmt", ())
        assert result.status == pq.ExecStatus.TUPLES_OK
        assert result.get_value(0, 0) == b"2"

        # Confirm that the prepared query is not available anymore on
        # client 1
        with bouncer.log_contains("prepared statement did not exist"):
            result = conn1.pgconn.exec_prepared(b"mystmt", ())
        assert result.status == pq.ExecStatus.FATAL_ERROR
        assert (
            b"prepared statement did not exist" in result.error_message
            or b"server closed the connection unexpectedly" in result.error_message
        )


def test_parse_larger_than_pkt_buf(bouncer):
    long_string = "1" * PKT_BUF_SIZE * 10
    prepared_query = "SELECT '" + long_string + "'"
    with bouncer.cur() as cur1:
        result = cur1.execute(prepared_query, prepare=True).fetchone()[0]
        assert result == long_string


def test_bind_larger_than_pkt_buf(bouncer):
    long_string = "1" * PKT_BUF_SIZE * 10
    prepared_query = "SELECT %s::text"
    with bouncer.cur() as cur1:
        result = cur1.execute(
            prepared_query, params=(long_string,), prepare=True
        ).fetchone()[0]
        assert result == long_string


# The 4x larger than pkt_buf amount is special, because if the extra_packets
# buffer becomes larger than that it will be freed.
# (see sbuf_process_pending in  sbuf.c)
def test_parse_larger_than_pkt_buf_but_smaller_than_4x(bouncer):
    long_string = "1" * PKT_BUF_SIZE * 2
    prepared_query = "SELECT '" + long_string + "'"
    with bouncer.cur() as cur1:
        result = cur1.execute(prepared_query, prepare=True).fetchone()[0]
        assert result == long_string


def test_bind_larger_than_pkt_buf_but_smaller_than_4x(bouncer):
    long_string = "1" * PKT_BUF_SIZE * 2
    prepared_query = "SELECT %s::text"
    with bouncer.cur() as cur1:
        result = cur1.execute(
            prepared_query, params=(long_string,), prepare=True
        ).fetchone()[0]
        assert result == long_string


# In one of the initial implementation of prepared statement support there was
# a bug, that if a varcache change was needed, then the callback would not be
# called again correctly later.
def test_parse_larger_than_pkt_buf_with_varcache_change(bouncer):
    long_string = "1" * PKT_BUF_SIZE * 10
    prepared_query = "SELECT '" + long_string + "'"
    with bouncer.cur(dbname="varcache_change") as cur1:
        result = cur1.execute(prepared_query, prepare=True).fetchone()[0]
        assert result == long_string


def test_evict_statement_cache(bouncer):
    bouncer.admin(f"set max_prepared_statements=1")
    with bouncer.cur() as cur:
        for i in range(5):
            prepared_query = f"SELECT '{i}'"
            result = cur.execute(prepared_query, prepare=True).fetchone()[0]
            assert result == str(i)

        n_statements = cur.execute(
            "SELECT count(*) FROM pg_prepared_statements"
        ).fetchone()[0]
        assert n_statements == 1

        bouncer.admin(f"set max_prepared_statements=5")
        for i in range(5, 10):
            prepared_query = f"SELECT '{i}'"
            result = cur.execute(prepared_query, prepare=True).fetchone()[0]
            assert result == str(i)

        n_statements = cur.execute(
            "SELECT count(*) FROM pg_prepared_statements"
        ).fetchone()[0]
        assert n_statements == 5

        bouncer.admin(f"set max_prepared_statements=2")

        n_statements = cur.execute(
            "SELECT count(*) FROM pg_prepared_statements"
        ).fetchone()[0]
        assert n_statements == 5

        result = cur.execute("SELECT '10'", prepare=True).fetchone()[0]
        assert result == "10"

        n_statements = cur.execute(
            "SELECT count(*) FROM pg_prepared_statements"
        ).fetchone()[0]
        assert n_statements == 2

        # Test behaviour when disabling prepared statement handling
        bouncer.admin(f"set max_prepared_statements=0")

        # Since we disabled prepared statement handling, this should now fail
        # because we forward the client its prepared statement name to the
        # server and the server doesn't know about that name.
        with pytest.raises(psycopg.errors.InvalidSqlStatementName):
            cur.execute("SELECT '10'", prepare=True)

        # While setting the cache size to 0 disables prepared statement
        # handling completely, but it doesn't clear any of existing caches.
        # Preferably we would clear the existing caches, but that's not easy to
        # implement. Right now we only evict statements from the cache when we
        # insert into a cache, and since we disabled prepared statement
        # handling we never insert into a cache.
        n_statements = cur.execute(
            "SELECT count(*) FROM pg_prepared_statements"
        ).fetchone()[0]
        assert n_statements == 2


@pytest.mark.skipif("not LIBPQ_SUPPORTS_PIPELINING")
def test_evict_statement_cache_pipeline_failure(bouncer):
    bouncer.admin(f"set max_prepared_statements=1")

    with bouncer.conn() as conn, conn.pipeline() as p:
        curs = [conn.cursor() for _ in range(4)]
        curs[0].execute("SELECT 1", prepare=True)
        curs[1].execute("bad query", prepare=True)
        with pytest.raises(psycopg.errors.SyntaxError):
            p.sync()
        assert curs[0].fetchall() == [(1,)]
        curs[0].execute("SELECT 1", prepare=True)
        p.sync()
        assert curs[0].fetchall() == [(1,)]


@pytest.mark.skipif("not LIBPQ_SUPPORTS_PIPELINING")
def test_prepared_statement_pipeline(bouncer):
    # Prepare query on the server connection and then disconnect again
    prepared_query = "SELECT 1"
    with bouncer.cur() as cur:
        result = cur.execute(prepared_query, prepare=True).fetchone()[0]
        assert result == 1

    # Try with a prepared query first and a unprepared query second
    with bouncer.conn() as conn, conn.pipeline():
        curs = [conn.cursor() for _ in range(4)]
        curs[0].execute("SELECT 2", prepare=True)
        curs[1].execute(prepared_query, prepare=True)
        curs[2].execute("SELECT 3")
        curs[3].execute(prepared_query, prepare=True)
        assert curs[0].fetchall() == [(2,)]
        assert curs[1].fetchall() == [(1,)]
        assert curs[2].fetchall() == [(3,)]
        assert curs[3].fetchall() == [(1,)]

    # Try with a unprepared query first and a prepared query second
    with bouncer.conn() as conn, conn.pipeline(), conn.cursor() as cur:
        curs = [conn.cursor() for _ in range(4)]
        curs[0].execute("SELECT 2", prepare=True)
        curs[1].execute(prepared_query, prepare=True)
        curs[2].execute("SELECT 3")
        curs[3].execute(prepared_query, prepare=True)
        assert curs[0].fetchall() == [(2,)]
        assert curs[1].fetchall() == [(1,)]
        assert curs[2].fetchall() == [(3,)]
        assert curs[3].fetchall() == [(1,)]


@pytest.mark.skipif("not LIBPQ_SUPPORTS_PIPELINING")
@pytest.mark.timeout(300)
def test_prepared_statement_pipeline_stress(bouncer):
    max_pipeline_length = 10
    max_prepared_stmt = 100
    n_iterations = 100
    max_prepared_statements = max_prepared_stmt * 2 // 3
    size_of_param = 512
    bouncer.admin(f"set max_prepared_statements={max_prepared_statements}")

    for pipeline_length in range(max_pipeline_length):
        # Try with a prepared query first and a unprepared query second
        with bouncer.conn() as conn, conn.pipeline():
            curs = [conn.cursor() for _ in range(pipeline_length)]
            for _ in range(n_iterations):
                for i in range(pipeline_length):
                    stmt_id = random.randint(1, max_prepared_stmt)
                    curs[i].execute(
                        sql.SQL("SELECT %s, %s::text as {}").format(
                            sql.Identifier(f"s{stmt_id}")
                        ),
                        params=(i, str(i).zfill(size_of_param)),
                        prepare=True,
                    )
                for i in range(pipeline_length):
                    assert curs[i].fetchall() == [(i, str(i).zfill(size_of_param))]


def test_describe_non_existent_prepared_statement(bouncer):
    bouncer.admin(f"set max_prepared_statements=100")

    with bouncer.conn() as conn:
        result = conn.pgconn.describe_prepared(b"doesnotexist")
        assert result.status == pq.ExecStatus.FATAL_ERROR
        assert b"server closed the connection unexpectedly" in result.error_message


# libpq before PG17 does not support sending Close messages
@pytest.mark.skipif("psycopg.pq.version() < 170000")
@pytest.mark.skipif(
    "psycopg.__version__ < '3.2.0'",
    reason="Debian oldstable doesn't support a version of psycopg with 'close_prepared' support",
)
def test_close_prepared_statement(bouncer):
    with bouncer.conn() as conn:
        result = conn.pgconn.prepare(b"test", b"SELECT 1")
        assert result.status == pq.ExecStatus.COMMAND_OK
        result = conn.pgconn.close_prepared(b"test")
        assert result.status == pq.ExecStatus.COMMAND_OK
        # closing a non-existent prepared statement should not raise an error
        result = conn.pgconn.close_prepared(b"test")
        assert result.status == pq.ExecStatus.COMMAND_OK
        # ensure that the prepared statement is actually closed by trying to
        # describe it.
        result = conn.pgconn.describe_prepared(b"test")
        assert result.status == pq.ExecStatus.FATAL_ERROR


def collect_pipeline_results(pgconn, max_results=20):
    """Collect the pipeline result statuses, up to and including the sync.

    None means the current command has no more results. The limit makes a
    missing result fail the test instead of hang it.
    """
    statuses = []
    for _ in range(max_results):
        result = pgconn.get_result()
        if result is None:
            continue
        statuses.append(result.status)
        if result.status == pq.ExecStatus.PIPELINE_SYNC:
            return statuses
    raise AssertionError(f"no pipeline sync after {max_results} results: {statuses}")


# libpq before PG17 does not support sending Close messages
@pytest.mark.skipif("psycopg.pq.version() < 170000")
@pytest.mark.skipif(
    "psycopg.__version__ < '3.2.0'",
    reason="Debian oldstable doesn't support a version of psycopg with 'close_prepared' support",
)
@pytest.mark.skipif("not LIBPQ_SUPPORTS_PIPELINING")
@pytest.mark.timeout(60)
def test_close_batched_with_reused_parse(bouncer):
    """Close in a batch with a Parse that PgBouncer answers itself.

    PgBouncer sends nothing to the server for a Close, or for a Parse of a
    query that is already prepared. It makes both replies itself. The client
    must get them in the order that it asked for.
    """
    bouncer.admin("set max_prepared_statements=100")

    with bouncer.conn() as conn:
        pgconn = conn.pgconn

        # Prepare the query on the server link. PgBouncer then answers the
        # Parse below and does not forward it.
        result = pgconn.prepare(b"a", b"SELECT 1")
        assert result.status == pq.ExecStatus.COMMAND_OK

        pgconn.enter_pipeline_mode()
        pgconn.send_prepare(b"b", b"SELECT 1")
        pgconn.send_close_prepared(b"a")
        pgconn.pipeline_sync()

        assert collect_pipeline_results(pgconn) == [
            pq.ExecStatus.COMMAND_OK,
            pq.ExecStatus.COMMAND_OK,
            pq.ExecStatus.PIPELINE_SYNC,
        ]
        pgconn.exit_pipeline_mode()

        # The connection must still work. A wrong order breaks it permanently.
        result = pgconn.exec_(b"SELECT 2")
        assert result.status == pq.ExecStatus.TUPLES_OK
        assert result.get_value(0, 0) == b"2"


# libpq before PG17 does not support sending Close messages
@pytest.mark.skipif("psycopg.pq.version() < 170000")
@pytest.mark.skipif(
    "psycopg.__version__ < '3.2.0'",
    reason="Debian oldstable doesn't support a version of psycopg with 'close_prepared' support",
)
@pytest.mark.skipif("not LIBPQ_SUPPORTS_PIPELINING")
@pytest.mark.timeout(60)
def test_close_batched_with_evicting_parse(bouncer):
    """Close in a batch with a Parse that evicts a statement.

    A Parse into a full cache makes PgBouncer send its own Close to the server
    and discard the CloseComplete. The discard must not delay the CloseComplete
    that the client waits for.
    """
    bouncer.admin("set max_prepared_statements=1")

    with bouncer.conn() as conn:
        pgconn = conn.pgconn

        result = pgconn.prepare(b"a", b"SELECT 1")
        assert result.status == pq.ExecStatus.COMMAND_OK

        pgconn.enter_pipeline_mode()
        # A different query. PgBouncer forwards this Parse, which fills the
        # cache above its limit of one.
        pgconn.send_prepare(b"b", b"SELECT 2")
        pgconn.send_close_prepared(b"a")
        pgconn.pipeline_sync()

        assert collect_pipeline_results(pgconn) == [
            pq.ExecStatus.COMMAND_OK,
            pq.ExecStatus.COMMAND_OK,
            pq.ExecStatus.PIPELINE_SYNC,
        ]
        pgconn.exit_pipeline_mode()

        result = pgconn.exec_(b"SELECT 3")
        assert result.status == pq.ExecStatus.TUPLES_OK
        assert result.get_value(0, 0) == b"3"


def test_statement_name_longer_than_pkt_buf(bouncer):
    name = b"a" * PKT_BUF_SIZE * 4

    with bouncer.conn() as conn:
        result = conn.pgconn.prepare(name, b"SELECT $1::text")
        assert result.status == pq.ExecStatus.COMMAND_OK
        result = conn.pgconn.describe_prepared(name)
        assert result.status == pq.ExecStatus.COMMAND_OK
        result = conn.pgconn.exec_prepared(name, (b"abc",))
        assert result.status == pq.ExecStatus.TUPLES_OK
        assert result.get_value(0, 0) == b"abc"

        if psycopg.pq.version() >= 170000 and psycopg.__version__ >= "3.2.0":
            # libpq before PG17 does not support sending Close messages
            # Debian oldstable does not package psycopg with 'close_prepared'
            result = conn.pgconn.close_prepared(name)
            assert result.status == pq.ExecStatus.COMMAND_OK
            # Ensure that the close was successful
            result = conn.pgconn.describe_prepared(name)
            assert result.status == pq.ExecStatus.FATAL_ERROR


@pytest.mark.skipif("not LIBPQ_SUPPORTS_PIPELINING")
def test_prepared_statement_pipeline_error(bouncer):
    # Prepare query on the server connection and then disconnect again
    prepared_query = "SELECT 1"
    with bouncer.cur() as cur:
        result = cur.execute(prepared_query, prepare=True).fetchone()[0]
        assert result == 1

    # Make sure queue is cleared after error
    with bouncer.conn() as conn, conn.pipeline() as p, conn.cursor() as cur:
        cur.execute("SELECT aaaa")
        with pytest.raises(
            psycopg.errors.UndefinedColumn, match='column "aaaa" does not exist'
        ):
            p.sync()
        cur.execute(prepared_query, prepare=True)
        assert cur.fetchall() == [(1,)]


@pytest.mark.skipif("not LIBPQ_SUPPORTS_PIPELINING")
def test_prepared_statement_pipeline_error_delayed_sync(bouncer):
    # Prepare query on the server connection and then disconnect again
    prepared_query = "SELECT 1"
    with bouncer.cur() as cur:
        result = cur.execute(prepared_query, prepare=True).fetchone()[0]
        assert result == 1

    # Make sure queue is fully cleared until Sync on error, even future
    # messages that have not yet been received by PgBouncer (including the Sync
    # itself)
    with bouncer.conn() as conn, conn.pipeline() as p, conn.cursor() as cur:
        cur.execute("SELECT aaaa")
        time.sleep(0.1)

        with pytest.raises(
            psycopg.errors.UndefinedColumn, match='column "aaaa" does not exist'
        ):
            cur.execute("SELECT 123")

        with pytest.raises(psycopg.errors.PipelineAborted):
            cur.fetchall()

        p.sync()

        cur.execute(prepared_query, prepare=True)
        assert cur.fetchall() == [(1,)]


def test_prepared_failed_prepare(bouncer):
    with bouncer.cur() as cur:
        with pytest.raises(psycopg.errors.UndefinedTable):
            cur.execute("SELECT * FROM doesnotexistyet", prepare=True)
        cur.execute("CREATE TABLE doesnotexistyet (a int)")
        cur.execute("SELECT * FROM doesnotexistyet", prepare=True)
        cur.execute("DROP TABLE doesnotexistyet")


@pytest.mark.skipif("not LIBPQ_SUPPORTS_PIPELINING")
def test_prepared_failed_prepare_pipeline(bouncer):
    with bouncer.conn() as conn, conn.pipeline() as p, conn.cursor() as cur:
        cur.execute("SELECT 1", prepare=True)
        cur.execute("SELECT * FROM doesnotexistyet", prepare=True)
        with pytest.raises(psycopg.errors.UndefinedTable):
            # Either of these two commands might fail due to timing
            # differences, usually it's the sync. If the execute fails we
            # still want it to sync though.
            try:
                cur.execute("SELECT 2", prepare=True)
            finally:
                p.sync()
        cur.execute("SELECT 1", prepare=True)
        p.sync()
        cur.execute("SELECT 2", prepare=True)
        p.sync()
        cur.execute("CREATE TABLE doesnotexistyet (a int)")
        cur.execute("SELECT * FROM doesnotexistyet", prepare=True)
        p.sync()
        cur.execute("DROP TABLE doesnotexistyet")


def test_prepared_disallow_name_reuse(bouncer):
    with bouncer.conn() as conn:
        result = conn.pgconn.prepare(b"test", b"SELECT 1")
        assert result.status == pq.ExecStatus.COMMAND_OK
        with bouncer.log_contains("prepared statement 'test' was already prepared"):
            result = conn.pgconn.prepare(b"test", b"SELECT 1")
            assert result.status == pq.ExecStatus.FATAL_ERROR


# This reproduces a bug that was found by running the JDBC test suite. We would
# only remove old data from the packet buffer when the amount of unparsed data
# was less than SMALL_PACKET_SIZE bytes left in the buffer. This meant that if
# we had a prepared statement larger than that it would loop ininitely. Now we
# remove old data from the buffer whenever the callback reports that it needs
# more data.
@pytest.mark.skipif("not LIBPQ_SUPPORTS_PIPELINING")
def test_pipeline_with_half_pkt_buf_prepare(bouncer):
    long_string1 = "1" * (PKT_BUF_SIZE // 2)
    long_string2 = "2" * (PKT_BUF_SIZE // 2)

    with bouncer.conn() as conn:
        conn.pgconn.enter_pipeline_mode()
        conn.pgconn.send_prepare(b"p1", f"SELECT 'a{long_string1}'".encode())
        conn.pgconn.send_prepare(b"p2", f"SELECT 'b{long_string2}'".encode())
        conn.pgconn.pipeline_sync()

        assert conn.pgconn.get_result().status == pq.ExecStatus.COMMAND_OK
        assert conn.pgconn.get_result() is None
        assert conn.pgconn.get_result().status == pq.ExecStatus.COMMAND_OK
        assert conn.pgconn.get_result() is None
        assert conn.pgconn.get_result().status == pq.ExecStatus.PIPELINE_SYNC
        conn.pgconn.exit_pipeline_mode()


# This reproduces a bug that was found by running the JDBC test suite. The
# problem was that when we could not fit the entire prepare massage in pkt_buf
# anymore, but there was some data in the buffer that was not yet sent then
# PgBouncer would loop infinitely. Now we flush already parsed messages from
# the buffer, when the parsing of the next packet informs that it needs more
# data to do so.
@pytest.mark.skipif("not LIBPQ_SUPPORTS_PIPELINING")
def test_pipeline_flushes_on_full_pkt_buf(bouncer):
    query = b"SELECT 1"

    # We want to construct a Parse packet that is exactly the size of pkt_buf,
    # so we don't trigger the logic to use the callback buffering logic, but do
    # need the whole sbuf buffer to be available. So let's calculate the exact
    # length of the statement name that we need to make this happen.
    size_type = 1  # 'P'
    size_length = 4  # int32
    size_query = len(query) + 1  # +1 for the null terminator
    size_param_count = 2  # int16
    size_non_statement_name = size_type + size_length + size_query + size_param_count

    # So now we construct a statement name that makes all this add up pkt_buf
    # (-1 for null terminator of the statement name)
    statement_name = b"p" * (PKT_BUF_SIZE - size_non_statement_name - 1)

    with bouncer.conn() as conn:
        conn.pgconn.enter_pipeline_mode()
        # First send a tiny packet to use some space in the sbuf, Flush is used
        # arbitrarily since it only takes 5 bytes
        conn.pgconn.send_flush_request()

        conn.pgconn.send_prepare(statement_name, query)
        conn.pgconn.pipeline_sync()

        assert conn.pgconn.get_result().status == pq.ExecStatus.COMMAND_OK
        assert conn.pgconn.get_result() is None
        assert conn.pgconn.get_result().status == pq.ExecStatus.PIPELINE_SYNC
        conn.pgconn.exit_pipeline_mode()


# This resolves a bug where we would incorrectly release a server connection
# even though there were still requests in flight. This was causing a weird
# errors in Npgsql, because halfway through the second transaction its
# connection could be changed, thus removing any state such as portals.
# The following test reproduces a minimal version of this bug.
# See #714 for the initial report
@pytest.mark.skipif("not LIBPQ_SUPPORTS_PIPELINING")
def test_pause_before_last_sync(bouncer):
    bouncer.admin(f"set pool_mode=transaction")
    with bouncer.conn() as conn1, bouncer.cur() as cur2:
        conn1.pgconn.enter_pipeline_mode()
        conn1.pgconn.send_prepare(b"", b"SELECT $1::text")
        conn1.pgconn.send_query_prepared(b"", [b"a"])
        # This sync triggers a ready for query, which would release the
        # connection (before the fix).
        conn1.pgconn.pipeline_sync()
        # But not before the next commands were forwarded to the server
        # After the fix these commands cause the server to stay linked to the
        # client.
        conn1.pgconn.send_prepare(b"", b"SELECT $1::text")
        conn1.pgconn.flush()

        with cur2.connection.transaction():
            # Sleep a little bit to ensure the server would be released
            # (without the fix).
            time.sleep(2)

            # Then cur2 would claim the server connection that still had
            # commands from conn1 on it.
            cur2.execute("SELECT 1")

            # The execution of the prepared statement command would then open a
            # new connection without the expected prepared query on it
            conn1.pgconn.send_query_prepared(b"", [b"b"])
            conn1.pgconn.pipeline_sync()
            assert conn1.pgconn.get_result().status == pq.ExecStatus.COMMAND_OK
            assert conn1.pgconn.get_result() is None
            assert conn1.pgconn.get_result().status == pq.ExecStatus.TUPLES_OK
            assert conn1.pgconn.get_result() is None
            assert conn1.pgconn.get_result().status == pq.ExecStatus.PIPELINE_SYNC
            assert conn1.pgconn.get_result().status == pq.ExecStatus.COMMAND_OK
            assert conn1.pgconn.get_result() is None
            assert conn1.pgconn.get_result().status == pq.ExecStatus.TUPLES_OK
            assert conn1.pgconn.get_result() is None
            assert conn1.pgconn.get_result().status == pq.ExecStatus.PIPELINE_SYNC


@pytest.mark.skipif("not LINUX", reason="add_latency only supports Linux")
@pytest.mark.skipif("not USE_SUDO")
@pytest.mark.skipif("not LIBPQ_SUPPORTS_PIPELINING")
def test_prepared_statement_pipeline_latency(bouncer, pg):
    with bouncer.conn() as conn1, conn1.pipeline() as p1, pg.add_latency():
        start = time.time()
        num_queries = 7
        curs = [conn1.cursor() for _ in range(num_queries)]
        for i in range(num_queries):
            curs[i].execute(f"SELECT '{i}'", prepare=True)
        p1.sync()

        # Each query takes at least 1 second due to the latency
        # introduced by the add_latency contextmanager. But because of
        # pipelining the latency the whole series of queries should be
        # a lot less.
        end = time.time()
        duration = end - start
        assert duration < num_queries

        # The results should be correct too
        for i in range(num_queries):
            assert curs[i].fetchone()[0] == str(i)


def test_prepared_statement_counters(bouncer):
    bouncer.default_db = "p0"
    bouncer.admin(f"set pool_mode=transaction")

    # Explicitly disable prepared statement support
    bouncer.admin(f"set max_prepared_statements=0")
    with bouncer.cur() as cur:
        with cur.connection.transaction():
            cur.execute("SELECT 1")
            cur.execute("SELECT 1")
            cur.execute("SELECT 1")
        with cur.connection.transaction():
            cur.execute("SELECT 1")
            cur.execute("SELECT 1")
            cur.execute("SELECT 1")

    stats = bouncer.admin("SHOW STATS", row_factory=dict_row)
    p0_stats = next(s for s in stats if s["database"] == "p0")
    # All the prepared statement counters should be 0, as they are not applicable
    assert p0_stats["total_client_parse_count"] == 0
    assert p0_stats["total_server_parse_count"] == 0
    assert p0_stats["total_bind_count"] == 0
    assert p0_stats["avg_client_parse_count"] == 0
    assert p0_stats["avg_server_parse_count"] == 0
    assert p0_stats["avg_bind_count"] == 0

    # Explicitly enable prepared statement support
    bouncer.admin(f"set max_prepared_statements=10")
    prepared_query = "SELECT 1"
    with bouncer.cur() as cur1, bouncer.cur() as cur2:
        # prepare query on server 1 and client 1
        cur1.execute(prepared_query, prepare=True)
        # Run the prepared query twice on same server and client
        cur1.execute(prepared_query)
        cur1.execute(prepared_query)
        with cur2.connection.transaction():
            # Claim server 1 with client 2
            cur2.execute("SELECT 2")
            # Client 1 now runs the prepared query, and it's automatically
            # prepared on server 2
            cur1.execute(prepared_query)
            # Client 2 now prepares the same query that was already
            # prepared on server 1. And PgBouncer reuses that already
            # prepared query for this different client.
            cur2.execute(prepared_query, prepare=True)

    stats = bouncer.admin("SHOW STATS", row_factory=dict_row)
    p0_stats = next(s for s in stats if s["database"] == "p0")
    # 2 prepare=True executions
    assert p0_stats["total_client_parse_count"] == 2
    # server 1 and server 2 have to prepare the query
    assert p0_stats["total_server_parse_count"] == 2
    # 2 executions with prepare=True + 3 re-use executions
    assert p0_stats["total_bind_count"] == 5


STALE_STATEMENT_MESSAGE = b"cached plan must not change result type"


def assert_stale_statement_error(result):
    assert result.status == pq.ExecStatus.FATAL_ERROR
    assert result.error_field(pq.DiagnosticField.SQLSTATE) == b"0A000"
    assert STALE_STATEMENT_MESSAGE in result.error_message


def server_statement_count(conn):
    result = conn.pgconn.exec_(b"SELECT count(*) FROM pg_prepared_statements")
    assert result.status == pq.ExecStatus.TUPLES_OK
    return int(result.get_value(0, 0))


@pytest.fixture
def stale_table(pg, bouncer):
    """A table with one column, which tests alter to make statements stale"""
    bouncer.admin("set pool_mode=transaction")
    pg.sql("DROP TABLE IF EXISTS stale_stmt_table", dbname="p0")
    pg.sql("CREATE TABLE stale_stmt_table AS SELECT 1 AS a", dbname="p0")
    pg.sql("GRANT ALL ON TABLE stale_stmt_table TO PUBLIC", dbname="p0")
    yield b"SELECT * FROM stale_stmt_table"
    pg.sql("DROP TABLE IF EXISTS stale_stmt_table", dbname="p0")


def test_stale_prepared_statement_is_not_reused(bouncer, pg, stale_table):
    """
    When the result type of a prepared statement changes, PostgreSQL throws an
    error for every execution of that statement on that server connection.
    PgBouncer should make sure that this is the same as when clients are
    connected to PostgreSQL directly: Clients that prepare the statement again
    (whether the same or a new client) don't get the stale statement, but get a
    new one.
    """
    with bouncer.conn() as conn1, bouncer.conn() as conn2:
        assert (
            conn1.pgconn.prepare(b"s1", stale_table).status == pq.ExecStatus.COMMAND_OK
        )
        result = conn1.pgconn.exec_prepared(b"s1", ())
        assert result.status == pq.ExecStatus.TUPLES_OK
        assert result.nfields == 1

        pg.sql("ALTER TABLE stale_stmt_table ADD COLUMN b int DEFAULT 2", dbname="p0")

        # The server notices that the statement became stale
        assert_stale_statement_error(conn1.pgconn.exec_prepared(b"s1", ()))

        # A different client that prepares the same query does not get the stale
        # statement
        assert (
            conn2.pgconn.prepare(b"s2", stale_table).status == pq.ExecStatus.COMMAND_OK
        )
        result = conn2.pgconn.exec_prepared(b"s2", ())
        assert result.status == pq.ExecStatus.TUPLES_OK
        assert result.nfields == 2

        # And neither does the first client when it prepares again (this is what
        # clients such as asyncpg do after they get the above error).
        assert (
            conn1.pgconn.prepare(b"s1b", stale_table).status == pq.ExecStatus.COMMAND_OK
        )
        result = conn1.pgconn.exec_prepared(b"s1b", ())
        assert result.status == pq.ExecStatus.TUPLES_OK
        assert result.nfields == 2

        # The statements that the clients prepared are tracked on the server:
        # the stale one, and the new one that is shared by both clients.
        assert server_statement_count(conn2) == 2

        # The stale statement keeps failing for clients that still use it, like
        # it would in PostgreSQL. Using it also closes it on the server.
        assert_stale_statement_error(conn1.pgconn.exec_prepared(b"s1", ()))
        assert server_statement_count(conn2) == 1

        # Closing the stale statement works as usual
        result = conn1.pgconn.exec_(b"SELECT 1")
        assert result.status == pq.ExecStatus.TUPLES_OK


def test_stale_prepared_statement_not_prepared_on_server(bouncer, pg, stale_table):
    """
    A stale statement is not quietly prepared on a server connection that does
    not have it yet. Because the new result type is not what the client expects,
    the client should get an error that makes it prepare the statement again.
    """
    with bouncer.conn() as conn:
        assert (
            conn.pgconn.prepare(b"s1", stale_table).status == pq.ExecStatus.COMMAND_OK
        )
        assert conn.pgconn.exec_prepared(b"s1", ()).nfields == 1

        pg.sql("ALTER TABLE stale_stmt_table ADD COLUMN b int DEFAULT 2", dbname="p0")
        assert_stale_statement_error(conn.pgconn.exec_prepared(b"s1", ()))

        # Make sure that all server connections are new
        bouncer.admin("RECONNECT")

        # Bind
        assert_stale_statement_error(conn.pgconn.exec_prepared(b"s1", ()))
        # Describe
        assert_stale_statement_error(conn.pgconn.describe_prepared(b"s1"))
        # The statement was not prepared on the server
        assert server_statement_count(conn) == 0

        # The connection is still usable, and can prepare the statement again
        assert (
            conn.pgconn.prepare(b"s2", stale_table).status == pq.ExecStatus.COMMAND_OK
        )
        result = conn.pgconn.exec_prepared(b"s2", ())
        assert result.status == pq.ExecStatus.TUPLES_OK
        assert result.nfields == 2


def test_stale_prepared_statement_unrelated_statements(bouncer, pg, stale_table):
    """
    Statements that don't change their result type don't become stale when
    other statements do.
    """
    unchanged = b"SELECT a FROM stale_stmt_table"
    with bouncer.conn() as conn:
        assert (
            conn.pgconn.prepare(b"stale", stale_table).status
            == pq.ExecStatus.COMMAND_OK
        )
        assert (
            conn.pgconn.prepare(b"fine", unchanged).status == pq.ExecStatus.COMMAND_OK
        )
        assert conn.pgconn.exec_prepared(b"stale", ()).nfields == 1
        assert conn.pgconn.exec_prepared(b"fine", ()).nfields == 1

        pg.sql("ALTER TABLE stale_stmt_table ADD COLUMN b int DEFAULT 2", dbname="p0")

        assert_stale_statement_error(conn.pgconn.exec_prepared(b"stale", ()))
        bouncer.admin("RECONNECT")
        assert_stale_statement_error(conn.pgconn.exec_prepared(b"stale", ()))

        # Unchanged statements are prepared on the new server connections like
        # normal
        result = conn.pgconn.exec_prepared(b"fine", ())
        assert result.status == pq.ExecStatus.TUPLES_OK
        assert result.nfields == 1


@pytest.mark.skipif("not LIBPQ_SUPPORTS_PIPELINING")
def test_stale_prepared_statement_pipeline(bouncer, pg, stale_table):
    """
    The error for a stale statement that is not prepared on the server must
    behave like any other error in a pipeline: the commands after it are
    skipped until the next Sync, and then the connection can be used again.
    """
    with bouncer.conn() as conn:
        assert (
            conn.pgconn.prepare(b"s1", stale_table).status == pq.ExecStatus.COMMAND_OK
        )
        assert conn.pgconn.exec_prepared(b"s1", ()).nfields == 1
        pg.sql("ALTER TABLE stale_stmt_table ADD COLUMN b int DEFAULT 2", dbname="p0")
        assert_stale_statement_error(conn.pgconn.exec_prepared(b"s1", ()))
        bouncer.admin("RECONNECT")

        conn.pgconn.enter_pipeline_mode()
        conn.pgconn.send_query_params(b"SELECT 1", None)
        conn.pgconn.send_query_prepared(b"s1", None)
        conn.pgconn.send_query_params(b"SELECT 2", None)
        conn.pgconn.pipeline_sync()
        conn.pgconn.send_query_params(b"SELECT 3", None)
        conn.pgconn.pipeline_sync()

        result = conn.pgconn.get_result()
        assert result.status == pq.ExecStatus.TUPLES_OK
        assert result.get_value(0, 0) == b"1"
        assert conn.pgconn.get_result() is None

        assert_stale_statement_error(conn.pgconn.get_result())
        assert conn.pgconn.get_result() is None

        assert conn.pgconn.get_result().status == pq.ExecStatus.PIPELINE_ABORTED
        assert conn.pgconn.get_result() is None

        assert conn.pgconn.get_result().status == pq.ExecStatus.PIPELINE_SYNC

        result = conn.pgconn.get_result()
        assert result.status == pq.ExecStatus.TUPLES_OK
        assert result.get_value(0, 0) == b"3"
        assert conn.pgconn.get_result() is None
        assert conn.pgconn.get_result().status == pq.ExecStatus.PIPELINE_SYNC
        conn.pgconn.exit_pipeline_mode()
