"""AuthenticationSASLFinal must be sent in the same write as AuthenticationOk.

PostgreSQL does not flush AUTH_REQ_SASL_FIN on its own (see sendAuthRequest()
in src/backend/libpq/auth.c). It sends AuthenticationSASLFinal together with
AuthenticationOk, ParameterStatus, BackendKeyData and ReadyForQuery, and
PgBouncer does the same.

These tests do a SCRAM-SHA-256 login over TLS by hand. SSL_read() returns the
data of at most one TLS record, so a single recv() after the SASLResponse shows
whether PgBouncer put AuthenticationSASLFinal and AuthenticationOk into the
same record. This does not depend on timing or on how TCP splits the data.
"""

import base64
import hashlib
import hmac
import os
import socket
import ssl
import struct

import pytest

from .utils import ENABLE_VALGRIND, TEST_DIR, TLS_SUPPORT, WINDOWS, Bouncer

if not TLS_SUPPORT:
    pytest.skip(allow_module_level=True)

# Like test_ssl_eof.py: tests with a raw Python TLS client crash the pytest
# worker in the Windows CI. test_ssl.py still covers SCRAM over TLS there.
if WINDOWS:
    pytest.skip(allow_module_level=True)

AUTH_REQ_OK = 0
AUTH_REQ_SASL = 10
AUTH_REQ_SASL_CONT = 11
AUTH_REQ_SASL_FIN = 12

USER = "bouncer"
PASSWORD = "zzzz"

# PgBouncer is much slower under valgrind, see QueryRunner in utils.py
SOCKET_TIMEOUT = 20 if ENABLE_VALGRIND else 10


@pytest.fixture
async def bouncer_tls(pg, tmp_path, cert_dir):
    bouncer_tls = Bouncer(
        pg, tmp_path / "bouncer", base_ini_path=TEST_DIR / "ssl" / "test.ini"
    )
    key = cert_dir / "TestCA1" / "sites" / "01-localhost.key"
    cert = cert_dir / "TestCA1" / "sites" / "01-localhost.crt"
    bouncer_tls.write_ini(f"client_tls_key_file = {key}")
    bouncer_tls.write_ini(f"client_tls_cert_file = {cert}")
    bouncer_tls.write_ini("client_tls_sslmode = require")
    bouncer_tls.write_ini("auth_type = scram-sha-256")
    await bouncer_tls.start()
    yield bouncer_tls
    await bouncer_tls.cleanup()


class PgWire:
    """Minimal frontend side of the PostgreSQL protocol over TLS."""

    def __init__(self, host, port):
        raw = socket.create_connection((host, port), timeout=SOCKET_TIMEOUT)
        raw.sendall(struct.pack("!ii", 8, 80877103))  # SSLRequest
        assert raw.recv(1) == b"S"
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        self.sock = ctx.wrap_socket(raw)
        self.buf = b""

    def close(self):
        # PgBouncer may already have closed the connection, for example after
        # an ErrorResponse. Don't let that hide the real test failure.
        try:
            self.sock.sendall(b"X" + struct.pack("!i", 4))  # Terminate
        except OSError:
            pass
        finally:
            self.sock.close()

    def send(self, msg_type, payload):
        self.sock.sendall(msg_type + struct.pack("!i", len(payload) + 4) + payload)

    def recv_record(self):
        """Return the plaintext of exactly one TLS record."""
        data = self.sock.recv(65536)
        assert data, "connection closed by PgBouncer"
        return data

    def read_message(self):
        while True:
            if len(self.buf) >= 5:
                length = struct.unpack("!i", self.buf[1:5])[0]
                if len(self.buf) >= 1 + length:
                    msg_type = self.buf[:1]
                    payload = self.buf[5 : 1 + length]
                    self.buf = self.buf[1 + length :]
                    return msg_type, payload
            self.buf += self.recv_record()


def parse_messages(data):
    """Split a byte string into (type, payload) tuples."""
    messages = []
    while data:
        assert len(data) >= 5, f"incomplete message header: {data!r}"
        length = struct.unpack("!i", data[1:5])[0]
        assert len(data) >= 1 + length, "message split across TLS records"
        messages.append((data[:1], data[5 : 1 + length]))
        data = data[1 + length :]
    return messages


def auth_code(msg):
    msg_type, payload = msg
    assert msg_type == b"R", f"expected an authentication message, got {msg}"
    return struct.unpack("!i", payload[:4])[0]


def scram_login_first_record(bouncer, dbname):
    """Do a SCRAM-SHA-256 login over TLS.

    Return all messages that arrive in the first TLS record after the
    SASLResponse, and the AuthenticationSASLFinal payload that a correct
    server signature gives.
    """
    conn = PgWire(bouncer.host, bouncer.port)
    try:
        params = f"user\0{USER}\0database\0{dbname}\0\0".encode()
        startup = struct.pack("!i", 196608) + params
        conn.sock.sendall(struct.pack("!i", len(startup) + 4) + startup)

        msg = conn.read_message()
        assert auth_code(msg) == AUTH_REQ_SASL
        assert b"SCRAM-SHA-256" in msg[1]

        client_nonce = base64.b64encode(os.urandom(18)).decode()
        client_first_bare = f"n=,r={client_nonce}"
        client_first = ("n,," + client_first_bare).encode()
        conn.send(
            b"p",
            b"SCRAM-SHA-256\0" + struct.pack("!i", len(client_first)) + client_first,
        )

        msg = conn.read_message()
        assert auth_code(msg) == AUTH_REQ_SASL_CONT
        server_first = msg[1][4:].decode()
        attrs = dict(item.split("=", 1) for item in server_first.split(","))
        assert attrs["r"].startswith(client_nonce)

        salted = hashlib.pbkdf2_hmac(
            "sha256", PASSWORD.encode(), base64.b64decode(attrs["s"]), int(attrs["i"])
        )
        client_key = hmac.digest(salted, b"Client Key", "sha256")
        stored_key = hashlib.sha256(client_key).digest()
        server_key = hmac.digest(salted, b"Server Key", "sha256")
        client_final_without_proof = f"c=biws,r={attrs['r']}"
        auth_message = (
            f"{client_first_bare},{server_first},{client_final_without_proof}".encode()
        )
        client_signature = hmac.digest(stored_key, auth_message, "sha256")
        proof = bytes(a ^ b for a, b in zip(client_key, client_signature))
        client_final = (
            client_final_without_proof + ",p=" + base64.b64encode(proof).decode()
        )

        # Nothing may be left over from earlier records, otherwise the next
        # recv() would not show the first record after the SASLResponse.
        assert conn.buf == b""
        conn.send(b"p", client_final.encode())

        messages = parse_messages(conn.recv_record())

        server_signature = hmac.digest(server_key, auth_message, "sha256")
        expected_final = b"v=" + base64.b64encode(server_signature)
        return messages, expected_final
    finally:
        conn.close()


def test_sasl_final_and_auth_ok_in_one_record(bouncer_tls):
    """SASLFinal, AuthenticationOk and ReadyForQuery arrive in one TLS record.

    The first login is done while the pool has no welcome message yet
    (wait_for_welcome), so PgBouncer must first connect to the server. The
    second login uses the cached welcome message.
    """
    for login in ("new pool", "cached welcome message"):
        messages, expected_final = scram_login_first_record(bouncer_tls, "p1")
        assert auth_code(messages[0]) == AUTH_REQ_SASL_FIN, login
        assert messages[0][1][4:] == expected_final, f"{login}: bad server signature"
        assert len(messages) >= 2, (
            f"{login}: AuthenticationSASLFinal was sent in a TLS record of its "
            "own, without AuthenticationOk"
        )
        assert auth_code(messages[1]) == AUTH_REQ_OK, login
        assert messages[-1] == (b"Z", b"I"), f"{login}: no ReadyForQuery in the record"


def test_sasl_final_dropped_when_login_fails_after_scram(bouncer_tls):
    """A login that fails after SCRAM gets only the ErrorResponse.

    The SCRAM exchange succeeds, but finish_client_login() refuses the
    disabled database. PgBouncer then discards the queued
    AuthenticationSASLFinal in disconnect_client_sqlstate() and sends only the
    error. Under valgrind this also checks that the queued message is freed.
    """
    bouncer_tls.admin("disable p1")
    messages, _ = scram_login_first_record(bouncer_tls, "p1")
    assert messages[0][0] == b"E", f"expected an ErrorResponse, got {messages}"
    assert b'database "p1" is disabled' in messages[0][1]
    assert all(m[0] != b"R" for m in messages), messages
