"""Alert 50 straight after our first ClientHello is the collision too.

The appliance firmware keys its DTLS peers on address and port. When it has
opened its own handshake toward our port, our first ClientHello lands in its
client-role context and draws decode_error. Its own ClientHello may have come
while no socket of ours was open, so the alert is then the only sign of the
collision, and the caller's single immediate retry applies to it as well.
"""

from __future__ import annotations

import logging
import struct

import pytest

from smartthings_local.errors import PeerInitiatedHandshakeError, SessionError
from smartthings_local.protocol import dtls_session
from cryptography.hazmat.primitives.asymmetric import ec

from smartthings_local.protocol._dtls_base import DtlsError, WantRead
from smartthings_local.protocol._dtls_cert import DtlsCertClient
from smartthings_local.protocol._dtls_psk import DtlsPskClient
from smartthings_local.protocol.auth import PskAuth

_IDENTITY = b"\x01" * 16
_KEY = b"k" * 16


def _alert_record(level: int, description: int) -> bytes:
    payload = bytes([level, description])
    return (
        bytes([21]) + b"\xfe\xfd" + struct.pack("!H", 0)
        + (0).to_bytes(6, "big") + struct.pack("!H", len(payload)) + payload
    )


# Both engines share the alert handling in _dtls_base; each is driven here so
# an override in either one is caught.
_ENGINES = {
    "psk": lambda: DtlsPskClient(_IDENTITY, _KEY),
    "cert": lambda: DtlsCertClient([b"\x30"], ec.generate_private_key(ec.SECP256R1())),
}


def _engine(kind: str = "psk", state: str | None = None):
    client = _ENGINES[kind]()
    with pytest.raises(WantRead):
        client.do_handshake()
    if state is not None:
        client._state = state
    return client


def _alert_driver(description: int, state: str | None = None):
    """Drive the real engine into a fatal alert at `state`."""
    def drive(conn, _sock, **_kwargs):
        if state is not None:
            conn._state = state
        conn.bio_write(_alert_record(2, description))
        conn.do_handshake()
        raise AssertionError("the alert must fail the handshake")
    return drive


def _connect(monkeypatch, driver):
    monkeypatch.setattr(dtls_session, "_drive_dtls_handshake", driver)
    session = dtls_session.DtlsCoapSession(
        "127.0.0.1", 49155, auth=PskAuth(identity=_IDENTITY, key=_KEY))
    session.connect(timeout=1.0)


@pytest.mark.parametrize("kind", sorted(_ENGINES))
def test_the_engine_records_the_first_fatal_alert_and_its_state(kind):
    client = _engine(kind)
    assert client.peer_fatal_alert is None
    client.bio_write(_alert_record(2, 50))
    with pytest.raises(DtlsError):
        client.do_handshake()
    assert client.peer_fatal_alert == (50, "sent_hello")


@pytest.mark.parametrize("kind", sorted(_ENGINES))
def test_a_warning_alert_is_not_recorded(kind):
    client = _engine(kind)
    client.bio_write(_alert_record(1, 50))
    with pytest.raises(WantRead):
        client.do_handshake()
    assert client.peer_fatal_alert is None


def test_alert_50_after_the_first_client_hello_is_the_collision(
        caplog, monkeypatch):
    with caplog.at_level(logging.INFO, logger=dtls_session.__name__):
        with pytest.raises(PeerInitiatedHandshakeError) as raised:
            _connect(monkeypatch, _alert_driver(50))

    assert isinstance(raised.value, SessionError)
    assert "already handshaking" in caplog.text
    assert "alert 50 (after sent_hello)" in caplog.text
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


@pytest.mark.parametrize(
    "state", ["sent_cookie_hello", "got_server_hello", "sent_client_flight"]
)
def test_alert_50_later_in_the_handshake_stays_a_fault(
        caplog, monkeypatch, state):
    # The peer answered as a server by then, so it is not the collision.
    with caplog.at_level(logging.INFO, logger=dtls_session.__name__):
        with pytest.raises(SessionError) as raised:
            _connect(monkeypatch, _alert_driver(50, state))

    assert type(raised.value) is SessionError
    assert [r for r in caplog.records if r.levelno >= logging.WARNING]


def test_another_alert_after_the_first_client_hello_stays_a_fault(
        monkeypatch):
    with pytest.raises(SessionError) as raised:
        _connect(monkeypatch, _alert_driver(40))

    assert type(raised.value) is SessionError
