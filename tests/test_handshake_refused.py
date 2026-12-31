"""A handshake_failure after the cookie exchange is named, not a bare SessionError.

In a log on mbillow/localthings#1242, a dryer answered every attempt with
`alert 40 (after sent_cookie_hello)`, and an air conditioner nearly every
one. A caller
that wants to back off has to tell that refusal apart from a collision and a
timeout without matching log text, so it gets its own error type. It is read
from the received records, so the pyOpenSSL path and the pure-Python engines
classify it alike.
"""

from __future__ import annotations

import logging

import pytest
from OpenSSL import SSL

from smartthings_local.errors import (
    HandshakeRefusedError,
    PeerInitiatedHandshakeError,
    SessionError,
)
from smartthings_local.protocol import dtls_session


def _record(content_type, epoch, sequence, fragment):
    return (
        bytes([content_type])
        + b'\xfe\xfd'
        + epoch.to_bytes(2, 'big')
        + sequence.to_bytes(6, 'big')
        + len(fragment).to_bytes(2, 'big')
        + fragment
    )


def _handshake(msg_type, body=b'\x00' * 20, msg_seq=0):
    return (
        bytes([msg_type])
        + len(body).to_bytes(3, 'big')
        + msg_seq.to_bytes(2, 'big')
        + (0).to_bytes(3, 'big')
        + len(body).to_bytes(3, 'big')
        + body
    )


HELLO_VERIFY_REQUEST = _record(22, 0, 0, _handshake(3))
HANDSHAKE_FAILURE = _record(21, 0, 1, b'\x02\x28')
CLIENT_HELLO = _record(22, 0, 1, _handshake(1))


class _NullAuth:
    def configure_context(self, _context):
        return None


def _driver(datagrams, error):
    def drive(_conn, _sock, **kwargs):
        for datagram in datagrams:
            kwargs['on_datagram'](datagram)
        raise error
    return drive


def _connect(monkeypatch, datagrams, reason='tlsv1 alert handshake failure'):
    monkeypatch.setattr(
        dtls_session,
        '_drive_dtls_handshake',
        _driver(datagrams, SSL.Error([('SSL routines', '', reason)])),
    )
    session = dtls_session.DtlsCoapSession(
        '127.0.0.1', 49155, auth=_NullAuth())
    session.connect(timeout=1.0)


def test_a_refusal_after_the_cookie_is_named(caplog, monkeypatch):
    with caplog.at_level(logging.INFO, logger=dtls_session.__name__):
        with pytest.raises(HandshakeRefusedError) as raised:
            _connect(monkeypatch, [HELLO_VERIFY_REQUEST, HANDSHAKE_FAILURE])

    assert str(raised.value) == (
        'peer refused the handshake after the cookie exchange')
    # Existing handling of SessionError keeps working.
    assert isinstance(raised.value, SessionError)
    # The alert is still logged as a warning, as before.
    assert 'tlsv1 alert handshake failure' in caplog.text
    assert [r for r in caplog.records if r.levelno >= logging.WARNING]


def test_a_refusal_before_any_cookie_is_unchanged(monkeypatch):
    # No HelloVerifyRequest: the peer refused the first ClientHello, which
    # is not the stuck-unit signature this names.
    with pytest.raises(SessionError) as raised:
        _connect(monkeypatch, [HANDSHAKE_FAILURE])

    assert type(raised.value) is SessionError


def test_another_alert_after_the_cookie_is_unchanged(monkeypatch):
    unknown_ca = _record(21, 0, 1, b'\x02\x30')
    with pytest.raises(SessionError) as raised:
        _connect(monkeypatch, [HELLO_VERIFY_REQUEST, unknown_ca],
                 reason='tlsv1 alert unknown ca')

    assert type(raised.value) is SessionError


def test_a_warning_level_alert_is_not_a_refusal(monkeypatch):
    warning = _record(21, 0, 1, b'\x01\x28')
    with pytest.raises(SessionError) as raised:
        _connect(monkeypatch, [HELLO_VERIFY_REQUEST, warning])

    assert type(raised.value) is SessionError


SERVER_HELLO = _record(22, 0, 2, _handshake(2, msg_seq=1))


def test_a_refusal_after_the_server_hello_is_unchanged(monkeypatch):
    # After a ServerHello the alert can answer a fault in our own client
    # flight: TizenRT's fork sends handshake_failure for most failed handshake
    # steps, and mbedTLS sends no alert of its own for a rejected
    # CertificateVerify or for most ClientKeyExchange failures (an unknown
    # PSK identity gets unknown_psk_identity first, then the fork's
    # handshake_failure). That is not the stuck-unit signature, which on
    # mbillow/localthings#1242 came before any ServerHello.
    with pytest.raises(SessionError) as raised:
        _connect(monkeypatch,
                 [HELLO_VERIFY_REQUEST, SERVER_HELLO, HANDSHAKE_FAILURE])

    assert type(raised.value) is SessionError


def test_a_server_hello_in_the_same_datagram_as_the_alert_counts(monkeypatch):
    with pytest.raises(SessionError) as raised:
        _connect(monkeypatch,
                 [HELLO_VERIFY_REQUEST, SERVER_HELLO + HANDSHAKE_FAILURE])

    assert type(raised.value) is SessionError


def test_a_reissued_cookie_still_names_the_refusal(monkeypatch):
    # A server may send a second HelloVerifyRequest; no ServerHello came, so
    # the refusal is still the one after the cookie exchange.
    with pytest.raises(HandshakeRefusedError):
        _connect(monkeypatch,
                 [HELLO_VERIFY_REQUEST, HELLO_VERIFY_REQUEST, HANDSHAKE_FAILURE])


def test_a_server_hello_is_found_behind_another_message():
    two = _record(22, 0, 2, _handshake(11, msg_seq=2) + _handshake(2, msg_seq=1))
    assert dtls_session._carries_server_hello(two)
    assert not dtls_session._carries_server_hello(HELLO_VERIFY_REQUEST)
    assert not dtls_session._carries_server_hello(
        _record(22, 1, 0, _handshake(2)))


def test_a_collision_still_wins(monkeypatch):
    # The appliance's own ClientHello means a collision, which the caller
    # retries at once; that classification is not overridden.
    with pytest.raises(PeerInitiatedHandshakeError):
        _connect(monkeypatch,
                 [HELLO_VERIFY_REQUEST, CLIENT_HELLO, HANDSHAKE_FAILURE])


def test_the_alert_is_found_behind_another_record():
    datagram = _record(20, 0, 0, b'\x01') + HANDSHAKE_FAILURE
    assert dtls_session._carries_handshake_failure(datagram)


@pytest.mark.parametrize(
    'datagram',
    (
        # Epoch 1 is encrypted, so bytes that look like the alert are not.
        _record(21, 1, 0, b'\x02\x28'),
        HANDSHAKE_FAILURE[:-1],
        b'',
    ),
)
def test_other_datagrams_are_not_the_alert(datagram):
    assert not dtls_session._carries_handshake_failure(datagram)
