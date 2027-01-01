"""A cancelled or timed-out connect() ends the peer's half-open handshake.

QuiteYellow/SmartThings-Local#170, from mbillow/localthings#1353: a TV that
had answered our cookie ClientHello kept that handshake after connect() was
cancelled, and ignored every later ClientHello from the same source port.
The reporter measured that a plaintext fatal handshake_failure frees it, and
a dryer measured the same on 2026-11-13 (BEHAVIOUR.md). So connect() sends
one epoch-0 fatal handshake_failure when it gives up, on every provider,
decided from the records on the wire:

- only after the peer has answered, because before that there is no
  handshake state to end;
- only before our ChangeCipherSpec, because the peer cannot have completed
  the handshake before our Finished, and an epoch-0 record means nothing to
  it after our CCS;
- never after the peer's own fatal alert, or when the peer is handshaking
  toward us, because the peer has already ended or replaced that state.
"""

from __future__ import annotations

import socket
from unittest.mock import Mock

import pytest

from smartthings_local.errors import (
    HandshakePeerCleanupError,
    SessionClosedError,
    SessionTimeoutError,
)
from smartthings_local.protocol import dtls_session
from smartthings_local.protocol.auth import (
    CertificateAuth,
    SamsungServerProfile,
    ServerCertificateAuth,
)
from smartthings_local.protocol.dtls_handshake import _AbandonTranscript
from smartthings_local.protocol.dtls_session import DtlsCoapSession
from smartthings_local.protocol.endpoint import ResolvedUdpEndpoint


def _record(content_type, *, sequence, payload=b'', epoch=0):
    return (
        bytes((content_type,))
        + b'\xfe\xfd'
        + epoch.to_bytes(2, 'big')
        + sequence.to_bytes(6, 'big')
        + len(payload).to_bytes(2, 'big')
        + payload
    )


def _handshake(message_type, *, sequence, body=b'', epoch=0):
    message = (
        bytes((message_type,))
        + len(body).to_bytes(3, 'big')
        + b'\x00\x00'
        + (0).to_bytes(3, 'big')
        + len(body).to_bytes(3, 'big')
        + body
    )
    return _record(22, sequence=sequence, payload=message, epoch=epoch)


CLIENT_HELLO = 1
SERVER_HELLO = 2
HELLO_VERIFY_REQUEST = 3
SERVER_HELLO_DONE = 14
CLIENT_KEY_EXCHANGE = 16


def _alert(sequence):
    return _record(21, sequence=sequence, payload=b'\x02\x28')


# -- the transcript ----------------------------------------------------------


def _after_cookie():
    transcript = _AbandonTranscript()
    transcript.record_sent(_handshake(CLIENT_HELLO, sequence=0))
    transcript.record_received(_handshake(HELLO_VERIFY_REQUEST, sequence=0))
    transcript.record_sent(_handshake(CLIENT_HELLO, sequence=1))
    return transcript


def test_after_the_cookie_exchange_the_alert_follows_our_last_record():
    assert _after_cookie().abandon_alert() == _alert(2)


def test_after_the_server_flight_the_alert_is_still_sent():
    transcript = _after_cookie()
    transcript.record_received(
        _handshake(SERVER_HELLO, sequence=1)
        + _handshake(SERVER_HELLO_DONE, sequence=2))

    assert transcript.abandon_alert() == _alert(2)


def test_the_sequence_follows_the_highest_record_sent():
    # A retransmitted flight takes new record sequence numbers.
    transcript = _after_cookie()
    transcript.record_sent(_handshake(CLIENT_HELLO, sequence=5))
    transcript.record_sent(_handshake(CLIENT_HELLO, sequence=3))

    assert transcript.abandon_alert() == _alert(6)


def test_nothing_is_sent_before_the_peer_answers():
    transcript = _AbandonTranscript()
    transcript.record_sent(_handshake(CLIENT_HELLO, sequence=0))

    assert transcript.abandon_alert() is None


def test_nothing_is_sent_after_our_change_cipher_spec():
    transcript = _after_cookie()
    transcript.record_received(_handshake(SERVER_HELLO, sequence=1))
    transcript.record_sent(_handshake(CLIENT_KEY_EXCHANGE, sequence=2))
    transcript.record_sent(_record(20, sequence=3, payload=b'\x01'))

    assert transcript.abandon_alert() is None


def test_nothing_is_sent_after_any_record_of_ours_at_a_later_epoch():
    transcript = _after_cookie()
    transcript.record_sent(_handshake(20, sequence=0, epoch=1))

    assert transcript.abandon_alert() is None


def test_nothing_is_sent_after_the_peer_alerted():
    transcript = _after_cookie()
    transcript.record_received(_alert(1))

    assert transcript.abandon_alert() is None


def test_nothing_is_sent_after_an_alert_of_ours():
    transcript = _after_cookie()
    transcript.record_sent(_alert(2))

    assert transcript.abandon_alert() is None


def test_nothing_is_sent_when_the_peer_is_handshaking_toward_us():
    transcript = _after_cookie()
    transcript.record_received(_handshake(CLIENT_HELLO, sequence=0))

    assert transcript.abandon_alert() is None


def test_nothing_is_sent_at_the_end_of_the_sequence_space():
    transcript = _AbandonTranscript()
    transcript.record_sent(_handshake(CLIENT_HELLO, sequence=(1 << 48) - 1))
    transcript.record_received(_handshake(HELLO_VERIFY_REQUEST, sequence=0))

    assert transcript.abandon_alert() is None


@pytest.mark.parametrize(
    'datagram',
    (
        b'',
        b'\x16\xfe\xfd\x00\x00' + b'\x00' * 7,
        # A record at a later epoch is encrypted and says nothing readable.
        _handshake(SERVER_HELLO, sequence=0, epoch=1),
    ),
)
def test_unreadable_datagrams_are_not_an_answer(datagram):
    transcript = _AbandonTranscript()
    transcript.record_sent(_handshake(CLIENT_HELLO, sequence=0))
    transcript.record_received(datagram)

    assert transcript.abandon_alert() is None


def test_a_malformed_record_of_ours_is_never_followed():
    transcript = _after_cookie()
    transcript.record_sent(b'\x16\xfe\xfd')

    assert transcript.abandon_alert() is None


# -- connect() ---------------------------------------------------------------


class _Connection:
    def set_connect_state(self):
        return None

    def set_ciphertext_mtu(self, _mtu):
        return None


class _Socket:
    def __init__(self, send_result=None, send_error=None):
        self.closed = False
        self.send_error = send_error
        self.send_result = send_result
        self.sent = []
        self.timeouts = []

    def send(self, data):
        if self.send_error is not None:
            raise self.send_error
        self.sent.append(data)
        return len(data) if self.send_result is None else self.send_result

    def close(self):
        self.closed = True

    def settimeout(self, timeout):
        self.timeouts.append(timeout)


def _install(monkeypatch, drive, *, udp_socket=None):
    udp_socket = udp_socket or _Socket()
    endpoint = ResolvedUdpEndpoint(socket.AF_INET, ('192.0.2.10', 5684))
    monkeypatch.setattr(dtls_session.SSL, 'Context', lambda *_args: Mock())
    monkeypatch.setattr(
        dtls_session.SSL, 'Connection', lambda *_args: _Connection())
    monkeypatch.setattr(
        CertificateAuth, 'configure_context', lambda self, context: None)
    monkeypatch.setattr(
        ServerCertificateAuth, 'configure_context', lambda self, context: None)
    monkeypatch.setattr(
        dtls_session,
        'open_host_filtered_udp_socket',
        lambda *_args, **_kwargs: (udp_socket, endpoint),
    )
    monkeypatch.setattr(dtls_session, '_drive_dtls_handshake', drive)
    return udp_socket


def _plain_session(*, local_port=49745):
    return DtlsCoapSession(
        'device.example', 5684,
        cert_pem=b'synthetic', key_pem=b'synthetic',
        local_port=local_port,
    )


def _driver(sent, received, *, outcome):
    """Replay a wire transcript through connect()'s hooks, then stop."""
    def drive(_connection, _socket, *, on_datagram, on_record_sent, **_kw):
        for kind, record in _interleave(sent, received):
            if kind == 'sent':
                on_record_sent(record)
            else:
                on_datagram(record)
        if outcome == 'cancel':
            raise dtls_session._HandshakeCancelled()
        return outcome == 'complete'
    return drive


def _interleave(sent, received):
    # The hello, the peer's answer, our next hello, then the rest.
    order = []
    sent, received = list(sent), list(received)
    while sent or received:
        if sent:
            order.append(('sent', sent.pop(0)))
        if received:
            order.append(('received', received.pop(0)))
    return order


COOKIE_EXCHANGE = (
    [_handshake(CLIENT_HELLO, sequence=0), _handshake(CLIENT_HELLO, sequence=1)],
    [_handshake(HELLO_VERIFY_REQUEST, sequence=0)],
)


def test_a_cancel_after_the_cookie_exchange_sends_one_alert(monkeypatch):
    udp_socket = _install(
        monkeypatch, _driver(*COOKIE_EXCHANGE, outcome='cancel'))

    with pytest.raises(SessionClosedError) as raised:
        _plain_session().connect(timeout=1.0)

    assert type(raised.value) is SessionClosedError
    assert udp_socket.sent == [_alert(2)]
    # Non-blocking, so the alert cannot delay the caller.
    assert udp_socket.timeouts == [0.0]
    assert udp_socket.closed


def test_a_cancel_after_the_server_hello_sends_one_alert(monkeypatch):
    sent, received = COOKIE_EXCHANGE
    udp_socket = _install(monkeypatch, _driver(
        sent, received + [_handshake(SERVER_HELLO, sequence=1)],
        outcome='cancel'))

    with pytest.raises(SessionClosedError):
        _plain_session().connect(timeout=1.0)

    assert udp_socket.sent == [_alert(2)]


def test_a_timeout_after_the_server_hello_sends_one_alert(monkeypatch):
    sent, received = COOKIE_EXCHANGE
    udp_socket = _install(monkeypatch, _driver(
        sent, received + [_handshake(SERVER_HELLO, sequence=1)],
        outcome='timeout'))

    with pytest.raises(SessionTimeoutError) as raised:
        _plain_session().connect(timeout=1.0)

    # The error is the one it always was; the alert is advisory.
    assert type(raised.value) is SessionTimeoutError
    assert udp_socket.sent == [_alert(2)]


def test_an_ephemeral_port_gets_the_alert_too(monkeypatch):
    udp_socket = _install(
        monkeypatch, _driver(*COOKIE_EXCHANGE, outcome='timeout'))

    with pytest.raises(SessionTimeoutError):
        _plain_session(local_port=None).connect(timeout=1.0)

    assert udp_socket.sent == [_alert(2)]


def test_a_silent_peer_gets_nothing(monkeypatch):
    # A unit that is switched off: the common timeout sends nothing.
    udp_socket = _install(monkeypatch, _driver(
        [_handshake(CLIENT_HELLO, sequence=0)], [], outcome='timeout'))

    with pytest.raises(SessionTimeoutError):
        _plain_session().connect(timeout=1.0)

    assert udp_socket.sent == []


def test_a_cancel_after_our_change_cipher_spec_sends_nothing(monkeypatch):
    sent, received = COOKIE_EXCHANGE
    udp_socket = _install(monkeypatch, _driver(
        sent + [_handshake(CLIENT_KEY_EXCHANGE, sequence=2),
                _record(20, sequence=3, payload=b'\x01')],
        received + [_handshake(SERVER_HELLO, sequence=1)],
        outcome='cancel'))

    with pytest.raises(SessionClosedError):
        _plain_session().connect(timeout=1.0)

    assert udp_socket.sent == []


def test_a_completed_handshake_sends_no_alert(monkeypatch):
    udp_socket = _install(
        monkeypatch, _driver(*COOKIE_EXCHANGE, outcome='complete'))

    _plain_session().connect(timeout=1.0)

    assert udp_socket.sent == []


@pytest.mark.parametrize(
    'udp_socket',
    (_Socket(send_result=0), _Socket(send_error=OSError('synthetic'))),
)
def test_a_failed_alert_send_leaves_the_error_alone(monkeypatch, udp_socket):
    _install(monkeypatch, _driver(*COOKIE_EXCHANGE, outcome='cancel'),
             udp_socket=udp_socket)

    with pytest.raises(SessionClosedError):
        _plain_session().connect(timeout=1.0)

    assert udp_socket.closed


def test_the_opt_in_cleanup_sends_its_alert_and_no_second_one(monkeypatch):
    udp_socket = _install(
        monkeypatch, _driver(*COOKIE_EXCHANGE, outcome='timeout'))
    session = DtlsCoapSession(
        'device.example', 5684,
        auth=ServerCertificateAuth(
            server_profile=SamsungServerProfile.discover_device()),
        local_port=49745,
    )

    with pytest.raises(HandshakePeerCleanupError):
        session.connect(timeout=1.0, cleanup_hvr_peer=True)

    assert udp_socket.sent == [_alert(2)]


class _SelectableSocket(_Socket):
    """A socket connect() can subscribe a wake signal for.

    connect() subscribes the cancellation only for a socket with a fileno,
    and only then reports a cancel that lands after the driver has finished.
    The fake driver never selects on it, so the number is never used.
    """

    def fileno(self):
        return -1


def _cancel_then(outcome, cancel):
    """Answer the cookie exchange, set the cancel, then end as `outcome`."""
    sent, received = COOKIE_EXCHANGE

    def drive(_connection, _socket, *, on_datagram, on_record_sent, **_kw):
        for kind, record in _interleave(sent, received):
            if kind == 'sent':
                on_record_sent(record)
            else:
                on_datagram(record)
        cancel.set()
        if outcome == 'backend':
            raise dtls_session.SSL.Error(
                [('SSL routines', '', 'synthetic failure')])
        return False
    return drive


@pytest.mark.parametrize('outcome', ('deadline', 'backend'))
def test_a_cancel_that_lands_as_the_driver_stops_sends_one_alert(
    monkeypatch, outcome,
):
    # The driver has already returned or failed when the cancel is seen, so
    # connect() learns of it only when it retires the wake subscription. That
    # is still a cancel: SessionClosedError, and one alert to a peer that
    # answered. A backend failure that coincides with a cancel is reported
    # as the cancel.
    cancel = dtls_session.ConnectCancellation()
    udp_socket = _install(
        monkeypatch, _cancel_then(outcome, cancel),
        udp_socket=_SelectableSocket())

    with pytest.raises(SessionClosedError):
        _plain_session().connect(timeout=1.0, cancel=cancel)

    assert udp_socket.sent == [_alert(2)]
    assert udp_socket.closed


def test_a_session_close_that_lands_as_the_driver_stops_sends_one_alert(
    monkeypatch,
):
    session = _plain_session()

    class _Lifecycle:
        def set(self):
            session.quiesce_for_close()

    udp_socket = _install(
        monkeypatch, _cancel_then('deadline', _Lifecycle()),
        udp_socket=_SelectableSocket())

    with pytest.raises(SessionClosedError):
        session.connect(timeout=1.0)

    assert udp_socket.sent == [_alert(2)]
    assert udp_socket.closed
