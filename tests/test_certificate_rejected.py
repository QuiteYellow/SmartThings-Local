"""A certificate the peer refuses is told apart from other TLS failures.

Every fatal alert used to surface as the same `SessionError`, so a caller that
wanted to say "this certificate was refused" had to run a second, diagnostic
handshake to learn the alert. OpenSSL plays the appliance over memory BIOs
here, and refuses or accepts the credential itself.
"""

from __future__ import annotations

import logging
import socket

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from OpenSSL import SSL
from test_certificate_flight_mtu import _self_signed

from smartthings_local.errors import (
    AuthenticationError,
    CertificateRejectedError,
    PeerInitiatedHandshakeError,
    SessionError,
)
from smartthings_local.protocol import dtls_session
from smartthings_local.protocol.auth import (
    CertificateAuth,
    FragmentingCertificateAuth,
)
from smartthings_local.protocol.coap import split_dtls
from smartthings_local.protocol.dtls_session import DtlsCoapSession
from smartthings_local.protocol.endpoint import ResolvedUdpEndpoint

_HANDSHAKE_FAILURE = 40
_UNKNOWN_CA = 48
_CERTIFICATE_ALERTS = (42, 43, 44, 45, 46, 48, 49)


def _record(content_type, fragment, epoch=0):
    return (
        bytes([content_type])
        + b"\xfe\xfd"
        + epoch.to_bytes(2, "big")
        + bytes(6)
        + len(fragment).to_bytes(2, "big")
        + fragment
    )


def _alert(description, level=2, epoch=0):
    return _record(21, bytes([level, description]), epoch)


def _handshake(msg_type, body):
    length = len(body).to_bytes(3, "big")
    return _record(
        22, bytes([msg_type]) + length + bytes(2) + bytes(3) + length + body)


CLIENT_HELLO = _handshake(1, bytes(40))
CERTIFICATE = _handshake(11, bytes(40))
EMPTY_CERTIFICATE = _handshake(11, bytes(3))


# -- against a real DTLS server --------------------------------------------


class _Appliance:
    """A socket whose peer is an OpenSSL server that may refuse us.

    It has no fileno(), so connect() takes its timeout-driven path.
    """

    def __init__(self, *, accept, alert=None):
        key = ec.generate_private_key(ec.SECP256R1())
        context = SSL.Context(SSL.DTLS_METHOD)
        context.set_cipher_list(b"ECDHE-ECDSA-AES128-GCM-SHA256:@SECLEVEL=0")
        context.set_options(SSL.OP_NO_QUERY_MTU)
        context.use_certificate(_self_signed(key))
        context.use_privatekey(key)
        context.set_verify(
            SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT,
            lambda *_args: accept,
        )
        self.server = SSL.Connection(context, None)
        self.server.set_accept_state()
        self.server.set_ciphertext_mtu(1200)
        self.alert = alert
        self.inbound = []

    def send(self, record):
        self.server.bio_write(record)
        try:
            self.server.do_handshake()
        except SSL.WantReadError:
            pass
        except SSL.Error:
            pass  # The refusal; the alert is in the outbox.
        try:
            outbound = split_dtls(self.server.bio_read(65535))
        except SSL.WantReadError:
            return len(record)
        if self.alert is not None:
            # Send another alert in place of the one OpenSSL chose.
            outbound = [
                r[:14] + bytes([self.alert]) if r[0] == 21 else r
                for r in outbound
            ]
        self.inbound.extend(outbound)
        return len(record)

    def recv(self, _size=65535):
        if not self.inbound:
            raise socket.timeout()
        return self.inbound.pop(0)

    def settimeout(self, _timeout):
        return None

    def close(self):
        return None


class _TrustAnyServer:
    """The client credential, without the trust check this is not about."""

    def __init__(self, auth):
        self._auth = auth

    def configure_context(self, context):
        self._auth.configure_context(context)
        context.set_verify(SSL.VERIFY_PEER, lambda *_args: True)


def _credential():
    key = ec.generate_private_key(ec.SECP256R1())
    return (
        _self_signed(key).public_bytes(serialization.Encoding.PEM).decode(),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode(),
    )


def _openssl_auth(_monkeypatch):
    return _TrustAnyServer(CertificateAuth.from_memory(*_credential()))


def _engine_auth(monkeypatch):
    monkeypatch.setattr(
        FragmentingCertificateAuth, "_verify_peer_chain",
        lambda *_args, **_kwargs: None)
    return FragmentingCertificateAuth.from_memory(*_credential())


def _connect(monkeypatch, data_socket, auth):
    endpoint = ResolvedUdpEndpoint(socket.AF_INET, ("192.0.2.10", 49154))
    monkeypatch.setattr(
        dtls_session,
        "open_host_filtered_udp_socket",
        lambda *_a, **_k: (data_socket, endpoint),
    )
    session = DtlsCoapSession("appliance.invalid", 49154, auth=auth)
    session.connect(timeout=5.0)
    return session


_both_transports = pytest.mark.parametrize(
    "make_auth", [_openssl_auth, _engine_auth])


@pytest.mark.parametrize("make_auth, logged_alert", [
    (_openssl_auth, "alert unknown ca"),
    # The engine logs the alert's number.
    (_engine_auth, f"fatal alert {_UNKNOWN_CA} "),
])
def test_a_refused_certificate_is_named(
        caplog, monkeypatch, make_auth, logged_alert):
    auth = make_auth(monkeypatch)

    with caplog.at_level(logging.WARNING, logger=dtls_session.__name__):
        with pytest.raises(CertificateRejectedError) as raised:
            _connect(monkeypatch, _Appliance(accept=False), auth)

    # Existing handlers of either parent keep working.
    assert isinstance(raised.value, AuthenticationError)
    assert isinstance(raised.value, SessionError)
    # Which alert it was still goes to the log, and only there.
    assert str(raised.value) == "peer refused the client certificate"
    assert "dtls handshake failed at the TLS layer" in caplog.text
    assert logged_alert in caplog.text


@_both_transports
def test_a_generic_alert_after_the_certificate_stays_a_session_error(
        monkeypatch, make_auth):
    auth = make_auth(monkeypatch)

    with pytest.raises(SessionError) as raised:
        _connect(
            monkeypatch,
            _Appliance(accept=False, alert=_HANDSHAKE_FAILURE),
            auth,
        )

    assert type(raised.value) is SessionError


@_both_transports
def test_an_accepted_certificate_still_connects(monkeypatch, make_auth):
    auth = make_auth(monkeypatch)

    session = _connect(monkeypatch, _Appliance(accept=True), auth)

    assert session.conn is not None


# -- what counts as a refusal ----------------------------------------------


def _fail_after(monkeypatch, *, sent, received, auth):
    """Drive connect() through one scripted exchange that ends in an error."""
    def drive(_conn, _sock, *, on_datagram, on_record_sent, **_kwargs):
        for record in sent:
            on_record_sent(record)
        for datagram in received:
            on_datagram(datagram)
        raise SSL.Error([("SSL routines", "", "synthetic")])

    monkeypatch.setattr(dtls_session, "_drive_dtls_handshake", drive)
    with pytest.raises(SessionError) as raised:
        DtlsCoapSession("127.0.0.1", 49155, auth=auth).connect(timeout=1.0)
    return type(raised.value)


class _NullAuth:
    def configure_context(self, _context):
        return None


@pytest.mark.parametrize("description", _CERTIFICATE_ALERTS)
def test_each_certificate_alert_is_a_refusal(monkeypatch, description):
    assert _fail_after(
        monkeypatch,
        sent=[CLIENT_HELLO, CERTIFICATE],
        received=[_alert(description)],
        auth=_NullAuth(),
    ) is CertificateRejectedError


@pytest.mark.parametrize("description", sorted(
    {10, 20, 40, 47, 50, 51, 70, 71, 80, 115}))
def test_no_other_alert_is_a_refusal(monkeypatch, description):
    assert _fail_after(
        monkeypatch,
        sent=[CLIENT_HELLO, CERTIFICATE],
        received=[_alert(description)],
        auth=_NullAuth(),
    ) is SessionError


@pytest.mark.parametrize("sent", [
    [CLIENT_HELLO],
    # A client with no certificate answers a CertificateRequest with an
    # empty list, so there was nothing to refuse.
    [CLIENT_HELLO, EMPTY_CERTIFICATE],
])
def test_an_alert_before_a_certificate_was_offered_is_not_a_refusal(
        monkeypatch, sent):
    assert _fail_after(
        monkeypatch, sent=sent, received=[_alert(_UNKNOWN_CA)],
        auth=_NullAuth(),
    ) is SessionError


def test_an_alert_after_a_flight_without_a_certificate_is_not_a_refusal(
        monkeypatch):
    """A PSK client flight has this shape: a key exchange, no Certificate."""
    assert _fail_after(
        monkeypatch,
        sent=[CLIENT_HELLO, _handshake(16, bytes(40))],
        received=[_alert(_UNKNOWN_CA)],
        auth=_NullAuth(),
    ) is SessionError


@pytest.mark.parametrize("received", [
    _alert(_UNKNOWN_CA, level=1),       # a warning ends nothing
    _alert(_UNKNOWN_CA, epoch=1),       # ciphertext, not an alert we can read
    _alert(_UNKNOWN_CA)[:-1],           # truncated
    _record(21, bytes([2])),            # too short for an alert
    _record(23, bytes([2, 48])),        # not an alert record
])
def test_only_a_readable_fatal_alert_is_a_refusal(monkeypatch, received):
    assert _fail_after(
        monkeypatch, sent=[CERTIFICATE], received=[received],
        auth=_NullAuth(),
    ) is SessionError


def test_an_alert_behind_another_record_is_found(monkeypatch):
    assert _fail_after(
        monkeypatch,
        sent=[CERTIFICATE],
        received=[_handshake(14, b"") + _alert(_UNKNOWN_CA)],
        auth=_NullAuth(),
    ) is CertificateRejectedError


def test_a_peer_that_opened_its_own_handshake_is_reported_first(monkeypatch):
    """The collision explains the failure, and an immediate retry clears it."""
    assert _fail_after(
        monkeypatch,
        sent=[CERTIFICATE],
        received=[CLIENT_HELLO, _alert(_UNKNOWN_CA)],
        auth=_NullAuth(),
    ) is PeerInitiatedHandshakeError
