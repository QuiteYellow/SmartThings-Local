"""The client's certificate flight uses the MTU the session asks for."""

import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from OpenSSL import SSL, crypto

from smartthings_local.protocol.auth import CertificateAuth
from smartthings_local.protocol.coap import split_dtls
from smartthings_local.protocol.dtls_probe import _diagnostic_connection
from smartthings_local.protocol.dtls_session import DtlsCoapSession

_MTU = 1200


def _self_signed(key):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "synthetic")])
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )


def _client_auth():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return CertificateAuth.from_memory(
        _self_signed(key).public_bytes(serialization.Encoding.PEM).decode(),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode(),
    )


class _TrustAnyServer:
    """The client credential, without the trust check this test is not about."""

    def __init__(self, auth):
        self._auth = auth

    def configure_context(self, context):
        self._auth.configure_context(context)
        context.set_verify(SSL.VERIFY_PEER, lambda *_args: True)


def _session_connection():
    session = DtlsCoapSession(
        "192.0.2.1", 49154, auth=_TrustAnyServer(_client_auth()), mtu=_MTU
    )
    return session._new_dtls_connection(None)


def _diagnostic():
    return _diagnostic_connection(
        auth=_client_auth(), cert_pem=None, key_pem=None,
        cert_path=None, key_path=None, mtu=_MTU,
    )


def _server_connection():
    key = ec.generate_private_key(ec.SECP256R1())
    context = SSL.Context(SSL.DTLS_METHOD)
    context.set_options(SSL.OP_NO_QUERY_MTU)
    context.use_certificate(crypto.X509.from_cryptography(_self_signed(key)))
    context.use_privatekey(crypto.PKey.from_cryptography_key(key))
    context.set_verify(SSL.VERIFY_PEER, lambda *_args: True)
    connection = SSL.Connection(context, None)
    connection.set_accept_state()
    connection.set_ciphertext_mtu(_MTU)
    return connection


def _step(connection):
    try:
        connection.do_handshake()
    except SSL.WantReadError:
        pass
    try:
        return split_dtls(connection.bio_read(65535))
    except SSL.WantReadError:
        return []


@pytest.mark.parametrize("make_client", [_session_connection, _diagnostic])
def test_rsa_client_flight_is_not_cut_into_256_byte_records(make_client):
    client, server = make_client(), _server_connection()
    for record in _step(client):
        server.bio_write(record)
    for record in _step(server):
        client.bio_write(record)

    flight = _step(client)

    # Certificate, ClientKeyExchange, CertificateVerify, ChangeCipherSpec and
    # Finished. OpenSSL fills each datagram before it starts the next, so a
    # message may still be split once.
    assert len(flight) <= 6
    assert 256 < max(len(record) for record in flight) <= _MTU
