"""A fatal alert from the peer names the handshake state it arrived in.

On TizenRT's `iotivity_1.2-rel` fork the alert number alone does not say
where a handshake failed: the fork's SSL_CHECK_FAIL handshake call sites send
`handshake_failure`, and mbedTLS sends `decode_error` from the ClientHello
parser and from the parsers of the client's later flight
(mbillow/localthings#1242).
The state the engine was in when the alert arrived separates those cases.
"""
from __future__ import annotations

import re
import struct

import pytest

from smartthings_local.protocol._dtls_psk import DtlsError, DtlsPskClient, WantRead

_DECODE_ERROR = bytes([2, 50])

# LocalThings' fallback pattern for alert text (config_flow.py, _ALERT_RE, at
# v0.43.0). The text now reaches only the handshake warning in the log, but the
# old `alert <number>` prefix should still read the same there.
_LOCALTHINGS_ALERT_RE = re.compile(r"alert ([a-z0-9 ]+)")


def _alert_record(payload: bytes) -> bytes:
    return (
        bytes([21]) + b"\xfe\xfd" + struct.pack("!H", 0)
        + (0).to_bytes(6, "big") + struct.pack("!H", len(payload)) + payload
    )


def _client(state: str | None = None) -> DtlsPskClient:
    client = DtlsPskClient(b"\x01" * 16, b"k" * 16)
    with pytest.raises(WantRead):
        client.do_handshake()
    if state is not None:
        client._state = state
    return client


def test_an_alert_after_the_client_hello_names_that_state():
    client = _client()
    client.bio_write(_alert_record(_DECODE_ERROR))
    with pytest.raises(DtlsError) as caught:
        client.do_handshake()
    assert str(caught.value) == "peer sent fatal alert 50 (after sent_hello)"


@pytest.mark.parametrize(
    "state", ["sent_cookie_hello", "got_server_hello", "sent_client_flight"]
)
def test_an_alert_later_in_the_handshake_names_its_state(state):
    client = _client(state)
    client.bio_write(_alert_record(_DECODE_ERROR))
    with pytest.raises(DtlsError) as caught:
        client.do_handshake()
    assert str(caught.value) == f"peer sent fatal alert 50 (after {state})"


def test_localthings_still_reads_the_alert_number():
    client = _client("sent_client_flight")
    client.bio_write(_alert_record(_DECODE_ERROR))
    with pytest.raises(DtlsError) as caught:
        client.do_handshake()
    match = _LOCALTHINGS_ALERT_RE.search(str(caught.value).lower())
    assert match is not None
    assert match.group(1).strip() == "50"
