"""A notification on a token the session does not know gets a Reset.

An appliance keeps an Observe relation after the session that made it
dies. Answering that relation's confirmable notification with an ACK
tells the firmware the client is still interested, so the relation
lives on and the appliance keeps dialling the client's port to deliver
it (localthings#1242). A Reset is RFC 7252's answer to a message the
recipient has no context for, and the appliance firmware deletes the
observer on it. A known token still gets an ACK.
"""

from __future__ import annotations

import threading

from smartthings_local.protocol.coap import (
    OBSERVE,
    TYPE_ACK,
    TYPE_CON,
    TYPE_NON,
    TYPE_RST,
    build_coap,
    parse_coap_message,
)
from smartthings_local.protocol.dtls_session import DtlsCoapSession


class _NullAuth:
    def configure_context(self, _context):
        return None


def _session():
    session = DtlsCoapSession(
        "device.example", 5684, auth=_NullAuth(), rate_limit_rps=1_000_000)
    session.conn = object()
    sent = []
    session._send_dgram = sent.append
    return session, sent


def _notification(mtype, mid, token):
    return build_coap(mtype, 0x45, mid, token, [(OBSERVE, b"\x05")], b"\xa0")


def _answer(sent):
    assert len(sent) == 1
    return parse_coap_message(sent[0])


def test_a_confirmable_notification_on_an_unknown_token_gets_a_reset():
    session, sent = _session()
    session._dispatch_coap(_notification(TYPE_CON, 0x1234, b"\x01\x02"))
    reply = _answer(sent)
    assert (reply.mtype, reply.code, reply.mid) == (TYPE_RST, 0, 0x1234)
    assert reply.token == b""


def test_a_non_confirmable_notification_on_an_unknown_token_gets_a_reset():
    session, sent = _session()
    session._dispatch_coap(_notification(TYPE_NON, 0x1235, b"\x01\x02"))
    assert _answer(sent).mtype == TYPE_RST


def test_a_notification_on_a_live_relation_still_gets_an_ack():
    session, sent = _session()
    session._observe_tokens[b"\x07"] = "/st/dryercourse/vs/0"
    session._dispatch_coap(_notification(TYPE_CON, 0x1236, b"\x07"))
    assert _answer(sent).mtype == TYPE_ACK


def test_a_non_confirmable_notification_on_a_live_relation_gets_no_answer():
    session, sent = _session()
    session._observe_tokens[b"\x07"] = "/st/dryercourse/vs/0"
    session._dispatch_coap(_notification(TYPE_NON, 0x1237, b"\x07"))
    assert sent == []


def test_a_separate_response_to_a_pending_request_still_gets_an_ack():
    session, sent = _session()
    session._pending[b"\x09"] = (threading.Event(), {})
    session._dispatch_coap(build_coap(TYPE_CON, 0x45, 0x1238, b"\x09", [], b"\xa0"))
    assert _answer(sent).mtype == TYPE_ACK


def test_a_request_from_the_peer_on_an_unknown_token_gets_a_reset():
    session, sent = _session()
    session._dispatch_coap(build_coap(TYPE_CON, 0x01, 0x123A, b"\x05", [], b""))
    assert _answer(sent).mtype == TYPE_RST


def test_a_retired_relation_gets_a_reset():
    session, sent = _session()
    session._observe_tokens[b"\x07"] = "/st/dryercourse/vs/0"
    session._observe_queries[b"\x07"] = ()
    with session._state_lock:
        session._retire_observe_token_locked(b"\x07")
    session._dispatch_coap(_notification(TYPE_CON, 0x1239, b"\x07"))
    assert _answer(sent).mtype == TYPE_RST
