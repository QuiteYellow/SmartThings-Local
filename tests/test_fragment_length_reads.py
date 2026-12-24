"""Reads under a negotiated fragment length.

The appliance firmware sends block 0 of a read at 1024 bytes, which does not
fit a record at a negotiated length of 512 or 1024, and the session is lost.
A GET that asks for a smaller block 0 gets no reply, but it stores the size
under the token, and a plain GET on the same token is then answered at that
size. Measured on a dryer on 2026-11-19: /device/0, 4607 bytes, came back in
512-byte blocks at a length of 1024.

The fake appliance below models exactly that, plus a server that answers the
primer itself, as RFC 7959 lets it. A reply over the length is dropped, which
is what the session sees when the appliance cannot write it.
"""

from __future__ import annotations

import threading

import pytest

import smartthings_local.protocol.dtls_session as dtls_session
from smartthings_local.errors import FragmentLimitTimeoutError
from smartthings_local.protocol.coap import (
    ACCEPT,
    BLOCK2,
    OBSERVE,
    OBSERVE_REGISTER,
    SIZE2,
    TYPE_ACK,
    TYPE_CON,
    TYPE_NON,
    block_fields,
    block_value,
    build_coap,
    parse_coap,
)
from smartthings_local.protocol.dtls_session import (
    DtlsCoapSession,
    _block2_szx,
)

_BODY = bytes(index % 251 for index in range(4607))


class _NullAuth:
    def configure_context(self, _context):
        return None


class _Connection:
    def __init__(self, fragment_length):
        self.negotiated_fragment_length = fragment_length


class _Appliance:
    """Answers GETs the way the measured firmware does.

    ``answers_primer`` switches to a server that answers a Block2 NUM 0
    request directly, as RFC 7959 §2.4 describes. ``observe`` adds an
    Observe option to the answer of a register, as the dryer sent on
    2026-12-21. ``code`` answers every request with that code and no body.
    ``missing`` is a resource the appliance does not serve, as the dryer
    answered /hass/state/vs/0 on 2026-12-24 (#155): a plain GET on a fresh
    token gets 4.04, but after a primer neither the primer nor the plain GET
    on that token is answered. ``silent_after_primer`` is a resource that
    exists but whose primed answer is lost. Either answers a GET that asks
    for Accept 10000 with no body: 4.04 when missing, 4.06 when it exists.
    ``check_answer`` overrides that answer: ``"none"`` sends nothing,
    ``"empty_ack"`` sends only an empty ACK, ``"separate"`` sends an empty
    ACK and the 4.04 as a separate CON 0.1 s later, and an int sends that
    code with a short body.
    """

    def __init__(self, session, limit, body=_BODY, *, answers_primer=False,
                 observe=False, code=0x45, missing=False,
                 silent_after_primer=False, check_answer=None):
        self.session = session
        self.limit = limit
        self.body = body
        self.answers_primer = answers_primer
        self.observe = observe
        self.code = code
        self.missing = missing
        self.silent_after_primer = silent_after_primer
        self.check_answer = check_answer
        self.stored_szx = {}
        self.requests = []
        self.dropped = []

    def __call__(self, datagram):
        mtype, _code, mid, token, options, _payload = parse_coap(datagram)
        self.requests.append((mtype, options))
        blocks = [value for number, value in options if number == BLOCK2]
        reply_type = TYPE_ACK if mtype == TYPE_CON else TYPE_NON
        accepts = [value for number, value in options if number == ACCEPT]
        if accepts and accepts[0] == (10000).to_bytes(2, "big"):
            answer = self.check_answer
            if answer == "none":
                return
            if answer in ("empty_ack", "separate"):
                self.session._dispatch_coap(
                    build_coap(TYPE_ACK, 0x00, mid, b"", [], b""))
                if answer == "separate":
                    threading.Timer(0.1, self.session._dispatch_coap, args=(
                        build_coap(TYPE_CON, 0x84, mid + 1, token, [], b""),
                    )).start()
                return
            if isinstance(answer, int):
                self.session._dispatch_coap(
                    build_coap(reply_type, answer, mid, token, [], b"{}"))
                return
            self.session._dispatch_coap(build_coap(
                reply_type, 0x84 if self.missing else 0x86, mid, token, [], b""))
            return
        if self.silent_after_primer and not blocks and token in self.stored_szx:
            return
        if self.missing:
            if blocks or token in self.stored_szx:
                self.stored_szx.setdefault(token, None)
                return
            self.session._dispatch_coap(
                build_coap(reply_type, 0x84, mid, token, [], b""))
            return
        if self.code != 0x45:
            self.session._dispatch_coap(
                build_coap(reply_type, self.code, mid, token, [], b""))
            return
        registers = [value for number, value in options if number == OBSERVE]
        observe = ([(OBSERVE, b"\x05")] if self.observe and registers
                   else [])
        if blocks:
            num, _more, szx = block_fields(blocks[0])
            if num == 0 and not self.answers_primer:
                # The first-block branch stores the size and sends nothing.
                self.stored_szx[token] = szx
                return
        else:
            num, szx = 0, self.stored_szx.get(token, 6)
        if len(self.body) <= 1024 and num == 0:
            reply = build_coap(
                reply_type, 0x45, mid, token, observe, self.body)
        else:
            size = 1 << (szx + 4)
            chunk = self.body[num * size:(num + 1) * size]
            more = (num + 1) * size < len(self.body)
            reply_options = observe + [(BLOCK2, block_value(num, more, szx))]
            if num == 0:
                reply_options.append((SIZE2, len(self.body).to_bytes(2, "big")))
            reply = build_coap(reply_type, 0x45, mid, token, reply_options, chunk)
        if self.limit is not None and len(reply) > self.limit:
            self.dropped.append(len(reply))
            return
        self.session._dispatch_coap(reply)


@pytest.fixture(autouse=True)
def _short_settle(monkeypatch):
    monkeypatch.setattr(dtls_session, "_PRIMER_SETTLE_S", 0.01)


def _session(limit, **appliance_kwargs):
    session = DtlsCoapSession(
        "device.example", 5684, auth=_NullAuth(), rate_limit_rps=1_000_000,
    )
    session.conn = _Connection(limit)
    appliance = _Appliance(session, limit, **appliance_kwargs)
    session._send_dgram = appliance
    return session, appliance


def _block2(options):
    values = [value for number, value in options if number == BLOCK2]
    return block_fields(values[0]) if values else None


@pytest.mark.parametrize("limit, szx", [(512, 4), (1024, 5)])
def test_a_primed_read_returns_the_whole_body(limit, szx):
    session, appliance = _session(limit)

    assert session.get(["device", "0"]) == (0x45, _BODY)

    assert appliance.dropped == []
    primer, plain = appliance.requests[:2]
    assert primer[0] == TYPE_NON and _block2(primer[1]) == (0, False, szx)
    assert plain[0] == TYPE_CON and _block2(plain[1]) is None
    assert {_block2(options)[2] for _type, options in appliance.requests[2:]} == {szx}


def test_without_the_primer_block_0_cannot_arrive(monkeypatch):
    """The reason for the primer: unprimed, block 0 is over the length."""
    monkeypatch.setattr(dtls_session, "_block2_szx", lambda _limit: None)
    session, appliance = _session(1024)

    with pytest.raises(FragmentLimitTimeoutError):
        session.get(["device", "0"], timeout=0.3)
    assert appliance.dropped and min(appliance.dropped) > 1024


def test_a_server_that_answers_the_primer_needs_no_plain_get():
    session, appliance = _session(1024, answers_primer=True)

    assert session.get(["device", "0"]) == (0x45, _BODY)

    assert appliance.dropped == []
    assert all(_block2(options) is not None
               for _type, options in appliance.requests)


def test_a_missing_resource_under_a_limit_returns_4_04(monkeypatch):
    """#155: the primer must not turn a 4.04 into a timeout."""
    monkeypatch.setattr(dtls_session, "_BLOCK_ACK_TIMEOUT", 0.05)
    session, _appliance = _session(1024, missing=True)

    code, payload = session.get(["hass", "state", "vs", "0"], timeout=2.0)

    assert code == 0x84
    assert not payload


def test_the_existence_check_cannot_draw_a_body(monkeypatch):
    """The check must ask for no body: a plain GET would draw block 0 at
    1024 bytes for a resource that exists, and that ends the session."""
    monkeypatch.setattr(dtls_session, "_BLOCK_ACK_TIMEOUT", 0.05)
    session, appliance = _session(1024, missing=True)

    session.get(["hass", "state", "vs", "0"], timeout=2.0)

    _type, check = appliance.requests[-1]
    assert [value for number, value in check if number == ACCEPT] == [
        (10000).to_bytes(2, "big")]
    assert _block2(check) is None


@pytest.mark.parametrize("answer", ["none", "empty_ack", 0x45])
def test_a_check_without_a_4_04_raises_the_original_error(monkeypatch, answer):
    monkeypatch.setattr(dtls_session, "_BLOCK_ACK_TIMEOUT", 0.05)
    monkeypatch.setattr(dtls_session, "_EXISTENCE_PROBE_WAIT_S", 0.2)
    session, _appliance = _session(1024, missing=True, check_answer=answer)

    with pytest.raises(FragmentLimitTimeoutError):
        session.get(["hass", "state", "vs", "0"], timeout=0.5)


def test_a_separate_4_04_after_an_empty_ack_is_returned(monkeypatch):
    monkeypatch.setattr(dtls_session, "_BLOCK_ACK_TIMEOUT", 0.05)
    session, _appliance = _session(1024, missing=True, check_answer="separate")

    code, _payload = session.get(["hass", "state", "vs", "0"], timeout=0.5)

    assert code == 0x84


def test_a_lost_primed_answer_still_raises(monkeypatch):
    """A resource that exists answers the check 4.06, so the read fails as
    before rather than reporting a missing resource."""
    monkeypatch.setattr(dtls_session, "_BLOCK_ACK_TIMEOUT", 0.05)
    session, appliance = _session(1024, silent_after_primer=True)

    with pytest.raises(FragmentLimitTimeoutError):
        session.get(["device", "0"], timeout=0.5)
    assert appliance.dropped == []


def test_a_missing_resource_without_a_limit_returns_4_04():
    session, appliance = _session(None, missing=True)

    code, _payload = session.get(["hass", "state", "vs", "0"])

    assert code == 0x84
    assert all(_block2(options) is None for _type, options in appliance.requests)


def test_without_a_limit_no_primer_is_sent():
    session, appliance = _session(None)

    assert session.get(["device", "0"]) == (0x45, _BODY)

    first_type, first_options = appliance.requests[0]
    assert first_type == TYPE_CON and _block2(first_options) is None
    assert {_block2(options)[2] for _type, options in appliance.requests[1:]} == {6}


def test_a_small_body_still_reads_after_a_primer():
    """The firmware sends a body of 1024 bytes or less whole, primer or not."""
    session, appliance = _session(1024, body=b"x" * 300)

    assert session.get(["oic", "d"]) == (0x45, b"x" * 300)
    assert appliance.dropped == []


@pytest.mark.parametrize(
    "limit, expected",
    [(None, None), (128, 2), (512, 4), (1024, 5), (2048, None), (4096, None)],
)
def test_the_primed_size_is_the_largest_that_fits(limit, expected):
    assert _block2_szx(limit) == expected


def test_a_length_too_small_for_any_block_is_refused():
    with pytest.raises(ValueError, match="no Block2 size fits"):
        _block2_szx(30)


# An Observe register is a GET, so its response meets the same limit. Without
# a primer, a 1611-byte /course/vs/0 got no response and the session was lost
# (localthings#1154). The fake treats the register like the plain GET above.

_COURSE = bytes(index % 251 for index in range(1611))


def _observe_session(limit, monkeypatch, **appliance_kwargs):
    session, appliance = _session(limit, body=_COURSE, **appliance_kwargs)
    refetches = []
    monkeypatch.setattr(
        session, "_queue_refetch",
        lambda href, query=(), **kwargs: refetches.append((href, kwargs)))
    return session, appliance, refetches


def _observe(options):
    return [value for number, value in options if number == OBSERVE]


@pytest.mark.parametrize("observe", [False, True])
@pytest.mark.parametrize("limit, szx", [(512, 4), (1024, 5)])
def test_an_observe_register_is_primed_on_its_own_token(
        limit, szx, observe, monkeypatch):
    session, appliance, refetches = _observe_session(
        limit, monkeypatch, observe=observe)
    tokens = []
    send = session._send_dgram

    def record(datagram):
        tokens.append(parse_coap(datagram)[3])
        send(datagram)

    session._send_dgram = record

    tok = session.subscribe(["course", "vs", "0"])

    assert appliance.dropped == []
    (primer_type, primer), (register_type, register) = appliance.requests
    assert primer_type == TYPE_NON and _block2(primer) == (0, False, szx)
    assert _observe(primer) == []
    assert register_type == TYPE_CON and _block2(register) is None
    assert _observe(register) == [OBSERVE_REGISTER]
    assert tokens == [tok, tok]
    # Block 0 arrived with M=1, so the whole body is read again.
    assert refetches == [
        ("/course/vs/0", {"legacy": False, "registration": True})]
    # Each answer takes its own branch of the dispatcher.
    assert (tok in session._observe_sequences) is observe
    assert (tok in session._observe_plain_response_mids) is not observe


def test_without_the_primer_the_register_response_cannot_arrive(monkeypatch):
    monkeypatch.setattr(dtls_session, "_block2_szx", lambda _limit: None)
    session, appliance, refetches = _observe_session(1024, monkeypatch)

    session.subscribe(["course", "vs", "0"])

    assert appliance.dropped and min(appliance.dropped) > 1024
    assert refetches == []


def test_without_a_limit_the_register_is_not_primed(monkeypatch):
    session, appliance, _refetches = _observe_session(None, monkeypatch)

    session.subscribe(["course", "vs", "0"])

    [(register_type, register)] = appliance.requests
    assert register_type == TYPE_CON and _observe(register) == [OBSERVE_REGISTER]


def test_a_server_that_answers_the_primer_gets_block2_on_the_register(
        monkeypatch):
    """Such a server stores no size, so the register carries Block2 NUM 0 at
    the primed size, and its block 0 then fits.

    The primer's answer is block 0 with M=1 on the observe token, so on the
    observe path it would queue a second refetch. Exactly one refetch means
    it stayed off that path."""
    session, appliance, refetches = _observe_session(
        1024, monkeypatch, answers_primer=True)
    delivered = []
    session.on_notification = lambda href, payload: delivered.append(href)

    session.subscribe(["course", "vs", "0"])

    assert appliance.dropped == []
    (primer_type, primer), (register_type, register) = appliance.requests
    assert primer_type == TYPE_NON and _block2(primer) == (0, False, 5)
    assert register_type == TYPE_CON and _block2(register) == (0, False, 5)
    assert _observe(register) == [OBSERVE_REGISTER]
    assert refetches == [
        ("/course/vs/0", {"legacy": False, "registration": True})]
    assert delivered == [] and session._pending == {}


def test_an_error_answer_to_the_primer_puts_no_block2_on_the_register(
        monkeypatch):
    session, appliance, _refetches = _observe_session(
        1024, monkeypatch, answers_primer=True, code=0x84)

    session.subscribe(["course", "vs", "0"])

    (_primer_type, primer), (_register_type, register) = appliance.requests
    assert _block2(primer) == (0, False, 5)
    assert _block2(register) is None
    assert _observe(register) == [OBSERVE_REGISTER]


def test_a_primer_that_cannot_be_sent_retires_the_token(monkeypatch):
    session, _appliance, _refetches = _observe_session(1024, monkeypatch)

    def refuse(_datagram):
        raise OSError("network is down")

    session._send_dgram = refuse

    with pytest.raises(OSError):
        session.subscribe(["course", "vs", "0"])
    assert session._observe_tokens == {} and session._pending == {}
