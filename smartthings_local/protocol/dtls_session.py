"""CoAP-over-DTLS client for Samsung appliances (RFC 7252 + 6347).

Replaces the TLS-over-TCP transport used in the original dryer bridge.
Both the oven (UDP/49154) and the dryer (UDP/49155) speak CoAP-over-DTLS
with the ECDHE-ECDSA-AES128-GCM-SHA256 cipher and a client cert.

Wire-level details that matter (from local-tools/oven-findings.md §17):
  * DTLS ciphertext MTU is 1200, and takes effect only with
    OP_NO_QUERY_MTU (see _new_dtls_connection). Without that option
    OpenSSL sends 256-byte records, and an RSA-2048 client flight goes out
    as ten datagrams instead of six. A Samsung freezer handled that burst
    unreliably. The certificate may still span two datagrams.
  * The appliance firmware uses ACK+separate-CON for the larger responses.
    The reader MUST correlate by (token, mid) — not arrival order —
    or interleaved one-shot / OBSERVE traffic mis-attributes.
  * Multi-block GET requires the SAME CoAP token across every block
    of the response ("token-stable Block2"). Fresh-token-per-block
    is silently dropped by the server, and a transfer that opens at
    NUM>0 under a token the server has not seen gets no reply at all.

Reader thread owns the UDP socket. Callers issue get()/post() and block
on a per-token Event the reader signals. OBSERVE notifications are
delivered via the on_notification callback.

A notification carries only the first block of a large representation
(RFC 7959 §2.6). Because a continuation cannot borrow the observation's
token (§3.4) and this server will not continue a transfer it did not
start, such a notification is withheld and the resource is re-read from
block 0 on a fresh one-shot token by a worker thread. See #39.
"""
import errno
import logging
import math
import os
import socket
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from uuid import UUID

from OpenSSL import SSL

from ..errors import (
    AuthenticationError,
    BlockwiseError,
    CertificateRejectedError,
    EndpointError,
    HandshakePeerCleanupError,
    HandshakeRefusedError,
    MalformedMessageError,
    PeerInitiatedHandshakeError,
    SessionClosedError,
    SessionError,
    FragmentLimitTimeoutError,
    SessionIdentifierError,
    SessionResetError,
    SessionTimeoutError,
)
from . import auth as _auth
from . import coap as _coap
from .auth import (
    AuthenticationProvider,
    CertificateAuth,
    FragmentingCertificateAuth,
    _connection_factory,
    SamsungServerProfile,
    ServerCertificateAuth,
)
from .coap import (
    ACCEPT,
    BLOCK1,
    BLOCK2,
    BLOCK2_COMPLETE,
    BLOCK_SZX,
    CF_CBOR,
    CONTENT_FORMAT,
    ETAG,
    MAX_BLOCK2_BLOCKS,
    METHOD_DELETE,
    METHOD_GET,
    METHOD_POST,
    OBSERVE,
    OBSERVE_DEREGISTER,
    OBSERVE_REGISTER,
    RESPONSE_EMPTY_ACK,
    RESPONSE_MESSAGE,
    RESPONSE_RESET,
    SIZE1,
    SIZE2,
    TYPE_CON,
    TYPE_NON,
    URI_PATH,
    URI_QUERY,
    Block2Accumulator,
    block_fields,
    block_value,
    build_coap,
    build_empty_reset,
    build_get_request,
    classify_coap_response,
    fmt_code,
)
from ._dtls_base import _ALERT_DECODE_ERROR
from .dtls_handshake import (
    _HANDSHAKE_POLL_S,
    _AbandonTranscript,
    _HvrPeerCleanupTranscript,
    _drive_dtls_handshake,
    _HandshakeCancelled,
    _send_advisory_datagram,
    _validate_mtu,
)
from .endpoint import open_host_filtered_udp_socket

# Private compatibility exports used by dtls_probe and existing callers.
_DTLS_CIPHERS = _auth._DTLS_CIPHERS
_OCF_ROOT_CA = _auth._OCF_ROOT_CA
_load_pem_chain = _auth._load_pem_chain
_split_dtls = _coap.split_dtls

logger = logging.getLogger(__name__)

# Diagnostic logging — when DEBUG_BRIDGE=1 in env, the bridge dumps
# every received CoAP frame, every /operational/state/vs/0 + /oven/vs/0
# + /power/vs/0 + /mode/vs/0-options rep change, the full link tree at
# seed time, and the /oic/res directory. Useful for reverse-engineering
# new resources and field semantics; otherwise quiet.
DEBUG_BRIDGE = os.environ.get('DEBUG_BRIDGE') == '1'

# Per-block retransmission: send up to this many times before giving up.
# Each attempt waits at most _BLOCK_ACK_TIMEOUT seconds (capped by the
# overall deadline). Matches RFC 7252 CON retransmit behaviour.
_BLOCK_MAX_ATTEMPTS = 3
_BLOCK_ACK_TIMEOUT  = 4.0
_MAX_BLOCK1_BODY_BYTES = 512 * 1024
_MAX_BLOCK1_REQUESTS = 1024

# The length of the token _next_tok mints. _request_size builds with the same
# length, so a size computed before the token exists is the size sent.
_REQUEST_TOKEN_BYTES = 4


def _request_size(options, payload):
    """Return the length of a CON request with these options and payload."""
    return len(build_coap(
        TYPE_CON, METHOD_POST, 0, bytes(_REQUEST_TOKEN_BYTES), options,
        payload))


def _block1_szx(base_options, extra_options, body_length, limit):
    """Return the first Block1 SZX: BLOCK_SZX, or less to fit ``limit``.

    The size is checked for the largest message of the upload: Size1, which
    only block 0 carries, together with a 3-byte Block1 value, which only a
    late block needs. A server can lower the SZX later but never raise it,
    so every later block fits too. Raises ValueError when no SZX fits, or
    when the SZX that fits needs more than _MAX_BLOCK1_REQUESTS blocks, so a
    body that cannot finish is refused before its first block.
    """
    if limit is None:
        return BLOCK_SZX
    size_width = max(1, (body_length.bit_length() + 7) // 8)
    options = list(base_options)
    options.append((SIZE1, body_length.to_bytes(size_width, 'big')))
    options.extend(extra_options)
    for szx in range(BLOCK_SZX, -1, -1):
        block = 1 << (szx + 4)
        sized = options + [(BLOCK1, block_value(1 << 16, 1, szx))]
        if _request_size(sized, bytes(block)) <= limit:
            if -(-body_length // block) > _MAX_BLOCK1_REQUESTS:
                raise ValueError(
                    'body_cbor needs more Block1 requests than allowed at '
                    f'the negotiated fragment length of {limit}')
            return szx
    raise ValueError(
        f'no Block1 size fits the negotiated fragment length of {limit}')


# The options a Block2 response can carry, each at its longest: ETag,
# Content-Format, Block2 and Size2. _block2_szx sizes a response with all of
# them, so the block it picks fits whatever subset the server sends.
_BLOCK2_RESPONSE_OPTIONS = (
    (ETAG, bytes(8)),
    (CONTENT_FORMAT, bytes(2)),
    (BLOCK2, bytes(3)),
    (SIZE2, bytes(4)),
)


def _block2_szx(limit):
    """Return the Block2 SZX for a read under ``limit``, or None.

    None means a read needs no primer: no length is in force, or a response
    carrying a full BLOCK_SZX block already fits it. Otherwise this is the
    largest SZX whose response fits. The appliance firmware answers block 0
    at BLOCK_SZX unless primed (see _send_block2_primer), and a response
    over the length ends the session.
    """
    if limit is None:
        return None
    for szx in range(BLOCK_SZX, -1, -1):
        size = _request_size(_BLOCK2_RESPONSE_OPTIONS, bytes(1 << (szx + 4)))
        if size <= limit:
            return None if szx == BLOCK_SZX else szx
    raise ValueError(
        f'no Block2 size fits the negotiated fragment length of {limit}')


# How long a primed read waits for an answer to the primer itself before it
# sends the plain GET. The firmware measured here never answers the primer;
# a server that does answers it as block 0. 0.3 s is the gap the 2026-11-19
# hardware run used between the two requests.
_PRIMER_SETTLE_S = 0.3

# The Accept value of the request that checks whether a primed read that drew
# nothing was for a missing resource (#155). The firmware answers a format it
# does not serve with 4.06 when the resource exists and 4.04 when it does not,
# both with no body, so the answer fits any fragment length. Measured on a
# dryer on 2026-12-24: /hass/state/vs/0 4.04 in 0.1 s, /device/0 4.06 in
# 0.4 s, and the session answered normally afterwards. That 4.06 is a
# property of this appliance firmware: ocf_discovery.py notes that a stock
# RT-OCF or iotivity-lite board serves Accept 10000. Block2 cannot make the
# check safe there, because this firmware does not answer a request for a
# small block 0 at all (see _send_block2_primer).
_EXISTENCE_PROBE_ACCEPT = (10000).to_bytes(2, 'big')
_EXISTENCE_PROBE_WAIT_S = 2.0


# Base per-attempt wait for a write retransmission, doubled per attempt
# (RFC 7252 §4.2). Retransmission itself is off by default: a device that
# is already dropping under load turns one lost write into several, and
# MID dedupe (§4.5) is unverified here, and the appliances do not reliably emit
# RST either. Enable per session via write_max_attempts once pacing has
# been shown insufficient on real hardware (LocalThings#384).
_WRITE_ACK_TIMEOUT = 2.0

# How often a request wait re-checks that the reader is still alive. Short
# enough that a mid-exchange reader death fails fast instead of burning
# the whole per-attempt timeout, long enough to stay off the CPU.
_BLOCK_LIVENESS_POLL_S = 0.25

# Inter-request pacing: minimum seconds between CoAP CON sends on one session.
# Samsung appliances drop requests when hit faster than their firmware
# ceiling (dryer ~14 req/s, oven ~8 req/s, dishwasher unknown). 5 req/s
# (200 ms) is conservative enough for all tested devices; tune per device
# once the ceiling is measured empirically.
_DEFAULT_RATE_LIMIT_RPS = 5.0

# Maximum relations held for OBSERVE refetch at once. A notification storm
# on more resources than this is already past what the 5/s ceiling can
# drain, so the excess is dropped rather than queued indefinitely.
_MAX_PENDING_REFETCH = 16

# Timeout for one notification refetch. Generous relative to a poll:
# the resource is known large (that is why it blocked) and the worker
# is serialized, so a slow one delays only later refetches.
_REFETCH_TIMEOUT_S = 15.0

# RFC 7641 section 3.4 compares the 24-bit Observe value as serial-number
# arithmetic. After 128 seconds without an accepted notification, receipt time
# is allowed to re-establish ordering after a server restart.
_OBSERVE_SEQUENCE_MODULUS = 1 << 24
_OBSERVE_SEQUENCE_HALF_RANGE = 1 << 23
_OBSERVE_SEQUENCE_RESET_S = 128.0
_MAX_OBSERVE_RELATIONS = 0xFF
# CA_MAX_TOKEN_LEN (cacommon.h:95). The width is what keeps a registration
# from inheriting a relation the appliance still holds on the same token;
# see the constructor for the measurements behind moving off one byte.
_OBSERVE_TOKEN_LEN = 8
_OBSERVE_TOKEN_ALLOC_ATTEMPTS = 8


class _EtagChanged(Exception):
    """Internal: the server's ETag changed partway through a Block2
    transfer, so the blocks in hand are from two different versions."""


def _openssl_error_reasons(error):
    """The reason strings OpenSSL recorded, and nothing else.

    A handshake that dies at the TLS layer raises ``SSL.Error``, and the
    only thing that says why is the alert inside it. That detail cannot
    go into the raised ``SessionError``: the errors module deliberately
    refuses arbitrary detail, because backend errors elsewhere can carry
    remote endpoints, local paths or credential metadata. So it goes to
    the local log instead, narrowed to the reason strings.

    Those are protocol vocabulary -- ``tlsv1 alert unknown ca``,
    ``sslv3 alert handshake failure``, ``Unexpected EOF`` -- and name
    the failure without naming the peer.
    """
    reasons = []
    first = error.args[0] if error.args else None
    if isinstance(first, (list, tuple)):
        for entry in first:
            if isinstance(entry, (list, tuple)) and entry:
                reasons.append(str(entry[-1]))
            elif isinstance(entry, str):
                reasons.append(entry)
    else:
        reasons.extend(arg for arg in error.args if isinstance(arg, str))
    return ', '.join(r for r in reasons if r) or type(error).__name__


@dataclass(frozen=True, slots=True)
class ObserveDelivery:
    """One representation delivered on an Observe relation.

    ``registration`` separates the server's answer to the register CON
    from a change the server chose to send. RFC 7641 §3.2 makes the
    first response on the token the answer to the registration, and a
    consumer that treats it as a push reports a device as pushing when
    it has only replied to being asked. The session is the only layer
    that can tell them apart, since the token, the Message ID and the
    Observe option are all resolved here and none of them reach a
    caller.

    ``query`` completes the relation identity: the same href can carry
    several query-qualified relations, each registering separately.

    ``sequence`` is the Observe option value (§3.4), or ``None`` on the
    optionless responses some Samsung firmware sends. ``legacy`` marks a
    relation promoted to that optionless path.
    """

    href: str
    payload: bytes
    query: tuple[str, ...] = ()
    registration: bool = False
    sequence: int | None = None
    legacy: bool = False


@dataclass(slots=True)
class _MidExchange:
    """One pending request, indexed independently by token and MID."""

    pending: tuple[threading.Event, dict]
    acknowledged: bool = False


# ICMP errors a connected UDP socket surfaces on the next recv. On these
# appliances they show up while the device is rebooting, while it holds an
# orphaned association, or across a router blip, and the next datagram
# usually works. UDP delivery was never guaranteed, so treat them as
# advisory and keep reading. Unconnected sockets never see any of this,
# which is why the reader survived them before the connected-socket change
# in d677c72 (v0.1.3). The session moved back to an unconnected socket for
# issue #66, so this set is now defensive: it costs nothing and still covers
# any caller that supplies a connected socket adapter of its own.
_ADVISORY_ERRNOS = frozenset(
    value for value in (
        getattr(errno, name, None)
        for name in ('ECONNREFUSED', 'EHOSTUNREACH', 'ENETUNREACH',
                     'EHOSTDOWN', 'ENETDOWN')
    ) if value is not None
)

def _validate_handshake_timeout(timeout, default):
    """Return one finite, positive DTLS handshake timeout."""
    value = default if timeout is None else timeout
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError('timeout must be a number or None')
    try:
        value = float(value)
    except OverflowError:
        raise ValueError(
            'timeout must be a positive finite number or None') from None
    if not math.isfinite(value) or value <= 0:
        raise ValueError('timeout must be a positive finite number or None')
    return value


_MAX_REQUEST_OPTION_BYTES = 1024
_MAX_REQUEST_OPTION_COUNT = 32
_MAX_REQUEST_OPTION_NUMBER = 65535
# ACCEPT is managed, so a caller cannot ask in another dialect. That is
# deliberate rather than an oversight: both appliances measured here answer
# /oic/res with 4.06 when asked with Accept 10000, the oven on its plaintext
# and DTLS transports alike (2026-09-14), so the OCF 1.0 dialect removes the
# representation instead of enriching it. See the notes in ocf_discovery.
_MANAGED_REQUEST_OPTIONS = frozenset((
    URI_PATH, URI_QUERY, OBSERVE, CONTENT_FORMAT, ACCEPT,
    BLOCK2, BLOCK1, SIZE2, SIZE1,
))


def _validated_text_options(values, *, name, allow_empty):
    """Return bounded UTF-8 option values without echoing caller data."""
    if isinstance(values, (str, bytes, bytearray, memoryview)):
        raise TypeError(f'{name} must be an iterable of strings')
    try:
        iterator = iter(values)
    except TypeError:
        raise TypeError(f'{name} must be an iterable of strings') from None
    result = []
    for value in iterator:
        if len(result) >= _MAX_REQUEST_OPTION_COUNT:
            raise ValueError(f'{name} must contain at most 32 values')
        if not isinstance(value, str):
            raise TypeError(f'{name} values must be strings')
        try:
            encoded = value.encode('utf-8')
        except UnicodeEncodeError:
            raise ValueError(f'{name} values must be valid UTF-8') from None
        if (not allow_empty and not encoded) or \
                len(encoded) > _MAX_REQUEST_OPTION_BYTES:
            raise ValueError(f'{name} values must be non-empty and bounded')
        result.append(value)
    return tuple(result)


def _validated_observe_paths(paths):
    """Return unique bounded Observe paths and their canonical hrefs."""
    if isinstance(paths, (str, bytes, bytearray, memoryview)):
        raise TypeError('paths must be an iterable of path iterables')
    try:
        iterator = iter(paths)
    except TypeError:
        raise TypeError(
            'paths must be an iterable of path iterables') from None
    result = []
    seen_hrefs = set()
    for index, path in enumerate(iterator):
        if index >= _MAX_OBSERVE_RELATIONS:
            raise ValueError('paths must contain at most 255 paths')
        normalized = _validated_text_options(
            path, name='path', allow_empty=False)
        href = '/' + '/'.join(normalized)
        if href in seen_hrefs:
            continue
        seen_hrefs.add(href)
        result.append((normalized, href))
    return tuple(result)


def _validated_observe_query_overrides(queries_by_href, target_hrefs):
    """Validate explicit path-to-query overrides before relation mutation."""
    if queries_by_href is None:
        return {}
    if not isinstance(queries_by_href, Mapping):
        raise TypeError('queries_by_href must be a mapping or None')
    if len(queries_by_href) > len(target_hrefs):
        raise ValueError('queries_by_href contains a non-target href')
    result = {}
    for href, query in queries_by_href.items():
        if not isinstance(href, str):
            raise TypeError('queries_by_href keys must be href strings')
        if href not in target_hrefs:
            raise ValueError('queries_by_href contains a non-target href')
        result[href] = _validated_text_options(
            query, name='query', allow_empty=False)
    return result


def _validated_block2_limit(value, *, name):
    """Return a per-call Block2 cap, or None to keep the default."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f'{name} must be a positive integer or None')
    if value <= 0:
        raise ValueError(f'{name} must be a positive integer or None')
    return value


def _validated_extra_options(extra_options):
    """Return bounded, ordered options not owned by the request methods."""
    if isinstance(extra_options, (str, bytes, bytearray, memoryview)):
        raise TypeError('extra_options must contain (number, bytes) tuples')
    try:
        iterator = iter(extra_options)
    except TypeError:
        raise TypeError(
            'extra_options must contain (number, bytes) tuples') from None
    result = []
    previous = -1
    for item in iterator:
        if len(result) >= _MAX_REQUEST_OPTION_COUNT:
            raise ValueError('extra_options must contain at most 32 values')
        if not isinstance(item, tuple) or len(item) != 2:
            raise TypeError(
                'extra_options must contain (number, bytes) tuples')
        number, value = item
        if isinstance(number, bool) or not isinstance(number, int):
            raise TypeError('extra option numbers must be integers')
        if not 1 <= number <= _MAX_REQUEST_OPTION_NUMBER:
            raise ValueError('extra option numbers must be bounded')
        if number < previous:
            raise ValueError('extra options must be ordered by number')
        if number in _MANAGED_REQUEST_OPTIONS:
            raise ValueError('extra option is managed by the CoAP transport')
        if not isinstance(value, bytes):
            raise TypeError('extra option values must be bytes')
        if len(value) > _MAX_REQUEST_OPTION_BYTES:
            raise ValueError('extra option values must be bounded')
        result.append((number, value))
        previous = number
    return tuple(result)


class ConnectCancellation:
    """One-way, socket-backed cancellation signal for ``connect()``.

    Each active connection attempt receives its own wake socket. ``set()``
    makes every subscribed socket readable immediately, without a polling
    thread. Session shutdown shares that wake path without changing a
    caller-supplied signal.
    """

    __slots__ = ("_is_set", "_lock", "_writers")

    def __init__(self) -> None:
        self._is_set = False
        self._lock = threading.Lock()
        self._writers: set[socket.socket] = set()

    def set(self) -> None:
        """Cancel current and future connection attempts using this signal."""
        with self._lock:
            if self._is_set:
                return
            self._is_set = True
            for writer in self._writers:
                try:
                    writer.send(b"\0")
                except OSError:
                    pass

    def is_set(self) -> bool:
        """Return whether cancellation has been requested."""
        with self._lock:
            return self._is_set

    def _subscribe(self) -> tuple[socket.socket, socket.socket]:
        reader, writer = socket.socketpair()
        reader.setblocking(False)
        try:
            self._subscribe_writer(writer)
        except Exception:
            reader.close()
            writer.close()
            raise
        return reader, writer

    def _subscribe_writer(self, writer: socket.socket) -> None:
        """Attach an existing wake writer without taking ownership of it."""
        with self._lock:
            self._writers.add(writer)
            if self._is_set:
                writer.send(b"\0")

    def _unsubscribe_writer(self, writer: socket.socket) -> bool:
        """Detach a shared wake writer and report cancellation state."""
        with self._lock:
            self._writers.discard(writer)
            return self._is_set

    def _unsubscribe(
        self,
        reader: socket.socket,
        writer: socket.socket,
    ) -> bool:
        interrupted = self._unsubscribe_writer(writer)
        reader.close()
        writer.close()
        return interrupted


# A DTLS client never legitimately receives a ClientHello. An OCF server with
# a message for an endpoint it holds no session for opens one itself
# (CAencryptSsl -> InitiateTlsHandshake, ca_adapter_net_ssl.c:2010,2040), and
# because its peer table is keyed on address and port with no role (GetSslPeer,
# :1074), our own ClientHello is then stepped into that client-role context and
# rejected. Its ServerHello parser sends a fatal decode_error (mbedTLS
# ssl_cli.c:1759-1765), and the adapter's failure path adds handshake_failure
# and removes the peer (SSL_CHECK_FAIL at :2234, :215-247 calling
# RemovePeerFromList), so the next handshake wins. Detect the collision so the
# caller can retry at once instead of reading it as a session fault.
#
# Line numbers are TizenRT's iotivity_1.2-rel fork at e590f30ab, which is what
# the appliances tested here run. Upstream IoTivity classic numbers differ by
# hundreds of lines (CAencryptSsl is at 1520 there), and upstream also predicts
# handshake behaviour these appliances do not show, so the fork is the tree to
# read.
_CONTENT_TYPE_HANDSHAKE = 22
_HANDSHAKE_CLIENT_HELLO = 1
_DTLS_RECORD_HEADER_LEN = 13
_CONTENT_TYPE_ALERT = 21
_HANDSHAKE_HELLO_VERIFY_REQUEST = 3
_HANDSHAKE_SERVER_HELLO = 2
_HANDSHAKE_HEADER_LEN = 12
_ALERT_LEVEL_FATAL = 2
# The TLS alert description handshake_failure (RFC 5246 7.2.2).
_ALERT_HANDSHAKE_FAILURE = 40


def _alert_signals_peer_handshake(conn):
    """Return whether the engine's failure is the collision seen by alert.

    The appliance firmware keys its DTLS peers on address and port, with no
    role. When it has opened its own handshake toward our port, our first
    ClientHello lands in its client-role context, whose ServerHello parser
    answers with decode_error (mbedTLS ssl_cli.c:1759-1765 in the fork named
    above). Its own ClientHello may have arrived while no socket of ours was
    open, so `_carries_peer_client_hello` never sees it, and alert 50 straight
    after our first ClientHello is the only sign left.

    A server-side refusal of a malformed first ClientHello also sends
    decode_error in this state (ssl_srv.c:1715-1722), so it is treated the
    same: the session raises `PeerInitiatedHandshakeError`, whose caller
    owns the retry policy, and the log still names the alert. Only the
    collision adds handshake_failure, but the engines stop at the first
    fatal alert.
    Only the pure-Python engines record the alert's state; OpenSSL does not.
    """
    alert = getattr(conn, 'peer_fatal_alert', None)
    return alert == (_ALERT_DECODE_ERROR, 'sent_hello')


def _epoch0_records(datagram):
    """Yield (content type, fragment) for each epoch-0 record in a datagram.

    Stops at the first truncated record. A later epoch is encrypted, so it is
    skipped.
    """
    offset = 0
    while offset + _DTLS_RECORD_HEADER_LEN <= len(datagram):
        length = int.from_bytes(datagram[offset + 11:offset + 13], 'big')
        end = offset + _DTLS_RECORD_HEADER_LEN + length
        if end > len(datagram):
            return
        if datagram[offset + 3:offset + 5] == b'\x00\x00':
            yield datagram[offset], datagram[offset + _DTLS_RECORD_HEADER_LEN:end]
        offset = end


def _carries_hello_verify_request(datagram):
    """Return whether a datagram holds an unencrypted HelloVerifyRequest."""
    return any(
        ctype == _CONTENT_TYPE_HANDSHAKE
        and fragment[:1] == bytes([_HANDSHAKE_HELLO_VERIFY_REQUEST])
        for ctype, fragment in _epoch0_records(datagram))


def _carries_server_hello(datagram):
    """Return whether a datagram holds an unencrypted ServerHello.

    Every handshake message in each epoch-0 record is examined, not only the
    first, so a ServerHello packed behind another message is still found.
    """
    for ctype, fragment in _epoch0_records(datagram):
        if ctype != _CONTENT_TYPE_HANDSHAKE:
            continue
        offset = 0
        while offset + _HANDSHAKE_HEADER_LEN <= len(fragment):
            if fragment[offset] == _HANDSHAKE_SERVER_HELLO:
                return True
            fragment_length = int.from_bytes(
                fragment[offset + 9:offset + 12], 'big')
            offset += _HANDSHAKE_HEADER_LEN + fragment_length
    return False


def _carries_handshake_failure(datagram):
    """Return whether a datagram holds an unencrypted fatal handshake_failure.

    The appliance firmware's adapter sends this alert for most handshake
    errors that it reports itself: SSL_CHECK_FAIL, which skips a list of
    return codes, passes HANDSHAKE_FAILURE at ca_adapter_net_ssl.c:2234 in
    the fork named above. So the caller counts
    it as a refusal only before a ServerHello arrives. After that, the alert
    can answer a fault in our own client flight. It is read from the record,
    not from the backend's error, so the pyOpenSSL path and the pure-Python
    engines classify it alike.
    """
    return any(
        ctype == _CONTENT_TYPE_ALERT
        and fragment[:2] == bytes([_ALERT_LEVEL_FATAL, _ALERT_HANDSHAKE_FAILURE])
        for ctype, fragment in _epoch0_records(datagram))


def _carries_peer_client_hello(datagram):
    """Return whether a datagram holds an unencrypted ClientHello record.

    Only epoch 0 is inspected: a later epoch is encrypted, so its handshake
    type cannot be read and a peer-initiated first flight never appears there.

    Only the *first* handshake message in each record is examined, so a
    ClientHello coalesced behind another handshake message in one record is
    not detected. A peer opening its own session sends that ClientHello as
    the first message of its first flight, which is the case this classifies;
    missing the coalesced form costs the fast retry, not correctness, since
    the caller then reports an ordinary session fault.
    """
    offset = 0
    while offset + _DTLS_RECORD_HEADER_LEN <= len(datagram):
        length = int.from_bytes(datagram[offset + 11:offset + 13], 'big')
        end = offset + _DTLS_RECORD_HEADER_LEN + length
        if end > len(datagram):
            return False
        fragment = datagram[offset + _DTLS_RECORD_HEADER_LEN:end]
        if (datagram[offset] == _CONTENT_TYPE_HANDSHAKE
                and datagram[offset + 3:offset + 5] == b'\x00\x00'
                and fragment[:1] == bytes([_HANDSHAKE_CLIENT_HELLO])):
            return True
        offset = end
    return False


# The fatal alerts of RFC 5246 §7.2 that are about a certificate:
# bad_certificate, unsupported_certificate, certificate_revoked,
# certificate_expired, certificate_unknown, unknown_ca and access_denied.
# decrypt_error (51) is left out, because it also covers a Finished that does
# not verify, and so is handshake_failure (40), which names no cause.
_CERTIFICATE_ALERTS = frozenset({42, 43, 44, 45, 46, 48, 49})
_HANDSHAKE_CERTIFICATE = 11
_EMPTY_CERTIFICATE_LIST_LEN = 3


def _offers_certificate(record):
    """Return whether a sent record starts a Certificate that holds one.

    A client with no certificate answers a CertificateRequest with an empty
    list, which offers the peer nothing to refuse.
    """
    return (
        record[0] == _CONTENT_TYPE_HANDSHAKE
        and record[3:5] == b'\x00\x00'
        and record[13:14] == bytes([_HANDSHAKE_CERTIFICATE])
        and int.from_bytes(record[14:17], 'big') > _EMPTY_CERTIFICATE_LIST_LEN
    )


def _carries_certificate_alert(datagram):
    """Return whether a datagram holds a readable fatal certificate alert.

    Only epoch 0 is inspected, because a later epoch is encrypted. The peer
    judges our certificate before it sends its ChangeCipherSpec, so its
    refusal is in the clear.
    """
    return any(
        ctype == _CONTENT_TYPE_ALERT
        and len(fragment) == 2
        and fragment[0] == _ALERT_LEVEL_FATAL
        and fragment[1] in _CERTIFICATE_ALERTS
        for ctype, fragment in _epoch0_records(datagram))


class DtlsCoapSession:
    """Single sustained DTLS-CoAP session.

    Caller drives lifecycle:
        sess = DtlsCoapSession(host, port, cert_path=cert, key_path=key)
        sess.connect()
        sess.start_reader()
        sess.subscribe([...], on_notification=cb)   # OBSERVE
        code, body = sess.get(['device', '0'])      # Block2 fetch
        code, _    = sess.post(['mode','vs','0'], cbor)
        sess.close()

    Authentication comes from an immutable provider. For compatibility,
    cert_path/key_path and cert_pem/key_pem create a CertificateAuth provider
    internally — exactly one legacy pair is required when auth is omitted.
    """

    HANDSHAKE_TIMEOUT_S = 12.0
    READER_RECV_TIMEOUT_S = 1.0  # short so stop_event propagates quickly
    # Safety bound for Block2 fetches. The shared constant is the payload cap
    # in blocks of the size we ask for, so this agrees with the byte cap the
    # accumulator enforces beside it; #122 arrived because they did not.
    MAX_BLOCKS = MAX_BLOCK2_BLOCKS

    def __init__(self, host, port, cert_path=None, key_path=None, *,
                 cert_pem=None, key_pem=None,
                 on_notification=None, mtu=1200,
                 rate_limit_rps: float = _DEFAULT_RATE_LIMIT_RPS,
                 local_port=None, family=socket.AF_UNSPEC,
                 write_max_attempts: int = 1,
                 auth: AuthenticationProvider | None = None,
                 on_legacy_notification=None,
                 on_observe_pending=None,
                 on_observe_error=None,
                 on_observe_delivery=None):
        file_supplied = cert_path is not None or key_path is not None
        memory_supplied = cert_pem is not None or key_pem is not None
        if auth is not None and (file_supplied or memory_supplied):
            raise ValueError(
                "pass auth or legacy certificate arguments, not both")
        if auth is None and file_supplied and memory_supplied:
            raise ValueError(
                "pass either cert_path/key_path or cert_pem/key_pem, not both")
        if auth is None and memory_supplied:
            if cert_pem is None or key_pem is None:
                raise ValueError("cert_pem and key_pem must be passed together")
        elif auth is None and (cert_path is None or key_path is None):
            raise ValueError(
                "must pass either cert_path/key_path or cert_pem/key_pem")
        if auth is not None and not isinstance(auth, AuthenticationProvider):
            raise TypeError("auth must implement AuthenticationProvider")

        self.host = host
        self.port = port
        self.cert_path = str(cert_path) if cert_path is not None else None
        self.key_path  = str(key_path) if key_path is not None else None
        self.cert_pem = cert_pem
        self.key_pem  = key_pem
        if auth is None:
            if cert_pem is not None:
                auth = CertificateAuth.from_memory(cert_pem, key_pem)
            else:
                auth = CertificateAuth.from_files(self.cert_path, self.key_path)
        self.auth = auth
        self.on_notification = on_notification  # fn(href, payload_bytes)
        self.on_legacy_notification = on_legacy_notification
        self.on_observe_pending = on_observe_pending
        self.on_observe_error = on_observe_error
        # fn(ObserveDelivery). Takes precedence over on_notification and
        # on_legacy_notification, which carry only (href, payload) and so
        # cannot express which delivery answered the register CON, nor
        # which query-qualified relation it belongs to.
        self.on_observe_delivery = on_observe_delivery
        _validate_mtu(mtu)
        self.mtu = mtu
        self._min_req_interval = 1.0 / rate_limit_rps
        self._write_max_attempts = max(1, int(write_max_attempts))
        # Optional fixed UDP source port. A client that dies without
        # close_notify leaves its peer entry live on the device, keyed to
        # the old 5-tuple. Reconnecting from a fresh ephemeral port presents
        # as a new peer and leaves that entry in place; where the peer table
        # has no cap, no idle timeout and no LRU, as in the firmware these
        # appliances run, those entries accumulate. Binding the same source
        # port on every connect re-handshakes over the SAME 5-tuple, which
        # the device answers by destroying the stale peer, since a
        # ClientHello is not application data it can read. Verified accepted
        # on the oven, 2026-07-26, and measured to cost the dryer one extra
        # ClientHello and the oven nothing.
        #
        # One correction to what this comment used to say. It is not RFC
        # 6347 §4.2.8: that lineage is tinydtls, and nothing here waits on a
        # device-side timer to reap the old association.
        self.local_port = local_port
        self.family = family

        self.sock = None
        self.conn = None
        self.dest = None
        self.endpoint = None
        # Populated only when a SamsungServerProfile verified the peer. The
        # UUID comes from the authenticated hardware-certificate subject; it
        # is not necessarily the OCF device UUID returned by /oic/d.
        self.server_certificate_identity = None

        # Terminal session shutdown has its own wake signal so
        # quiesce_for_close() can interrupt connect() even when the caller did
        # not supply a ConnectCancellation. The lifecycle lock makes handshake
        # publication atomic with that one-way transition.
        self._lifecycle_cancel = ConnectCancellation()
        self._lifecycle_lock = threading.Lock()

        self._send_lock = threading.Lock()
        # Only the thread performing orderly close may send an Observe
        # deregistration after terminal quiescence. A thread-local exception
        # keeps concurrent application senders blocked without changing the
        # existing private send-hook signatures used by test/session adapters.
        self._orderly_close_send_thread_id = None
        # Guards the MID/token counters and pending-request registries.
        # The refetch worker makes the session its own second concurrent
        # get() caller, so two threads can mint tokens at once; without
        # this they can collide and one transfer silently absorbs the
        # other's blocks.
        self._state_lock = threading.Lock()
        # Serialize public relation mutations without holding _state_lock over
        # network sends. The reader must remain free to dispatch an immediate
        # registration response while refresh, unsubscribe, or close runs.
        self._observe_operation_lock = threading.RLock()
        # Randomize MID and token counter starting points so reconnects
        # don't reuse identifiers from previous sessions — the
        # appliance appears to remember observer state across DTLS
        # sessions, and re-registering with a token it still thinks is
        # active is silently no-ops.
        self._mid = int.from_bytes(os.urandom(2), 'big')
        self._tok_counter = int.from_bytes(os.urandom(4), 'big')
        # OBSERVE tokens are 8 bytes, the CoAP maximum (CA_MAX_TOKEN_LEN,
        # cacommon.h:95), drawn fresh at random per registration.
        #
        # The firmware line numbers below are from the fork these
        # appliances run, TizenRT's iotivity_1.2-rel; docs/firmware-families.md
        # carries the tree and the pin they were read at.
        #
        # They were one byte until 2026-09-25, on the reasoning in 8775f7a
        # (2026-05-31): "Samsung RT-OCF silently drops registrations with
        # TKL>1 ... symptom was that writes returned 2.04 but the appliance
        # never pushed state changes". That symptom is the cloud gate: two
        # days earlier an A/B test had already found that these appliances
        # accept OBSERVE registrations and never fire while their cloud
        # connection is down. The commit also changed six other things,
        # among them a pyOpenSSL reader-loop locking fix, so the width was
        # never the isolated variable. Measured on both appliances on
        # 2026-09-18 and again on 2026-09-25: tokens of 1, 2, 3, 4, 5 and 8
        # bytes all register, each confirmed by a deregistration that only
        # answers for a token the stack holds, and a 1-byte and an 8-byte
        # relation on one resource both receive every notification in the
        # same millisecond. See
        # local-tools/HARDWARE-RESULTS-2026-09-25-token-widths.md.
        #
        # Width is what defends against the collision. The observer lookup
        # compares only the *incoming* token's length (ocobserve.c:518), so
        # a short token matching a held token's first bytes collides with
        # it, the registration is dropped in silence (ocresource.c:1213)
        # and the old relation keeps the token — after which its
        # notifications arrive here labelled with whatever href we have
        # since mapped that token to. Reproduced on hardware 2026-09-25
        # (HARDWARE-RESULTS-2026-09-25-forced-collision.md). One byte gave
        # 192 starting values; eight must match on all eight bytes.
        #
        # Still random rather than derived from the href. Deriving it makes
        # a same-href collision harmless instead of merely improbable, and
        # makes connect-time deregistration possible, but that is a second
        # variable and it waits for this one to be seen in the field.
        #
        # Transition: relations left by pre-8-byte builds are stored in a
        # buffer of their own length (OICMalloc, ocobserve.c:429), so the
        # firmware reads past them when comparing our longer token. It
        # already does exactly that in its own logging path. Those
        # relations age out through the three-strike notification path or
        # a reboot.
        # token (bytes) → (Event, container_dict)
        self._pending = {}
        # request MID (int) → _MidExchange. Empty ACK and RST frames carry
        # no token, so request lifecycle state must also be reachable by the
        # MID that was registered before send.
        self._pending_mids = {}
        # token (bytes) → href (str)
        self._observe_tokens = {}
        # An Observe relation is identified by path plus URI query. Keep the
        # exact registration options for refetch and deregistration.
        self._observe_queries = {}
        # Some Samsung generations return a plain initial 2.05 and later push
        # on the same token without RFC 7641's Observe option. One later packet
        # with a different MID is required before that relation is trusted.
        self._observe_plain_response_mids = {}
        self._legacy_observe_tokens = set()
        self._legacy_observe_mids = {}
        # token → (last accepted 24-bit Observe value, monotonic receipt time)
        self._observe_sequences = {}

        # OBSERVE refetch queue: (href, query, legacy) → sequence number of the
        # newest notification that asked for it. Drained by a worker thread
        # because _dispatch_coap cannot block (see _queue_refetch).
        self._refetch_cond = threading.Condition()
        self._refetch_pending = {}
        self._refetch_seq = 0
        self._refetch_thread = None

        self._stop = threading.Event()
        self._reader_thread = None
        # Set while the reader owns the socket. Cleared when it exits for
        # any reason, so callers fail fast through _check_live() instead of
        # waiting out a request timeout against a session nobody is reading.
        self._reader_running = threading.Event()
        self._last_send_ts = 0.0

    def pace(self) -> None:
        """Sleep only the part of the rate-limit interval not already consumed
        since the last real send. Uses _stop so session teardown wakes it."""
        remaining = self._min_req_interval - (time.monotonic() - self._last_send_ts)
        if remaining > 0:
            self._stop.wait(remaining)

    def _pace_orderly_close(self) -> None:
        """Honor request spacing after terminal quiescence.

        ``quiesce_for_close()`` sets ``_stop`` so ordinary paced work wakes
        immediately.  A later orderly close still has to space its explicit
        Observe deregistrations, so this teardown-only path cannot wait on the
        already-set event.
        """
        remaining = self._min_req_interval - (time.monotonic() - self._last_send_ts)
        if remaining > 0:
            time.sleep(remaining)

    # ---- lifecycle ---------------------------------------------------

    def _new_dtls_connection(self, cancel):
        """Build the DTLS connection for one handshake attempt.

        The single construction site for a session's connection, so an
        engine other than pyOpenSSL can be reached without an isinstance
        fork spreading through connect() and the reader loop.

        A provider may answer ``create_dtls_connection``, owning its own
        engine and never seeing an ``SSL.Context``. That is
        :class:`~smartthings_local.protocol.auth.DtlsConnectionProvider`, and
        the connection it returns is
        :class:`~smartthings_local.protocol.auth.DtlsConnection`. Both are
        supported API; the private ``_create_dtls_connection`` this package
        used first is still consulted, with a ``FutureWarning``.

        The contract the connection has to meet, which those two types state
        in full:

        - Return a fresh connection for this attempt, already in client
          state, with ``mtu`` applied.
        - Own no socket, and start no network I/O. The caller owns the
          socket, the cancellation and deadline handling, and publishing
          the session.
        - Raise and behave like the memory-BIO subset of
          ``OpenSSL.SSL.Connection`` that ``_drive_dtls_handshake`` drives:
          ``WantReadError`` until a handshake completes, ``ZeroReturnError``
          on an orderly close, ``Error`` otherwise.

        Cancellation is checked before and after the provider's work, never
        inside it. A ``configure_context`` or factory call already blocked
        on a slow PEM read is not interrupted; what the checks guarantee is
        that no socket is created once cancellation is set.
        """
        factory = _connection_factory(self.auth)
        if factory is not None:
            conn = factory(mtu=self.mtu)
            if self._lifecycle_cancel.is_set() or \
                    (cancel is not None and cancel.is_set()):
                raise SessionClosedError()
            return conn

        ctx = SSL.Context(SSL.DTLS_METHOD)
        self.auth.configure_context(ctx)
        if self._lifecycle_cancel.is_set() or \
                (cancel is not None and cancel.is_set()):
            raise SessionClosedError()

        # Without this OpenSSL ignores the MTU set below: it asks the BIO for a
        # path MTU, a memory BIO has none, and it falls back to 256-byte
        # records. It belongs here and not in the provider, because a
        # connection that has the option and no MTU cannot handshake.
        ctx.set_options(SSL.OP_NO_QUERY_MTU)
        conn = SSL.Connection(ctx, None)
        conn.set_connect_state()
        conn.set_ciphertext_mtu(self.mtu)
        if self._lifecycle_cancel.is_set() or \
                (cancel is not None and cancel.is_set()):
            raise SessionClosedError()
        return conn

    def connect(
        self,
        *,
        timeout: float | None = None,
        cancel: ConnectCancellation | None = None,
        cleanup_hvr_peer: bool = False,
    ):
        """Perform a cancellable DTLS handshake using a monotonic deadline.

        ``timeout`` overrides ``HANDSHAKE_TIMEOUT_S`` for this call. OpenSSL
        owns DTLS retransmission timing while every receive is capped by the
        remaining budget, so wall-clock adjustments cannot change the bound.
        Once OpenSSL reports completion, that completed session is retained
        even if the call returns just after the deadline. A
        ``ConnectCancellation`` wakes the network wait immediately and does not
        alter an already established session.

        A handshake given up by cancellation or deadline, after the peer
        answered and before our ChangeCipherSpec, ends with one epoch-0 fatal
        ``handshake_failure``, so the peer drops the half-open handshake it
        may hold for this client. The decision reads only the records on the
        wire, so it is the same for every provider. The alert is advisory:
        it is sent without blocking, and the exception raised is unchanged.

        ``cleanup_hvr_peer`` is an opt-in recovery signal for a
        Samsung-profiled handshake that times out after only the DTLS cookie
        exchange. It requires a fixed local port, sends the same alert in
        place of the default one, raises ``HandshakePeerCleanupError`` when
        that alert left, and leaves retry policy to the caller.
        """
        handshake_timeout = _validate_handshake_timeout(
            timeout, self.HANDSHAKE_TIMEOUT_S)
        if cancel is not None and not isinstance(cancel, ConnectCancellation):
            raise TypeError("cancel must be a ConnectCancellation or None")
        if type(cleanup_hvr_peer) is not bool:
            raise TypeError("cleanup_hvr_peer must be a bool")
        if cleanup_hvr_peer and isinstance(
                self.auth, FragmentingCertificateAuth):
            # The exact-type rule below would refuse it too, but with a message
            # that blames a profile the provider may well carry.
            raise ValueError(
                "HVR peer cleanup is for the pyOpenSSL certificate providers, "
                "not FragmentingCertificateAuth"
            )
        if cleanup_hvr_peer and (
            type(self.auth) not in (CertificateAuth, ServerCertificateAuth)
            or type(getattr(self.auth, "_server_profile", None))
            is not SamsungServerProfile
        ):
            raise ValueError(
                "HVR peer cleanup requires a Samsung server profile"
            )
        if cleanup_hvr_peer and (
            isinstance(self.local_port, bool)
            or not isinstance(self.local_port, int)
            or not 1 <= self.local_port <= 65535
        ):
            raise ValueError(
                "HVR peer cleanup requires a fixed non-zero local port"
            )
        if self._lifecycle_cancel.is_set() or \
                (cancel is not None and cancel.is_set()):
            raise SessionClosedError()
        deadline = time.monotonic() + handshake_timeout
        conn = self._new_dtls_connection(cancel)

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise SessionTimeoutError()
        sock, endpoint = open_host_filtered_udp_socket(
            self.host,
            self.port,
            family=self.family,
            local_port=self.local_port,
            timeout=min(_HANDSHAKE_POLL_S, remaining),
        )
        dest = endpoint.sockaddr
        if self._lifecycle_cancel.is_set() or \
                (cancel is not None and cancel.is_set()):
            sock.close()
            raise SessionClosedError()

        wake_subscription = None
        subscription_failed = False
        wake_owner = cancel or self._lifecycle_cancel
        lifecycle_writer_shared = cancel is not None
        # Production endpoints are real sockets and can share select() with
        # the wake socket. Retain the timeout-driven path for structural socket
        # adapters that intentionally expose no file descriptor.
        if callable(getattr(sock, "fileno", None)):
            try:
                wake_subscription = wake_owner._subscribe()
                if lifecycle_writer_shared:
                    self._lifecycle_cancel._subscribe_writer(
                        wake_subscription[1])
            except OSError:
                subscription_failed = True
        if subscription_failed:
            if wake_subscription is not None:
                if lifecycle_writer_shared:
                    self._lifecycle_cancel._unsubscribe_writer(
                        wake_subscription[1])
                wake_owner._unsubscribe(*wake_subscription)
            sock.close()
            raise SessionError() from OSError(
                "connection cancellation setup failed"
            )

        backend_failed = False
        io_failed = False
        cancelled = False
        interrupted = False
        completed = False
        cleanup_transcript = (
            _HvrPeerCleanupTranscript() if cleanup_hvr_peer else None
        )
        # Whatever the provider, a handshake given up after the peer answered
        # ends with one alert, so the peer drops any half-open state (#170).
        abandon_transcript = _AbandonTranscript()
        peer_client_hello = False
        peer_initiated = False
        certificate_offered = False
        certificate_refused = False
        cookie_seen = False
        server_hello_seen = False
        refused_after_cookie = False

        def note_received(datagram):
            nonlocal peer_client_hello, cookie_seen, server_hello_seen
            nonlocal refused_after_cookie, certificate_refused
            if not peer_client_hello and _carries_peer_client_hello(datagram):
                peer_client_hello = True
            # Checked before the alert, so a ServerHello in the same datagram
            # as the alert still counts as having arrived first.
            if cookie_seen and not server_hello_seen and \
                    _carries_server_hello(datagram):
                server_hello_seen = True
            if cookie_seen and not server_hello_seen and \
                    _carries_handshake_failure(datagram):
                refused_after_cookie = True
            if not cookie_seen and _carries_hello_verify_request(datagram):
                cookie_seen = True
            # An alert that comes before our Certificate cannot be about it.
            if certificate_offered and _carries_certificate_alert(datagram):
                certificate_refused = True
            abandon_transcript.record_received(datagram)
            if cleanup_transcript is not None:
                cleanup_transcript.record_received(datagram)

        def note_sent(record):
            nonlocal certificate_offered
            if not certificate_offered and _offers_certificate(record):
                certificate_offered = True
            abandon_transcript.record_sent(record)
            if cleanup_transcript is not None:
                cleanup_transcript.record_sent(record)

        try:
            try:
                completed = _drive_dtls_handshake(
                    conn,
                    sock,
                    deadline=deadline,
                    wake_socket=(
                        wake_subscription[0]
                        if wake_subscription is not None
                        else None
                    ),
                    on_datagram=note_received,
                    on_record_sent=note_sent,
                )
            except _HandshakeCancelled:
                cancelled = True
            except SSL.Error as e:
                backend_failed = True
                if peer_client_hello or _alert_signals_peer_handshake(conn):
                    # Expected peer behaviour, not a fault: the server was
                    # mid-handshake toward this endpoint. Reported at info so
                    # a retry does not read as an error in the caller's log.
                    peer_initiated = True
                    logger.info(
                        "dtls handshake refused: the peer was already "
                        "handshaking toward this endpoint (%s)",
                        _openssl_error_reasons(e))
                else:
                    # The alert is the whole diagnosis and the raised error
                    # is redacted by contract, so record it here or lose it.
                    logger.warning(
                        "dtls handshake failed at the TLS layer: %s",
                        _openssl_error_reasons(e))
            except OSError:
                io_failed = True
        finally:
            if wake_subscription is not None:
                if lifecycle_writer_shared:
                    interrupted = self._lifecycle_cancel._unsubscribe_writer(
                        wake_subscription[1])
                interrupted = (
                    wake_owner._unsubscribe(*wake_subscription)
                    or interrupted
                )
        if cancelled or (interrupted and not completed):
            abandon_alert = abandon_transcript.abandon_alert()
            if abandon_alert is not None:
                _send_advisory_datagram(sock, abandon_alert)
            sock.close()
            raise SessionClosedError()
        if backend_failed:
            sock.close()
            if peer_initiated:
                raise PeerInitiatedHandshakeError() from ConnectionError(
                    'peer initiated a concurrent handshake')
            if certificate_refused:
                raise CertificateRejectedError() from ConnectionError(
                    'peer refused the client certificate')
            if refused_after_cookie:
                raise HandshakeRefusedError() from ConnectionError(
                    'peer refused the handshake after the cookie exchange')
            raise SessionError() from ConnectionError('DTLS backend failed')
        if io_failed:
            sock.close()
            raise EndpointError() from OSError('UDP handshake I/O failed')
        if not completed:
            # The handshake deadline has expired. Each advisory datagram is
            # sent non-blocking, so it cannot extend the caller's budget, and
            # at most one alert leaves: the opt-in cleanup's, or else ours.
            cleanup_sent = False
            cleanup_alert = (
                cleanup_transcript.cleanup_alert()
                if cleanup_transcript is not None
                else None
            )
            if cleanup_alert is not None:
                cleanup_sent = _send_advisory_datagram(sock, cleanup_alert)
            else:
                abandon_alert = abandon_transcript.abandon_alert()
                if abandon_alert is not None:
                    _send_advisory_datagram(sock, abandon_alert)
            sock.close()
            if cleanup_sent:
                raise HandshakePeerCleanupError()
            raise SessionTimeoutError()

        try:
            identity_reader = getattr(
                self.auth,
                "_authenticated_server_identity",
                None,
            )
            if identity_reader is not None:
                server_certificate_identity = identity_reader(conn)
                if server_certificate_identity is not None and (
                    type(server_certificate_identity) is not UUID
                    or server_certificate_identity.int == 0
                ):
                    raise ValueError(
                        "verified server identity was unavailable"
                    )
            else:
                server_certificate_identity = None
        except Exception:
            self._send_close_notify(conn, sock)
            sock.close()
            raise AuthenticationError() from ConnectionError(
                "verified server identity was unavailable"
            )

        with self._lifecycle_lock:
            if self._lifecycle_cancel.is_set():
                sock.close()
                raise SessionClosedError()
            self.sock = sock
            self.conn = conn
            self.dest = dest
            self.endpoint = endpoint
            self.server_certificate_identity = server_certificate_identity
            self._stop.clear()

    def start_reader(self):
        """Spawn the reader thread. Must be called after connect()."""
        with self._lifecycle_lock:
            if self.sock is None:
                raise RuntimeError("connect() before start_reader()")
            self._check_live()
            self._reader_running.set()
            # Hand the thread the socket and connection read under the lock:
            # close() clears self.sock, and the thread may first run after it.
            t = threading.Thread(target=self._reader_loop,
                                 args=(self.sock, self.conn),
                                 daemon=True, name='dtls-reader')
            t.start()
            self._reader_thread = t

    def _check_live(self):
        """Raise if the session cannot carry a request. A dead reader is
        as fatal as a closed connection: the socket may still accept
        sends, but no response will ever be dispatched, so waiting out the
        request timeout only delays the inevitable SessionClosedError.

        Callers that never start a reader (config-flow style) keep the old
        behaviour — only the conn check applies while _reader_thread is
        None."""
        if self._lifecycle_cancel.is_set() or self.conn is None:
            raise SessionClosedError()
        if self._reader_thread is not None and \
                not self._reader_running.is_set():
            raise SessionClosedError()

    def join(self):
        """Block until the reader thread exits (i.e. socket dies)."""
        if self._reader_thread is not None:
            self._reader_thread.join()
        if self._refetch_thread is not None:
            self._refetch_thread.join()

    def _send_observe_dereg(self, tok, path_segs, query=()):
        """Send a single OBSERVE deregister GET (Observe option = 1)
        on the existing token. Best-effort — caller swallows errors."""
        mid = self._next_mid()
        opts = [(URI_PATH, s.encode()) for s in path_segs]
        for value in query:
            opts.append((URI_QUERY, value.encode()))
        opts.append((OBSERVE, OBSERVE_DEREGISTER))
        opts.append((ACCEPT, CF_CBOR))
        self._send_dgram(build_coap(TYPE_CON, METHOD_GET, mid, tok, opts))

    def _send_observe_dereg_after_quiesce(self, tok, path_segs, query=()):
        """Permit one orderly-close deregistration on the closing thread."""
        previous = self._orderly_close_send_thread_id
        self._orderly_close_send_thread_id = threading.get_ident()
        try:
            self._send_observe_dereg(tok, path_segs, query)
        finally:
            self._orderly_close_send_thread_id = previous

    @staticmethod
    def _send_close_notify(connection, sock):
        """Best-effort flush the encrypted DTLS close-notify record."""
        try:
            connection.shutdown()
        except (SSL.WantReadError, SSL.ZeroReturnError):
            pass
        except Exception:
            pass
        try:
            while True:
                try:
                    outbound = connection.bio_read(65535)
                except SSL.WantReadError:
                    break
                if not outbound:
                    break
                for record in _split_dtls(outbound):
                    if sock.send(record) != len(record):
                        raise OSError('incomplete UDP send')
        except Exception:
            pass

    def quiesce_for_close(self):
        """Stop new work while retaining an established socket for close()."""
        with self._lifecycle_lock:
            self._lifecycle_cancel.set()
            # Synchronize with an in-progress application send. Once this lock
            # is released, _send_dgram() observes lifecycle cancellation before
            # touching DTLS.
            with self._send_lock:
                self._stop.set()
        with self._refetch_cond:
            self._refetch_pending.clear()
            self._refetch_cond.notify_all()
        self._close_pending_requests()

    def close(self):
        """Tear down session. Sends best-effort OBSERVE deregisters
        first so the appliance cleans up its observer table —
        without this, the per-cert observer state survives DTLS close
        and a quick reconnect with the same tokens silently no-ops."""
        with self._observe_operation_lock:
            self._close_orderly()

    def _close_orderly(self):
        # Send dereg for every active observation while the conn is
        # still healthy. Tiny sleep lets the records reach the wire
        # before we shut DTLS down.
        if self.conn is not None and self._observe_tokens:
            quiesced = self._lifecycle_cancel.is_set()
            with self._state_lock:
                observations = tuple(self._observe_tokens.items())
                observe_queries = dict(self._observe_queries)
            for tok, href in observations:
                segs = [s for s in href.split('/') if s]
                try:
                    if quiesced:
                        self._pace_orderly_close()
                        self._send_observe_dereg_after_quiesce(
                            tok,
                            segs,
                            observe_queries.get(tok, ()),
                        )
                    else:
                        self.pace()
                        self._send_observe_dereg(
                            tok, segs, observe_queries.get(tok, ()))
                except Exception as e:
                    logger.warning("dereg %s: %s", href, e)
            time.sleep(0.1)

        self.quiesce_for_close()
        with self._send_lock:
            if self.conn is not None and self.sock is not None:
                self._send_close_notify(self.conn, self.sock)
        if self.sock is not None:
            try:
                self.sock.close()
            except Exception:
                pass
        # Publish the closed state before draining pending requests. A caller
        # that passed its entry check just before close() will then fail the
        # post-registration liveness check instead of registering after the
        # drain and waiting against a session that can no longer respond.
        with self._lifecycle_lock:
            self.sock = None
            self.conn = None
            self.dest = None
            self.endpoint = None
        self._clear_observe_relations()

    def abort(self):
        """Immediately stop work and close the established transport."""
        self.quiesce_for_close()
        with self._observe_operation_lock:
            with self._lifecycle_lock:
                sock = self.sock
                self.sock = None
                self.conn = None
                self.dest = None
                self.endpoint = None
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
            self._clear_observe_relations()

    # ---- send / receive plumbing -------------------------------------

    def _next_available_mid_locked(self):
        """Return the next MID that is not owned by a live request.

        Probing one more candidate than there are live exchanges is enough
        by the pigeonhole principle: the candidates are consecutive and so
        distinct, and at most len(_pending_mids) of them can be taken. In
        practice that means a single probe, instead of a walk over all
        65,536 identifiers to discover what the dict size already implied.
        """
        for _ in range(min(len(self._pending_mids) + 1, 0x10000)):
            self._mid = (self._mid + 1) & 0xFFFF
            if self._mid not in self._pending_mids:
                return self._mid
        raise SessionIdentifierError()

    def _next_mid(self):
        with self._state_lock:
            return self._next_available_mid_locked()

    def _register_pending_request(self, tok, ev, container):
        """Atomically allocate a MID and index one request by MID and token."""
        with self._state_lock:
            if tok in self._pending:
                raise SessionIdentifierError()
            mid = self._next_available_mid_locked()
            pending = (ev, container)
            exchange = _MidExchange(pending)
            self._pending[tok] = pending
            self._pending_mids[mid] = exchange
        return mid, exchange

    def _unregister_pending_request(self, tok, mid, exchange):
        """Remove only the exact request registered under both indices."""
        with self._state_lock:
            if self._pending.get(tok) is exchange.pending:
                self._pending.pop(tok, None)
            if self._pending_mids.get(mid) is exchange:
                self._pending_mids.pop(mid, None)

    def _close_pending_requests(self):
        """Fail, unregister, and wake every request that can no longer finish."""
        with self._state_lock:
            pending_by_id = {
                id(record): record for record in self._pending.values()
            }
            pending_by_id.update(
                (id(exchange.pending), exchange.pending)
                for exchange in self._pending_mids.values()
            )
            pending = list(pending_by_id.values())
            for _ev, container in pending:
                # Only fail an exchange that has no answer yet. A response
                # the reader dispatched before it tore down is a real one —
                # the request finished, the session merely died after it —
                # and both callers check 'err' before 'code', so stamping
                # one here discards a write the device already confirmed.
                if 'code' not in container:
                    container.setdefault('err', SessionClosedError())
            self._pending.clear()
            self._pending_mids.clear()
        for ev, _container in pending:
            ev.set()

    def _next_tok(self):
        with self._state_lock:
            self._tok_counter = (self._tok_counter + 1) & 0xFFFFFFFF
            # 4-byte tokens — fits within tkl=8 cap with headroom and
            # avoids collisions across long-running OBSERVE subscriptions.
            return self._tok_counter.to_bytes(_REQUEST_TOKEN_BYTES, 'big')

    def _next_available_observe_tok_locked(self):
        """Return an unused 8-byte Observe token.

        Random rather than sequential: the appliance keeps observer state
        across DTLS sessions and matches on the incoming token's length,
        so a value this session has never used is what avoids inheriting
        a relation registered by an earlier one. The retry loop only
        guards against a repeat within this session's own live map; a
        clash across 8 random bytes is not something to plan around.
        """
        for _ in range(_OBSERVE_TOKEN_ALLOC_ATTEMPTS):
            token = os.urandom(_OBSERVE_TOKEN_LEN)
            if token not in self._observe_tokens:
                return token
        raise SessionIdentifierError()

    def _retire_observe_token_locked(self, tok):
        """Remove every relation-state index for one Observe token."""
        self._observe_tokens.pop(tok, None)
        self._observe_queries.pop(tok, None)
        self._observe_plain_response_mids.pop(tok, None)
        self._legacy_observe_tokens.discard(tok)
        self._legacy_observe_mids.pop(tok, None)
        self._observe_sequences.pop(tok, None)

    def _clear_observe_relations(self):
        with self._state_lock:
            self._observe_tokens.clear()
            self._observe_queries.clear()
            self._observe_plain_response_mids.clear()
            self._legacy_observe_tokens.clear()
            self._legacy_observe_mids.clear()
            self._observe_sequences.clear()

    def _observe_sequence_for(self, href, query):
        """The Observe value last recorded for one relation, if any.

        A refetched representation is delivered after its triggering
        notification has already been ordered, so the sequence to report
        is the one that ordering recorded. Optionless relations have
        none.
        """
        with self._state_lock:
            for tok, observed_href in self._observe_tokens.items():
                if observed_href != href or \
                        self._observe_queries.get(tok, ()) != query:
                    continue
                recorded = self._observe_sequences.get(tok)
                if recorded is not None:
                    return recorded[0]
        return None

    def _observe_relation_active(self, href, query, legacy):
        """Return whether one relation still owns this callback identity."""
        with self._state_lock:
            for tok, observed_href in self._observe_tokens.items():
                if observed_href != href or \
                        self._observe_queries.get(tok, ()) != query:
                    continue
                if legacy:
                    if tok in self._legacy_observe_tokens:
                        return True
                elif tok in self._observe_sequences or (
                        tok in self._observe_plain_response_mids
                        and tok not in self._legacy_observe_tokens):
                    # A probationary optionless response is not proof of an
                    # Observe relation, but its complete representation still
                    # belongs on the ordinary notification callback. Keep a
                    # Block2 refetch alive until the token is retired or later
                    # proves the legacy relation.
                    return True
        return False

    def _discard_refetches_for_hrefs(self, hrefs):
        """Discard queued work for retired paths; running work self-checks."""
        hrefs = frozenset(hrefs)
        if not hrefs:
            return
        with self._refetch_cond:
            for key in tuple(self._refetch_pending):
                if key[0] in hrefs:
                    self._refetch_pending.pop(key, None)
            self._refetch_cond.notify_all()

    @staticmethod
    def _observe_sequence_is_fresh(previous, current, received_at):
        """Apply RFC 7641's 24-bit serial-number freshness comparison."""
        if previous is None:
            return True
        previous_value, previous_received_at = previous
        if received_at - previous_received_at > _OBSERVE_SEQUENCE_RESET_S:
            return True
        delta = (current - previous_value) % _OBSERVE_SEQUENCE_MODULUS
        return 0 < delta < _OBSERVE_SEQUENCE_HALF_RANGE

    def _send_dgram(self, datagram):
        """Send a CoAP datagram. Holds the send lock for the
        BIO-drain so two writers can't interleave records.

        The orderly-close deregistration helper grants only its calling thread
        a teardown send after application workers have joined. All ordinary
        request paths remain blocked once terminal quiescence begins.
        """
        with self._send_lock:
            orderly_close_send = (
                self._orderly_close_send_thread_id == threading.get_ident())
            if (self._lifecycle_cancel.is_set() and not orderly_close_send) or \
                    self.conn is None:
                raise SessionClosedError()
            # The engine refuses an over-length record with a bare SSL.Error,
            # which no caller here handles. Refuse it first, with a type a
            # caller can catch, and before anything is sent.
            limit = getattr(self.conn, 'negotiated_fragment_length', None)
            if limit is not None and len(datagram) > limit:
                raise ValueError(
                    f'a CoAP message of {len(datagram)} bytes exceeds the '
                    f'negotiated fragment length of {limit}')
            send_failed = False
            try:
                self.conn.send(datagram)
                self._last_send_ts = time.monotonic()
                while True:
                    o = self.conn.bio_read(65535)
                    if not o:
                        break
                    for r in _split_dtls(o):
                        if self.sock.send(r) != len(r):
                            raise OSError('incomplete UDP send')
            except SSL.WantReadError:
                pass
            except OSError:
                send_failed = True
            if send_failed:
                raise EndpointError() from OSError('UDP send failed')

    def _reader_loop(self, sock=None, conn=None):
        """Pump UDP socket → DTLS BIO → CoAP parser. Demuxes to pending
        / observe handlers. Exits on socket error or stop event."""
        if sock is None:
            sock, conn = self.sock, self.conn
        try:
            if sock is None:
                return          # close() finished before the reader ran
            try:
                sock.settimeout(self.READER_RECV_TIMEOUT_S)
            except (OSError, ValueError) as e:
                # close() can shut the socket before this thread first runs.
                if not self._stop.is_set():
                    logger.warning("reader exiting: socket closed before "
                                   "the reader started (%s)", e)
                return
            while not self._stop.is_set():
                try:
                    d = sock.recv(65535)
                except socket.timeout:
                    continue
                except OSError as e:
                    if self._stop.is_set():
                        return          # close() got here first
                    if e.errno in _ADVISORY_ERRNOS:
                        logger.debug("reader: advisory %s from %s, continuing",
                                     errno.errorcode.get(e.errno, e.errno),
                                     self.host)
                        continue
                    logger.warning("reader exiting: socket error %s from %s",
                                   errno.errorcode.get(e.errno, e.errno),
                                   self.host)
                    return
                except ValueError:
                    # recv on a socket closed underneath the reader.
                    if not self._stop.is_set():
                        logger.warning("reader exiting: socket closed "
                                       "underneath it")
                    return
                if not d:
                    continue
                # pyOpenSSL's SSL.Connection is not thread-safe — the
                # same SSL object must not be touched by multiple
                # threads concurrently. Drain decrypted records into a
                # local list under _send_lock so the reader never races
                # a sender's conn.send()/bio_read(). Dispatch happens
                # AFTER releasing the lock because _dispatch_coap may
                # call _send_dgram (auto-ACK for CON frames), which
                # re-acquires the lock — holding it across dispatch
                # would deadlock.
                packets = []
                exit_reader = False
                with self._send_lock:
                    try:
                        conn.bio_write(d)
                    except SSL.Error as e:
                        logger.warning("DTLS bio_write: %s", e)
                        return
                    while True:
                        try:
                            pl = conn.recv(65535)
                        except SSL.WantReadError:
                            break
                        except SSL.ZeroReturnError:
                            logger.info("DTLS peer closed connection")
                            exit_reader = True
                            break
                        except SSL.Error as e:
                            logger.warning("DTLS recv: %s", e)
                            exit_reader = True
                            break
                        if not pl:
                            break
                        packets.append(pl)
                for pl in packets:
                    try:
                        self._dispatch_coap(pl)
                    except Exception as e:
                        logger.warning("dispatch: %s", e)
                if exit_reader:
                    return
        finally:
            # Reader no longer owns the socket — callers must fail fast.
            self._reader_running.clear()
            # Make sure pending waiters don't hang if the reader dies.
            self._close_pending_requests()
            # Nothing will answer a refetch now either.
            with self._refetch_cond:
                self._refetch_pending.clear()
                self._refetch_cond.notify_all()
            # Two-phase shutdown retains relation metadata for close(), which
            # runs after application workers have joined and sends the paced
            # deregistration sweep. Unexpected reader death has no later
            # orderly phase and must still retire everything immediately.
            if not self._lifecycle_cancel.is_set():
                self._clear_observe_relations()

    def _dispatch_coap(self, datagram):
        try:
            classification = classify_coap_response(datagram)
        except MalformedMessageError as e:
            logger.debug("malformed CoAP: %s", e)
            return

        message = classification.message
        if message is None:
            return
        mt = message.mtype
        code = message.code
        mid = message.mid
        tok = message.token
        ropts = message.options
        payload = message.payload

        if DEBUG_BRIDGE:
            kind = ['CON', 'NON', 'ACK', 'RST'][mt]
            logger.info("rx %s code=%s mid=%04x tok=%s opts=%d pl=%d",
                        kind, fmt_code(code), mid, tok.hex() or '-',
                        len(ropts), len(payload))

        # A CON or NON message with a non-zero code (a request, response or
        # notification) on a token this session does not hold is rejected
        # with a Reset, not acknowledged. To the appliance firmware an ACK on
        # a notification means "still interested", so an Observe relation
        # left by an earlier session would live on and keep the appliance
        # dialling this port; a Reset on a CON notification makes it delete
        # the relation (localthings#1242). RFC 7641 §3.5: a client that does
        # not recognise the token of a confirmable notification "MUST NOT
        # acknowledge the message and SHOULD reject it with a Reset". For a
        # NON the RFC makes the Reset optional, and it is sent for
        # conformance only: the appliance firmware recovers a Reset's token
        # only for a message it would retransmit, so a Reset on a NON
        # usually ends nothing there. The relation ends at the next CON
        # notification. The message is dropped as before.
        if (classification.kind == RESPONSE_MESSAGE
                and mt in (TYPE_CON, TYPE_NON)):
            with self._state_lock:
                known = tok in self._pending or tok in self._observe_tokens
            if not known:
                try:
                    self._send_dgram(build_empty_reset(mid))
                except Exception as e:
                    logger.warning("RST send: %s", e)
                logger.debug("rejected %s on unknown token with RST",
                             fmt_code(code))
                return

        # ACK back any CON from the device to suppress retransmits.
        # RFC 7252 §4.2 — ACK is a bare frame (token len 0, code 0).
        if classification.acknowledgement is not None:
            try:
                self._send_dgram(classification.acknowledgement)
            except Exception as e:
                logger.warning("ACK send: %s", e)

        # Empty ACK with no options & no payload = "separate response
        # coming" — used by the appliance firmware for the larger reads. Stop
        # the retransmit timer on the client side and wait for the CON.
        if classification.kind == RESPONSE_EMPTY_ACK:
            with self._state_lock:
                exchange = self._pending_mids.get(mid)
                if exchange is not None:
                    exchange.acknowledged = True
                    ev, _container = exchange.pending
            if exchange is not None:
                ev.set()
            return

        # A reset rejects the matching exchange. Like an empty ACK it has no
        # response token, so surface it through the request's MID registry.
        if classification.kind == RESPONSE_RESET:
            with self._state_lock:
                exchange = self._pending_mids.get(mid)
                if exchange is not None:
                    ev, container = exchange.pending
                    if 'code' not in container and 'err' not in container:
                        container['err'] = SessionResetError()
            if exchange is not None:
                ev.set()
            return
        if classification.kind != RESPONSE_MESSAGE:
            return

        # Pending one-shot? Resolve and return. Block1 keeps one token for the
        # entire upload, so a delayed response for the previous chunk must not
        # resolve the currently registered chunk.
        with self._state_lock:
            rec = self._pending.get(tok)
            if rec is not None:
                ev, container = rec
                if self._block1_response_matches(message, container):
                    container['code']    = code
                    container['mtype']   = mt
                    container['mid']     = mid
                    container['options'] = ropts
                    container['payload'] = payload
                    container['message'] = message
                else:
                    rec = None
        if rec is not None:
            ev.set()
            return

        # OBSERVE notification?
        with self._state_lock:
            href = self._observe_tokens.get(tok)
            observe_query = self._observe_queries.get(tok, ())
        if href is not None:
            if code != 0x45:
                with self._state_lock:
                    self._retire_observe_token_locked(tok)
                logger.debug("observe %s: non-2.05 %s",
                             href, fmt_code(code))
                cb = self.on_observe_error
                if cb is not None:
                    try:
                        cb(href, code)
                    except Exception as e:
                        logger.debug("observe error callback %s: %s", href, e)
                return
            block_values = [
                value for number, value in ropts if number == BLOCK2
            ]
            blockwise_refetch = False
            if block_values:
                if len(block_values) != 1 or len(block_values[0]) > 3:
                    logger.debug("observe %s: malformed Block2 option", href)
                    return
                try:
                    block_number, more, _ = block_fields(block_values[0])
                except ValueError:
                    logger.debug("observe %s: malformed Block2 option", href)
                    return
                blockwise_refetch = bool(more or block_number)
            observe_values = [
                value for number, value in ropts if number == OBSERVE
            ]
            legacy = False
            registration = False
            sequence = None
            if observe_values:
                if len(observe_values) != 1 or len(observe_values[0]) > 3:
                    logger.debug("observe %s: malformed Observe option", href)
                    return
                sequence = int.from_bytes(observe_values[0], 'big')
                received_at = time.monotonic()
                with self._state_lock:
                    previous = self._observe_sequences.get(tok)
                    if not self._observe_sequence_is_fresh(
                            previous, sequence, received_at):
                        return
                    # Nothing recorded for this token yet, so this is the
                    # first response it has carried: the answer to the
                    # register CON. Retiring a token on unsubscribe or
                    # refresh clears the entry, so a re-registration is
                    # recognised as one without any caller bookkeeping.
                    registration = previous is None
                    self._observe_sequences[tok] = (sequence, received_at)
                    self._observe_plain_response_mids.pop(tok, None)
                    self._legacy_observe_tokens.discard(tok)
                    self._legacy_observe_mids.pop(tok, None)
            else:
                pending = False
                with self._state_lock:
                    if tok in self._observe_sequences:
                        return
                    initial_mid = self._observe_plain_response_mids.get(tok)
                    if tok in self._legacy_observe_tokens:
                        if self._legacy_observe_mids.get(tok) == mid:
                            return
                        self._legacy_observe_mids[tok] = mid
                        legacy = True
                    elif initial_mid is None:
                        self._observe_plain_response_mids[tok] = mid
                        pending = True
                    elif initial_mid == mid:
                        return
                    else:
                        self._legacy_observe_tokens.add(tok)
                        self._legacy_observe_mids[tok] = mid
                        legacy = True
                if pending:
                    # The optionless equivalent of the branch above: the
                    # first plain 2.05 on this token answers the register
                    # CON, even though the relation stays probationary
                    # until a later different-MID packet promotes it.
                    registration = True
                    logger.debug(
                        "observe %s: probationary 2.05 without Observe option",
                        href,
                    )
                    cb = self.on_observe_pending
                    if cb is not None:
                        try:
                            cb(href)
                        except Exception as e:
                            logger.debug(
                                "observe pending callback %s: %s", href, e)
                    with self._state_lock:
                        if self._observe_tokens.get(tok) != href or \
                                self._observe_queries.get(tok, ()) != \
                                observe_query or \
                                self._observe_plain_response_mids.get(tok) != \
                                mid or tok in self._legacy_observe_tokens or \
                                tok in self._observe_sequences:
                            return
            # RFC 7959 §2.6: a notification carries only the first block
            # of the representation. Handing the callback a partial CBOR
            # buffer is what #39 was about, so anything with M=1 (or a
            # block past the first) goes to the refetch worker instead.
            if blockwise_refetch:
                self._queue_refetch(
                    href, tuple(observe_query), legacy=legacy,
                    registration=registration)
                return
            if self._deliver_observation(
                    href, payload, tuple(observe_query),
                    registration=registration, sequence=sequence,
                    legacy=legacy):
                return
            cb = (
                self.on_legacy_notification
                if legacy and self.on_legacy_notification is not None
                else self.on_notification
            )
            if cb is not None:
                try:
                    cb(href, payload)
                except Exception as e:
                    logger.warning("notification callback %s: %s",
                                   href, e)
            return

        # Stale token (post-reconnect or unknown) — drop quietly.

    # ---- OBSERVE refetch ---------------------------------------------

    @staticmethod
    def _log_refetch(msg, *args):
        """Refetch outcomes are debug-level in normal operation, which is
        below the bridge's INFO default, so a healthy session stays quiet.
        DEBUG_BRIDGE=1 promotes them to INFO for hardware validation:
        that shows which token the re-read used and whether it completed,
        without also turning on every per-block retransmit line."""
        (logger.info if DEBUG_BRIDGE else logger.debug)(msg, *args)

    def _deliver_observation(self, href, payload, query, *,
                             registration, sequence, legacy):
        """Hand one observation to the rich callback, if one is set.

        Returns True when it took the delivery, so the two call sites
        fall through to the (href, payload) callbacks only when no
        consumer asked for the full relation context.
        """
        cb = self.on_observe_delivery
        if cb is None:
            return False
        try:
            cb(ObserveDelivery(
                href=href, payload=payload, query=tuple(query),
                registration=registration, sequence=sequence,
                legacy=legacy))
        except Exception as e:
            logger.warning("observe delivery callback %s: %s", href, e)
        return True

    def _queue_refetch(self, href, query=(), *, legacy=False,
                       registration=False):
        """Queue a blockwise notification for re-reading.

        Called from the reader thread, so it must not block: _dispatch_coap
        runs there and _blockwise_get waits on an Event only that same
        thread can set, which would deadlock the session outright. Latest
        wins per relation — a burst of notifications for one path/query shape
        collapses into a single re-read of its final state."""
        key = (href, tuple(query), bool(legacy))
        with self._refetch_cond:
            if (key not in self._refetch_pending
                    and len(self._refetch_pending) >= _MAX_PENDING_REFETCH):
                self._log_refetch(
                    "refetch %s dropped: queue full (%d pending)",
                    href, len(self._refetch_pending))
                return
            self._refetch_seq += 1
            # Latest wins, and a real change superseding the registration
            # answer means what finally gets delivered is that change.
            self._refetch_pending[key] = (self._refetch_seq,
                                          bool(registration))
            self._refetch_cond.notify()
        self._start_refetch_worker()

    def _start_refetch_worker(self):
        """Start the refetch worker on first use. Sessions that never see
        a blockwise notification never grow the thread."""
        if self._refetch_thread is not None or self._stop.is_set():
            return
        with self._state_lock:
            if self._refetch_thread is not None or self._stop.is_set():
                return
            self._refetch_thread = threading.Thread(
                target=self._refetch_loop, daemon=True,
                name=f'stl-refetch-{self.host}')
            self._refetch_thread.start()

    def _refetch_loop(self):
        """Re-read blockwise-notified resources, one at a time.

        Serialized on purpose. Each re-read is a multi-block transfer and
        _blockwise_get paces between blocks, so running one at a time is
        what keeps a notification storm under the firmware's request
        ceiling."""
        while self._refetch_alive():
            with self._refetch_cond:
                while not self._refetch_pending and self._refetch_alive():
                    self._refetch_cond.wait(1.0)
                if not self._refetch_pending:
                    return
                key, (seq, registration) = next(
                    iter(self._refetch_pending.items()))
                del self._refetch_pending[key]
            self._refetch_one(key, seq, registration)

    def _refetch_alive(self):
        """False once the session is closing or the reader has died. A
        refetch needs the reader to resolve its token, so outliving it
        would leave join() waiting on a thread with nothing to do."""
        if self._stop.is_set():
            return False
        return self._reader_thread is None or self._reader_running.is_set()

    def _refetch_one(self, key, seq, registration=False):
        """Re-read one href from block 0 and deliver it if it is still
        the freshest thing we know about that resource."""
        href, query, legacy = key
        if not self._observe_relation_active(href, query, legacy):
            return
        self.pace()
        segs = [s for s in href.split('/') if s]
        try:
            code, payload, blocks, tok = self._blockwise_get(
                segs, query, _REFETCH_TIMEOUT_S)
        except Exception as e:
            # Device silent, session gone, ETag never settled, block cap
            # hit. Whatever the reason, dropping the notification is the
            # contract: the poll tiers still carry freshness, and handing
            # over the first block is the bug this replaced.
            self._log_refetch("refetch %s failed: %s", href, e)
            return
        if code != 0x45:
            self._log_refetch("refetch %s returned %s", href, fmt_code(code))
            return
        with self._refetch_cond:
            # A newer notification landed while we were reading. That one
            # has its own refetch queued, so this result is already stale.
            if self._refetch_pending.get(key, (0, False))[0] > seq:
                self._log_refetch(
                    "refetch %s tok=%s blocks=%d bytes=%d superseded",
                    href, tok.hex(), blocks, len(payload))
                return
        if not self._observe_relation_active(href, query, legacy):
            return
        self._log_refetch("refetch %s tok=%s blocks=%d bytes=%d ok",
                          href, tok.hex(), blocks, len(payload))
        if self._deliver_observation(
                href, payload, query, registration=registration,
                sequence=self._observe_sequence_for(href, query),
                legacy=legacy):
            return
        cb = (
            self.on_legacy_notification
            if legacy and self.on_legacy_notification is not None
            else self.on_notification
        )
        if cb is not None:
            try:
                cb(href, payload)
            except Exception as e:
                logger.warning("notification callback %s: %s", href, e)

    # ---- request primitives ------------------------------------------

    def get(self, path_segs, query=(), timeout=10.0, *, extra_options=(),
            max_payload_bytes=None, max_blocks=None):
        """Token-stable Block2 GET. Returns (code, payload_bytes).

        Reuses one CoAP token across every block of a multi-block
        response — Samsung's server keys per-transfer state on the
        token, and dropping a fresh token on block 1+ silently drops
        the request.

        Requests ask with Accept 60 (``application/cbor``), apart from the
        check below, and ``ACCEPT`` is a managed option, so
        ``extra_options`` cannot select another dialect. The appliances
        measured here decline Accept 10000 with 4.06, so that is a deliberate
        closure and not a gap.

        Under a negotiated fragment length, a resource the appliance does
        not serve draws no answer to the primed read. Before that read
        raises ``FragmentLimitTimeoutError``, one more GET asks for a format
        the appliance does not serve. If that answer is 4.04, ``get()``
        returns it. This adds up to two seconds to such a read.

        ``max_payload_bytes`` and ``max_blocks`` set the two reassembly
        caps for this call only. ``None``, the default for both, keeps
        the caps every other read gets: ``MAX_BLOCK2_PAYLOAD_BYTES``
        assembled bytes and ``MAX_BLOCKS`` blocks (a subclass override of
        ``MAX_BLOCKS`` still applies). They are for a large read the
        caller asked for, such as a file transfer, and not for polling.

        The two are independent and either one ends the transfer. Raising
        one leaves the other at its default. ``MAX_BLOCKS`` assumes the
        1024-byte blocks requested, so when the server negotiates smaller
        blocks, ``max_blocks`` is usually the cap reached first. A value
        that is not a positive ``int`` raises ``TypeError`` or
        ``ValueError`` before anything is sent.

        ``timeout`` bounds the whole transfer, not each block. The check
        above can add up to two seconds. Every block
        waits for the session rate limit, five requests a second by
        default, so a large ``max_blocks`` needs a longer ``timeout``."""
        self._check_live()
        path_segs = _validated_text_options(
            path_segs, name='path_segs', allow_empty=False)
        query = _validated_text_options(
            query, name='query', allow_empty=False)
        extra_options = _validated_extra_options(extra_options)
        max_payload_bytes = _validated_block2_limit(
            max_payload_bytes, name='max_payload_bytes')
        max_blocks = _validated_block2_limit(max_blocks, name='max_blocks')
        try:
            code, blob, _blocks, _tok = self._blockwise_get(
                path_segs, query, timeout, extra_options=extra_options,
                max_payload_bytes=max_payload_bytes, max_blocks=max_blocks)
        except FragmentLimitTimeoutError:
            missing = self._missing_resource_answer(
                path_segs, query, extra_options)
            if missing is None:
                raise
            return missing
        return code, blob

    def _missing_resource_answer(self, path_segs, query, extra_options):
        """Return (4.04, payload) when a primed read drew nothing because
        the resource is missing, else None.

        After a primer, the firmware answers neither the primer nor the plain
        GET for a resource it does not serve (#155). A plain GET without the
        primer would get the 4.04, but for a resource that does exist it
        draws block 0 at 1024 bytes, and that reply over the length ends the
        session (measured on a dryer on 2026-12-24). So this GET asks for
        _EXISTENCE_PROBE_ACCEPT, on a fresh token and without a primer: its
        answer has no body either way. Only 4.04 is returned. Any other
        answer, or none, leaves the caller to raise the original error.
        """
        if _block2_szx(self.negotiated_fragment_length) is None:
            return None
        self._check_live()
        tok = self._next_tok()
        ev = threading.Event()
        container = {}
        mid, exchange = self._register_pending_request(tok, ev, container)
        try:
            self._send_dgram(build_get_request(
                TYPE_CON,
                mid,
                tok,
                path_segs,
                query,
                accept=_EXISTENCE_PROBE_ACCEPT,
                extra_options=extra_options,
            ))
            deadline = time.monotonic() + _EXISTENCE_PROBE_WAIT_S
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not self._wait_live(ev, remaining):
                    return None
                with self._state_lock:
                    error = container.get('err')
                    message = container.get('message')
                    if error is None and message is None:
                        # An empty ACK: a separate response may follow.
                        ev.clear()
                        continue
                break
            if error is not None or message.code != 0x84:
                return None
            return message.code, bytes(message.payload or b'')
        finally:
            self._unregister_pending_request(tok, mid, exchange)

    def _blockwise_get(
            self, path_segs, query=(), timeout=10.0, *, extra_options=(),
            max_payload_bytes=None, max_blocks=None):
        """Shared token-stable Block2 reassembly (RFC 7959 §2.4).

        Returns (code, payload, block_count, token). The last two are
        diagnostics for the refetch log; get() drops them.

        Mints one fresh 4-byte token and holds it across every block of
        the transfer. Also the notification-refetch primitive: RFC 7959
        §3.4 forbids continuing a blockwise notification on the
        observation's token, and the appliance firmware drops a transfer that
        opens at NUM>0 under a token it has not seen, so a truncated
        notification is recovered by re-reading from block 0 through
        this same path rather than by a §2.6 continuation.

        Restarts once if the server's ETag changes mid-transfer, then
        gives up: RFC 7959 §2.4 requires the client to compare ETags
        when the server supplies them. None of the tested appliances
        emit option 4, so on those this is inert.

        ``max_payload_bytes`` and ``max_blocks`` are get()'s per-call
        caps, already validated; ``None`` keeps the defaults. The restart
        uses the same caps as the first attempt."""
        try:
            return self._blockwise_get_once(
                path_segs, query, timeout, extra_options,
                max_payload_bytes, max_blocks)
        except _EtagChanged:
            logger.debug("GET %s /%s: ETag changed mid-transfer, restarting",
                         self.host, '/'.join(path_segs))
        try:
            return self._blockwise_get_once(
                path_segs, query, timeout, extra_options,
                max_payload_bytes, max_blocks)
        except _EtagChanged:
            logger.debug(
                "GET %s /%s: representation kept changing mid-transfer",
                self.host, '/'.join(path_segs))
            raise BlockwiseError() from None

    def _blockwise_get_once(
            self, path_segs, query, timeout, extra_options,
            max_payload_bytes=None, max_blocks=None):
        """One attempt at a full Block2 transfer. Raises _EtagChanged if
        the server's representation changed while we were reassembling."""
        tok = self._next_tok()
        if max_blocks is None:
            max_blocks = self.MAX_BLOCKS
        limits = {'max_blocks': max_blocks}
        if max_payload_bytes is not None:
            limits['max_payload_bytes'] = max_payload_bytes
        accumulator = Block2Accumulator(tok, **limits)
        etag = None
        deadline = time.monotonic() + timeout
        while not accumulator.complete:
            num = accumulator.expected_number
            self.pace()
            message = self._exchange_block(
                tok,
                path_segs,
                query,
                num,
                accumulator.szx,
                deadline,
                extra_options,
            )
            prior_blocks = accumulator.blocks_received

            # RFC 7959 §2.4: compare ETags across blocks, or we splice
            # two versions of the resource into one buffer.
            if message.code >> 5 == 2:
                block_etag = next(
                    (value for number, value in message.options
                     if number == ETAG),
                    None,
                )
                if prior_blocks == 0:
                    etag = block_etag
                elif etag is not None and block_etag != etag:
                    raise _EtagChanged()

            status = accumulator.add_response(message)
            if status == BLOCK2_COMPLETE:
                return (
                    accumulator.code,
                    accumulator.payload,
                    accumulator.blocks_received,
                    tok,
                )

        raise BlockwiseError()

    def _exchange_block(
            self, tok, path_segs, query, num, szx, deadline,
            extra_options):
        """Send one block request under `tok` and return its response
        message, retransmitting up to _BLOCK_MAX_ATTEMPTS times.

        A response whose Block2 NUM is not the one we asked for is a
        retransmit of an earlier block, not the next one. Concatenating
        it would corrupt the buffer, so keep waiting on the same
        attempt budget instead.

        Every attempt sends the byte-identical datagram, so the exchange is
        registered once outside the loop. RFC 7252 §4.2 defines a
        retransmission as the same message, and a fresh MID per attempt
        instead presents each retry to the appliance as a brand-new
        request that it may answer separately."""
        ev = threading.Event()
        container = {}
        mid, exchange = self._register_pending_request(tok, ev, container)
        datagram = build_get_request(
            TYPE_CON,
            mid,
            tok,
            path_segs,
            query,
            block_number=num if num > 0 else None,
            block_szx=szx,
            extra_options=extra_options,
        )
        try:
            if num == 0:
                message = self._send_block2_primer(
                    tok, ev, container, path_segs, query, extra_options)
                if message is not None:
                    return message
            for attempt in range(_BLOCK_MAX_ATTEMPTS):
                # Close the reader-death registration race: after this request
                # is visible to reader-finally, recheck that the reader still
                # owns the session before sending.
                self._check_live()
                if time.monotonic() >= deadline:
                    raise self._read_timeout(num)
                self._send_dgram(datagram)
                while True:
                    with self._state_lock:
                        error = container.get('err')
                        message = container.get('message')
                        if (error is None and message is not None
                                and self._block_num_matches(
                                    message, num, szx)):
                            return message
                        if error is None and message is not None:
                            logger.debug(
                                "GET %s /%s block %d: stale block, "
                                "still waiting",
                                self.host, '/'.join(path_segs), num,
                            )
                            for key in (
                                    'code', 'mtype', 'mid', 'options',
                                    'payload', 'message'):
                                container.pop(key, None)
                        acknowledged = exchange.acknowledged
                        ev.clear()
                    if error is not None:
                        raise error
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        if acknowledged:
                            raise self._read_timeout(num)
                        break
                    per_wait = (
                        remaining if acknowledged
                        else min(_BLOCK_ACK_TIMEOUT, max(0.1, remaining))
                    )
                    if not self._wait_live(ev, per_wait):
                        if acknowledged:
                            raise self._read_timeout(num)
                        break
                remaining = deadline - time.monotonic()
                if remaining <= 0 or attempt == _BLOCK_MAX_ATTEMPTS - 1:
                    logger.debug(
                        "GET %s /%s block %d: timed out after %d attempt(s)",
                        self.host, '/'.join(path_segs), num, attempt + 1,
                    )
                    raise self._read_timeout(num)
                logger.debug(
                    "GET %s /%s block %d: attempt %d/%d timeout, retrying",
                    self.host, '/'.join(path_segs), num,
                    attempt + 1, _BLOCK_MAX_ATTEMPTS,
                )
        finally:
            self._unregister_pending_request(tok, mid, exchange)
        raise self._read_timeout(num)

    def _send_block2_primer(
            self, tok, ev, container, path_segs, query, extra_options):
        """Set the size of block 0 before a read under a fragment length.

        The appliance firmware sends block 0 at 1024 bytes, and a request for
        a smaller block 0 gets no reply. In TizenRT's iotivity_1.2-rel fork,
        a GET with Block2 NUM 0 takes the first-block branch
        (cablockwisetransfer.c:1045-1064), which stores the requested SZX
        under the token and client port for 60 s (:56) and does not pass the
        request to the handler (:483-490). The plain GET that follows on the
        same token is handled normally, and its response is cut at the stored
        size (:2405-2436, :1575). Measured on a dryer on 2026-11-19: /device/0
        came back in 512-byte blocks at a negotiated length of 1024.

        The primer is a NON GET with Block2 NUM 0 at _block2_szx's size, on
        the read's own token. Returns block 0 if the server answered the
        primer itself, as RFC 7959 §2.4 lets it, and None when the caller
        must send the plain GET. Does nothing when no primer is needed.
        """
        szx = _block2_szx(self.negotiated_fragment_length)
        if szx is None:
            return None
        self._check_live()
        self._send_dgram(build_get_request(
            TYPE_NON,
            self._next_mid(),
            tok,
            path_segs,
            query,
            block_number=0,
            block_szx=szx,
            extra_options=extra_options,
        ))
        if not self._wait_live(ev, _PRIMER_SETTLE_S):
            return None
        with self._state_lock:
            error = container.get('err')
            message = container.get('message')
            if (error is None and message is not None
                    and self._block_num_matches(message, 0, szx)):
                return message
            for key in ('code', 'mtype', 'mid', 'options', 'payload',
                        'message'):
                container.pop(key, None)
            ev.clear()
        if error is not None:
            raise error
        return None

    def _prime_observe_register(self, tok, path_segs, query):
        """Set the size of block 0 before an Observe register.

        The register is a GET, so under a fragment length its response has
        the same limit as block 0 of a read (see _send_block2_primer). An
        unprimed register for a 1611-byte representation got no response, and
        the session was lost (localthings#1154: a washer at a negotiated
        length of 1024). The primer goes on the observe token, and the
        register then uses the same token.

        The primer is registered as a one-shot request while it waits, so a
        server that answers it within the wait does not reach the observe
        callbacks. That answer starts no relation, because the primer has no
        Observe option, so it is discarded. A server that answers a Block2
        NUM 0 request stores no size for the next one, so the register must
        carry Block2 itself: this returns the SZX for that, or None. Only a
        2.xx answer counts, because an error says nothing about stored sizes;
        the register then goes out without Block2, and its own answer reaches
        the caller. The measured firmware never answers the primer, and its
        first-block branch would not pass a register that carries Block2 to
        the handler, so it gets None.

        The fork keeps the primed size for 60 s (cablockwisetransfer.c:56),
        so the primer covers the register's response and notifications in
        that window, not the whole life of the relation.

        An answer after the wait reaches the observe path as a plain 2.05 and
        counts as the register's response. If the real response then also has
        no Observe option, the relation is treated as legacy. The measured
        firmware does not answer late either. Does nothing when no primer is
        needed.
        """
        szx = _block2_szx(self.negotiated_fragment_length)
        if szx is None:
            return None
        ev = threading.Event()
        container = {}
        mid, exchange = self._register_pending_request(tok, ev, container)
        try:
            answered = self._send_block2_primer(
                tok, ev, container, path_segs, query, ())
        finally:
            self._unregister_pending_request(tok, mid, exchange)
        if answered is None or answered.code >> 5 != 2:
            return None
        return szx

    @property
    def negotiated_fragment_length(self):
        """The DTLS fragment length in force, or None.

        None covers three different situations and deliberately does not
        separate them: no session, an engine that cannot negotiate a length,
        and a server that declined to echo one. A caller that needs to know
        which asks before connecting.

        These appliances cannot send a record larger than a negotiated length,
        so this is the ceiling on any single response. A read primes block 0
        to a size under it, so a representation over 1024 bytes arrives in
        smaller blocks; a body of 1024 bytes or less is sent whole by the
        firmware measured here, so this is its ceiling. A primed read waits
        0.3 s for an answer to the primer before it sends the plain GET.

        A completed handshake does not mean the length is in force. A server
        that does not echo the extension still completes it, and this is then
        None. A caller that offered a length and depends on it compares this
        with the length offered after ``connect()``.
        """
        connection = self.conn
        if connection is None:
            return None
        return getattr(connection, "negotiated_fragment_length", None)

    def _read_timeout(self, block_number):
        """Return the error for a read that gave up, typed where it can be.

        A first block that drew nothing, with a fragment length in force, is
        the shape of a representation the appliance cannot send at all. A later
        block means blocks were arriving, so the deadline was the binding
        constraint and the plain timeout is the honest answer.
        """
        limit = self.negotiated_fragment_length
        if limit is not None and not block_number:
            return FragmentLimitTimeoutError(limit)
        return SessionTimeoutError()

    def _wait_live(self, ev, per_wait):
        """Wait for one response, giving up early if the reader dies
        underneath us.

        Only the reader thread can resolve a token, so once it is gone
        the wait can never succeed. Polling in slices turns what would
        be a full per-attempt timeout into an immediate SessionClosedError,
        which is the same fail-fast contract get() and post() get from
        _check_live() at entry — it just has to hold for the whole
        exchange, not only its first moment."""
        deadline = time.monotonic() + per_wait
        while True:
            slice_s = min(
                _BLOCK_LIVENESS_POLL_S,
                deadline - time.monotonic(),
            )
            if slice_s <= 0:
                return False
            if ev.wait(slice_s):
                return True
            self._check_live()

    @staticmethod
    def _block_num_matches(message, num, szx):
        """Return whether ``message`` answers the requested byte offset."""
        if message.code >> 5 != 2:
            return True
        block2 = [value for number, value in message.options
                  if number == BLOCK2]
        if not block2:
            return num == 0
        response_num, _more, response_szx = block_fields(block2[0])
        requested_offset = num << (szx + 4)
        response_offset = response_num << (response_szx + 4)
        return response_offset == requested_offset

    @staticmethod
    def _block1_response_matches(message, container):
        """Return whether ``message`` can answer the pending Block1 chunk.

        A Block1 upload deliberately reuses its token across every chunk.
        Samsung can deliver an acknowledgement for the previous chunk after
        the next one is registered, so successful responses that carry Block1
        must cover the byte range currently pending. Responses without Block1
        are left to the caller's protocol validation: errors and a final 2.xx
        response may legitimately omit it, while an intermediate 2.31 may not.
        """
        expected_start = container.get('expected_block1_start')
        if message.code >> 5 != 2 or expected_start is None:
            return True
        block_values = [
            value for number, value in message.options if number == BLOCK1]
        if not block_values:
            return True
        if len(block_values) != 1 or len(block_values[0]) > 3:
            return False
        response_num, _response_more, response_szx = \
            block_fields(block_values[0])
        if response_szx > BLOCK_SZX:
            return False
        response_size = 1 << (response_szx + 4)
        response_start = response_num * response_size
        response_end = response_start + response_size
        expected_end = container['expected_block1_end']
        if container['expected_block1_more']:
            return response_end == expected_end
        return (
            response_start <= expected_start < response_end
            and expected_end <= response_end
        )

    def post(
            self, path_segs, body_cbor, timeout=8.0, *, query=(),
            extra_options=()):
        """POST a CBOR-encoded body and return (code, payload_bytes).

        Bodies through one 1024-byte OCF block retain the single-frame path.
        Larger bodies use token-stable Block1 framing. ``body_cbor`` must
        already be encoded.

        With a negotiated fragment length, every CoAP message must fit in it
        whole, header and options included. A body that does not fit one
        message then uses Block1, at the largest block size that fits. These
        appliances have not been measured with Block1 blocks smaller than
        1024 bytes. ``ValueError`` is raised before anything is sent if even
        16-byte blocks do not fit, or if the body needs more than 1024
        blocks of the size that fits. Smaller blocks therefore lower the
        largest body: at a length of 512 the blocks are 256 bytes, so the
        limit is 256 KiB, not 512 KiB.

        timeout bounds the whole call, pacing included, so post() returns
        within it rather than within it plus a rate-limit interval.

        Retransmits the CON up to write_max_attempts times within that
        deadline, reusing the same Message ID: that is what lets a
        server implementing RFC 7252 §4.5 answer a duplicate from its dedupe
        cache instead of re-running a non-idempotent write. A caller-side
        retry cannot offer that, since it mints a fresh MID and token.
        Defaults to one attempt — see _WRITE_ACK_TIMEOUT."""
        self._check_live()
        path_segs = _validated_text_options(
            path_segs, name='path_segs', allow_empty=False)
        query = _validated_text_options(
            query, name='query', allow_empty=False)
        extra_options = _validated_extra_options(extra_options)
        if not isinstance(body_cbor, bytes):
            raise TypeError('body_cbor must be bytes')
        if len(body_cbor) > _MAX_BLOCK1_BODY_BYTES:
            raise ValueError('body_cbor must contain at most 524288 bytes')
        block_size = 1 << (BLOCK_SZX + 4)
        opts = [(URI_PATH, s.encode()) for s in path_segs]
        for q in query:
            opts.append((URI_QUERY, q.encode()))
        opts.append((CONTENT_FORMAT, CF_CBOR))
        opts.append((ACCEPT, CF_CBOR))
        limit = self.negotiated_fragment_length
        if len(body_cbor) > block_size or (
                limit is not None
                and _request_size(opts + list(extra_options), body_cbor)
                > limit):
            return self._post_blockwise(
                path_segs,
                body_cbor,
                opts,
                extra_options,
                timeout=timeout,
            )
        tok = self._next_tok()
        opts.extend(extra_options)
        ev = threading.Event()
        container = {}
        mid, exchange = self._register_pending_request(tok, ev, container)
        # Built once and resent verbatim: §4.2 defines a retransmission as
        # the same message, and a fresh MID would present each retry to the
        # appliance as a brand-new write it may run again.
        datagram = build_coap(TYPE_CON, METHOD_POST, mid, tok, opts,
                              body_cbor)
        attempts = self._write_max_attempts
        # Armed before the first pace, not after the send: every attempt
        # shares one budget, and a caller that asked for 8s should not wait
        # 8s plus however long the rate limiter withheld the request.
        deadline = time.time() + timeout
        try:
            for attempt in range(attempts):
                self.pace()
                with self._state_lock:
                    answered = 'code' in container or 'err' in container
                    acknowledged = exchange.acknowledged
                # Neither can be true before the first send, so attempt 0 is
                # byte-for-byte the single send this used to do. On a
                # retransmit either one means the datagram arrived: the
                # answer landed while we paced, or the device acked it
                # separately and owes us only the response.
                if not answered:
                    # The reader can exit between the entry liveness check
                    # and the registration above, and again during any pace.
                    # Rechecking here closes that race — but only while
                    # nothing has answered, because an answer that beat a
                    # dying reader is a write the device confirmed and must
                    # not be discarded as a closed session.
                    self._check_live()
                    if not acknowledged:
                        try:
                            self._send_dgram(datagram)
                        except EndpointError:
                            # Attempt 0 is the caller's only datagram, so its
                            # failure is theirs to see. A retransmit is
                            # best-effort: a send can still fail locally,
                            # and the reader treats the same errnos as
                            # advisory. Failing the exchange on one would make
                            # retransmitting less robust than not bothering,
                            # while the original datagram may still be
                            # answered inside the budget already running.
                            if not attempt:
                                raise
                            logger.debug(
                                "POST %s /%s: retransmit %d/%d send failed",
                                self.host, '/'.join(path_segs),
                                attempt + 1, attempts,
                            )
                last = attempt == attempts - 1
                while True:
                    with self._state_lock:
                        error = container.get('err')
                        has_response = 'code' in container
                        response = (
                            (container['code'], container['payload'])
                            if has_response else None
                        )
                        if error is None and not has_response:
                            ev.clear()
                        acknowledged = exchange.acknowledged
                    if error is not None:
                        raise error
                    if has_response:
                        return response
                    remaining = deadline - time.time()
                    if remaining <= 0:
                        raise SessionTimeoutError()
                    # An empty ACK stops retransmission (§5.2.2): the device
                    # took the write and owes only the separate response, so
                    # spend the rest of the caller's budget waiting for it.
                    if acknowledged or last:
                        per_wait = remaining
                    else:
                        per_wait = min(_WRITE_ACK_TIMEOUT * (2 ** attempt),
                                       remaining)
                    if self._wait_live(ev, per_wait):
                        continue        # something moved — re-read the state
                    if acknowledged or last:
                        raise SessionTimeoutError()
                    break               # attempt exhausted, retransmit
                # Retry only if the next attempt's pace still fits inside the
                # caller's deadline: pace() sleeps up to a whole interval, so
                # asking merely for "any budget left" returns late.
                if deadline - time.time() <= self._min_req_interval:
                    break
                logger.debug(
                    "POST %s /%s: attempt %d/%d timeout, retransmitting",
                    self.host, '/'.join(path_segs), attempt + 1, attempts,
                )
            raise SessionTimeoutError()
        finally:
            self._unregister_pending_request(tok, mid, exchange)

    def _post_blockwise(
            self, path_segs, body_cbor, base_options, extra_options, *,
            timeout):
        """Upload one bounded body with token-stable Block1 framing."""
        szx = _block1_szx(
            base_options, extra_options, len(body_cbor),
            self.negotiated_fragment_length)
        tok = self._next_tok()
        deadline = time.monotonic() + timeout
        offset = 0
        request_count = 0

        while offset < len(body_cbor):
            self._check_live()
            block_size = 1 << (szx + 4)
            if offset % block_size:
                raise BlockwiseError()
            num = offset // block_size
            chunk = body_cbor[offset:offset + block_size]
            end_offset = offset + len(chunk)
            more = int(end_offset < len(body_cbor))
            request_count += 1
            if request_count > _MAX_BLOCK1_REQUESTS:
                raise BlockwiseError()

            opts = list(base_options)
            opts.append((BLOCK1, block_value(num, more, szx)))
            if offset == 0:
                size_width = max(
                    1, (len(body_cbor).bit_length() + 7) // 8)
                opts.append((
                    SIZE1,
                    len(body_cbor).to_bytes(size_width, 'big'),
                ))
            opts.extend(extra_options)
            message = self._exchange_block1(
                tok,
                path_segs,
                opts,
                chunk,
                block_num=num,
                start=offset,
                end=end_offset,
                more=more,
                deadline=deadline,
            )
            code = message.code
            payload = message.payload
            response_blocks = [
                value for number, value in message.options
                if number == BLOCK1]

            if more:
                if code != 0x5F:
                    if code >> 5 == 2:
                        raise BlockwiseError()
                    return code, payload
                if len(response_blocks) > 1:
                    raise BlockwiseError()
                if not response_blocks or len(response_blocks[0]) > 3:
                    raise BlockwiseError()
                _response_num, response_more, response_szx = \
                    block_fields(response_blocks[0])
                if not response_more or response_szx > szx:
                    raise BlockwiseError()
                szx = response_szx
                if offset % (1 << (szx + 4)):
                    raise BlockwiseError()
                offset = end_offset
                continue

            if code >> 5 != 2:
                return code, payload
            if code == 0x5F:
                raise BlockwiseError()
            if len(response_blocks) > 1:
                raise BlockwiseError()
            if response_blocks:
                block = response_blocks[0]
                if len(block) > 3:
                    raise BlockwiseError()
                _response_num, response_more, response_szx = \
                    block_fields(block)
                if response_more or response_szx > szx:
                    raise BlockwiseError()
            return code, payload

        raise BlockwiseError()

    def _exchange_block1(
            self, tok, path_segs, options, payload, *, block_num, start, end,
            more, deadline):
        """Send one Block1 chunk under a stable token and Message ID."""
        ev = threading.Event()
        container = {
            'expected_block1_start': start,
            'expected_block1_end': end,
            'expected_block1_more': more,
        }
        mid, exchange = self._register_pending_request(tok, ev, container)
        try:
            datagram = build_coap(
                TYPE_CON, METHOD_POST, mid, tok, options, payload)
            for attempt in range(_BLOCK_MAX_ATTEMPTS):
                self.pace()
                with self._state_lock:
                    error = container.get('err')
                    message = container.get('message')
                    acknowledged = exchange.acknowledged
                # A response may land while a retry is being paced. Honour it
                # before checking reader liveness so a response dispatched just
                # before teardown is not discarded or resent.
                if error is not None:
                    raise error
                if message is not None:
                    return message
                self._check_live()
                if time.monotonic() >= deadline:
                    raise SessionTimeoutError()
                if not acknowledged:
                    try:
                        self._send_dgram(datagram)
                    except EndpointError:
                        if not attempt:
                            raise
                        logger.debug(
                            "POST %s /%s block %d: retransmit %d/%d "
                            "send failed",
                            self.host, '/'.join(path_segs), block_num,
                            attempt + 1, _BLOCK_MAX_ATTEMPTS,
                        )

                last = attempt == _BLOCK_MAX_ATTEMPTS - 1
                while True:
                    with self._state_lock:
                        error = container.get('err')
                        message = container.get('message')
                        if error is None and message is None:
                            ev.clear()
                        acknowledged = exchange.acknowledged
                    if error is not None:
                        raise error
                    if message is not None:
                        return message
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise SessionTimeoutError()
                    per_wait = (
                        remaining if acknowledged
                        else min(_BLOCK_ACK_TIMEOUT, remaining)
                    )
                    if self._wait_live(ev, per_wait):
                        continue
                    if acknowledged or last:
                        raise SessionTimeoutError()
                    break

                if deadline - time.monotonic() <= self._min_req_interval:
                    break
                logger.debug(
                    "POST %s /%s block %d: attempt %d/%d timeout, "
                    "retransmitting",
                    self.host, '/'.join(path_segs), block_num,
                    attempt + 1, _BLOCK_MAX_ATTEMPTS,
                )
            raise SessionTimeoutError()
        finally:
            self._unregister_pending_request(tok, mid, exchange)

    def delete(
            self, path_segs, timeout=8.0, *, query=(), extra_options=()):
        """Single-frame DELETE. Returns (code, payload_bytes).

        ``timeout`` bounds the whole call, including request pacing.
        """
        self._check_live()
        path_segs = _validated_text_options(
            path_segs, name='path_segs', allow_empty=False)
        query = _validated_text_options(
            query, name='query', allow_empty=False)
        extra_options = _validated_extra_options(extra_options)
        tok = self._next_tok()
        opts = [(URI_PATH, s.encode()) for s in path_segs]
        for q in query:
            opts.append((URI_QUERY, q.encode()))
        opts.append((ACCEPT, CF_CBOR))
        opts.extend(extra_options)
        ev = threading.Event()
        container = {}
        mid, exchange = self._register_pending_request(tok, ev, container)
        datagram = build_coap(TYPE_CON, METHOD_DELETE, mid, tok, opts)
        deadline = time.time() + timeout
        try:
            self.pace()
            self._check_live()
            self._send_dgram(datagram)
            while True:
                with self._state_lock:
                    error = container.get('err')
                    has_response = 'code' in container
                    response = (
                        (container['code'], container['payload'])
                        if has_response else None
                    )
                    if error is None and not has_response:
                        ev.clear()
                if error is not None:
                    raise error
                if has_response:
                    return response
                remaining = deadline - time.time()
                if remaining <= 0 or not self._wait_live(ev, remaining):
                    raise SessionTimeoutError()
        finally:
            self._unregister_pending_request(tok, mid, exchange)

    def ping(self):
        """RFC 7252 §4.4 CoAP Ping — empty CON, no token, no payload.
        Fire-and-forget: we do not wait for the matching RST because
        the appliance firmware doesn't reliably emit one (verified
        2026-06-04: every sync ping timed out while polls succeeded
        at 200+/window). The send itself is the keepalive — it
        tickles Samsung's observer state so OBSERVE subscriptions
        aren't aged out.

        Real half-open-session detection lives in PollScheduler's
        `last_success_ts`, surfaced through KeepaliveTask's
        `liveness_fn`."""
        self._check_live()
        mid = self._next_mid()
        self._send_dgram(build_coap(TYPE_CON, 0, mid, b'', []))
        return mid

    def refresh_observes(self, paths, *, queries_by_href=None):
        """Replace only the requested Observe paths and report send results.

        Existing query-separated relations are preserved unless an exact href
        is present in ``queries_by_href``. Deregistration is best-effort; each
        old local relation is retired even when its send fails. A successful
        href means its replacement registration datagram was sent, not that a
        later response has confirmed the relation.
        """
        with self._observe_operation_lock:
            return self._refresh_observes_locked(
                paths, queries_by_href=queries_by_href)

    def _refresh_observes_locked(self, paths, *, queries_by_href=None):
        self._check_live()
        normalized_paths = _validated_observe_paths(paths)
        target_hrefs = frozenset(href for _path, href in normalized_paths)
        query_overrides = _validated_observe_query_overrides(
            queries_by_href, target_hrefs)

        # Snapshot every target before any network work so query preservation
        # and the mutation set describe the same relation generation.
        with self._state_lock:
            observations = tuple(
                (tok, href, self._observe_queries.get(tok, ()))
                for tok, href in self._observe_tokens.items()
                if href in target_hrefs
            )

        preserved_queries = {}
        for _tok, href, query in observations:
            queries = preserved_queries.setdefault(href, [])
            if query not in queries:
                queries.append(query)

        for tok, href, query in observations:
            try:
                self.pace()
                self._send_observe_dereg(
                    tok, [segment for segment in href.split('/') if segment],
                    query)
            except Exception as e:
                logger.warning("refresh dereg %s: %s", href, e)
            finally:
                with self._state_lock:
                    self._retire_observe_token_locked(tok)
        self._discard_refetches_for_hrefs(target_hrefs)

        successful = []
        successful_hrefs = set()
        failures = 0
        for path, href in normalized_paths:
            queries = (
                (query_overrides[href],)
                if href in query_overrides
                else tuple(preserved_queries.get(href, ())) or ((),)
            )
            for query in queries:
                try:
                    # subscribe() owns pacing for its registration send.
                    self.subscribe(path, query=query)
                except Exception as e:
                    failures += 1
                    logger.warning("refresh subscribe %s: %s", href, e)
                else:
                    if href not in successful_hrefs:
                        successful.append(href)
                        successful_hrefs.add(href)
        return tuple(successful), failures

    def unsubscribe(self, path_segs):
        """Deregister and retire every active relation for one exact path."""
        with self._observe_operation_lock:
            return self._unsubscribe_locked(path_segs)

    def _unsubscribe_locked(self, path_segs):
        self._check_live()
        path_segs = _validated_text_options(
            path_segs, name='path_segs', allow_empty=False)
        href = '/' + '/'.join(path_segs)
        with self._state_lock:
            observations = tuple(
                (tok, self._observe_queries.get(tok, ()))
                for tok, observed_href in self._observe_tokens.items()
                if observed_href == href
            )

        first_error = None
        for tok, query in observations:
            try:
                self.pace()
                self._send_observe_dereg(tok, path_segs, query)
            except Exception as e:
                if first_error is None:
                    first_error = e
            finally:
                with self._state_lock:
                    self._retire_observe_token_locked(tok)
        self._discard_refetches_for_hrefs((href,))
        if first_error is not None:
            raise first_error
        return len(observations)

    def subscribe(self, path_segs, *, query=()):
        """Register an OBSERVE on the given path. The initial 2.05
        notification and all subsequent state-change notifications
        will fire on_notification(href, payload_bytes).

        Under a negotiated fragment length the register is primed the way
        a read is, on its own token, so it waits 0.3 s before it is sent.

        Returns the token used (in case the caller wants to deregister
        later)."""
        with self._observe_operation_lock:
            return self._subscribe_locked(path_segs, query=query)

    def _subscribe_locked(self, path_segs, *, query=()):
        self._check_live()
        path_segs = _validated_text_options(
            path_segs, name='path_segs', allow_empty=False)
        query = _validated_text_options(
            query, name='query', allow_empty=False)
        self.pace()
        self._check_live()
        href = '/' + '/'.join(path_segs)
        # Register the token BEFORE sending — otherwise the device
        # could respond between send() and the dict insert, and the
        # reader thread would drop the initial 2.05 as "stale".
        with self._state_lock:
            tok = self._next_available_observe_tok_locked()
            self._observe_tokens[tok] = href
            self._observe_queries[tok] = query
        try:
            register_szx = self._prime_observe_register(tok, path_segs, query)
            mid = self._next_mid()
        except Exception:
            with self._state_lock:
                self._retire_observe_token_locked(tok)
            raise
        opts = [(URI_PATH, s.encode()) for s in path_segs]
        for value in query:
            opts.append((URI_QUERY, value.encode()))
        opts.append((OBSERVE, OBSERVE_REGISTER))
        opts.append((ACCEPT, CF_CBOR))
        if register_szx is not None:
            opts.append((BLOCK2, block_value(0, False, register_szx)))
        try:
            self._send_dgram(
                build_coap(TYPE_CON, METHOD_GET, mid, tok, opts))
        except Exception:
            with self._state_lock:
                self._retire_observe_token_locked(tok)
            raise
        return tok
