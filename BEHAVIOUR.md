# Intended behaviour

Each line is a behaviour someone chose on purpose, and why. If a result contradicts a line, either it is a bug or the line changes in the same commit as the behaviour.

## Diagnostics

- `diagnose_dtls_handshake` never enforces trust, whatever credential it gets, `FragmentingCertificateAuth` included. A diagnostic reports the appliance's own alert, and a local refusal hides it. (2026-11-13)

## Certificate contexts

- Every pyOpenSSL certificate context sets `OP_NO_TLSv1_3` and `OP_NO_TICKET`, with a profile or without. On a build that offers DTLS 1.3 the first ClientHello otherwise went out as seven records (counted before `OP_NO_QUERY_MTU`; two with it), and a Samsung refrigerator failed that handshake (#137). These appliances speak DTLS 1.2 only. (2026-12-03)
- `PskAuth.configure_context` sets `OP_NO_TLSv1_3`, for the same reason, but not `OP_NO_TICKET`, which no measurement has asked of a PSK context. Sessions use the library's own PSK engine, which speaks DTLS 1.2 only, so this covers direct OpenSSL callers. (2026-12-04)
- A session, the probe and the diagnostic set `OP_NO_QUERY_MTU` next to the MTU, and a provider does not. Without it OpenSSL ignores the MTU on a memory BIO and sends 256-byte records, so an RSA-2048 client flight is ten datagrams instead of six. A Samsung freezer completed one of three handshakes with ten at once, after 8 s, and two of two with six, in under 1 s. (2026-12-08)

## The certificate engine

- `FragmentingCertificateAuth` is opt-in, and nothing in the package selects it. It has completed handshakes on two appliances that already work on pyOpenSSL, and on the #20 washer and dryer it exists for (2026-11-18 and 2026-11-24). (2026-11-07, evidence updated 2026-12-03)
- `connect(cleanup_hvr_peer=True)` refuses `FragmentingCertificateAuth`, with a message that names it. The cleanup is built for the pyOpenSSL providers, and the exact-type gate that predates the engine keeps it so. (2026-12-03)
- When either pure-Python engine, certificate or PSK, refuses a server message before its own flight, it sends one epoch-zero fatal `handshake_failure`. Otherwise the peer keeps a half-open handshake for this client. Measured on a dryer on 2026-11-13, after a refusal at the server's Certificate: with the alert, a retry from the same port completed at once; without it, the dryer resent its old flight to every new ClientHello from that port for more than 10 minutes. (2026-11-13)
- A fatal alert from the peer, and a local limit (sequence space, outbound buffer), end the handshake with no alert. The peer has already ended it, or the refusal is not about what the peer sent. (2026-11-13)
- Neither engine refuses a received record longer than the negotiated fragment length. The oven measured on 2026-10-26 echoes the extension and still sends its handshake flight in longer records, so the check would fail that handshake. It waits until hardware needs it. (2026-11-13)
- The engine verifies the server chain for the SSL-server purpose. The pyOpenSSL path refuses a leaf whose EKU lacks serverAuth, and the two paths must give the same trust answer. (2026-11-13)

## Requests

- Under a negotiated fragment length, every CoAP message fits the length whole, and `post()` uses Block1 at the largest block size that fits. One CoAP message is one record, and a record over the length is refused. (2026-11-13)
- Under a negotiated fragment length that a 1024-byte block does not fit, `get()` sends a NON GET with Block2 NUM 0 at the largest size that fits, then a plain GET on the same token. The firmware answers neither a request for a smaller block 0 nor anything over the length, but it keeps the asked size for the plain GET (measured 2026-11-19). Each such read waits 0.3 s for an answer to the primer first. (2026-11-19)
- Under the same condition, `subscribe()` sends the same primer on the Observe token before the register, and waits the same 0.3 s. The register is a GET, so its response meets the same limit, and an unprimed register for a 1611-byte representation lost the session (localthings#1154). If a server answers the primer with a 2.xx, the register carries Block2 NUM 0 at that size itself, because such a server stores no size; an error answer leaves the register without Block2. The measured firmware never answers the primer and would not handle a register that carries Block2. The fork keeps the primed size for 60 s, so the primer covers the register's response and notifications in that window, not the whole relation. On a dryer on 2026-12-21, a primed register came back at the primed size and three primed relations kept notifying; an observed representation over the length, the localthings#1154 case, is not yet measured. (2026-12-24)
- A request that cannot fit raises `ValueError` before anything is sent. The engine's own refusal is a bare `SSL.Error`, which no caller handles. (2026-11-13)
- The private `_create_dtls_connection` hook still works and warns with `FutureWarning`. The default filters hide a `DeprecationWarning` that is attributed to package code, so the integration that uses the hook would never see it. (2026-11-13)
