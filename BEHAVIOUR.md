# Intended behaviour

Each line is a behaviour someone chose on purpose, and why. If a result contradicts a line, either it is a bug or the line changes in the same commit as the behaviour.

## Dependencies

- A dependency floor rises only when a change needs it, to the lowest release that change needs, and only if every release it drops came out more than two years ago. This follows Scientific Python's SPEC 0 for core dependencies, and ties the library to no single dependent. The publish workflow warns when a floor breaks the rule (`tools/check_dependency_floor.py`). Before a raise, search for dependents, and name in the pull request any whose platform from the last two years would lose updates. (2026-12-24)
- The library hands pyOpenSSL's context methods `cryptography` objects, never pyOpenSSL's own `X509` or `PKey`, and the suite fails on that deprecation. From pyOpenSSL 24.3 each such call warns, and a context is built on every connect, so the warning flooded the Home Assistant log (localthings#1240). (2026-12-24)
- An in-memory client certificate that `cryptography` refuses raises `ValueError` when the context is built, with no fallback to pyOpenSSL's own object. LocalThings' default credential is a self-signed leaf that `cryptography` itself builds, so it always parses; the optional AC14K_M CA parses on cryptography 50.0.1 (measured 2026-12-24); every measured non-DER certificate is an appliance leaf, which never passes through this loader; and a fallback would bring the warning back without a sign. `CertificateAuth.from_files` still loads through OpenSSL's file loader and is unaffected; the pure-Python engines parse a file with `cryptography`, like an in-memory chain. (2026-12-24)
- Each client certificate is parsed with `cryptography` once, then kept in an LRU cache of 64 entries for the process. Two CAs in the AC14K_M chain have serial number 0, and `cryptography` 45 and later warn every time they parse one. The warning still shows once, because it says a later `cryptography` will refuse these certificates (#161). (2026-12-25)

## Diagnostics

- `diagnose_dtls_handshake` never enforces trust, whatever credential it gets, `FragmentingCertificateAuth` included. A diagnostic reports the appliance's own alert, and a local refusal hides it. (2026-11-13)

## Certificate minting (`setup_cert.py`)

- Both mint paths write `client.key`, `client.pem`, `client_fullchain.pem`, `client.csr` and `ext.cnf` to a staging directory, and replace the files in `OUT_DIR` only after signing succeeds. On `--fallback`, the serial file `client.srl` is not staged, so a failed run can still advance it; the self-signed path uses no serial file. A failed run otherwise left a new key beside the previous fullchain, a pair that fails as `KEY_VALUES_MISMATCH` wherever it is loaded (#147). (2026-12-17)

## Certificate contexts

- Every pyOpenSSL certificate context sets `OP_NO_TLSv1_3` and `OP_NO_TICKET`, with a profile or without. On a build that offers DTLS 1.3 the first ClientHello otherwise went out as seven records (counted before `OP_NO_QUERY_MTU`; two with it), and a Samsung refrigerator failed that handshake (#137). These appliances speak DTLS 1.2 only. (2026-12-03)
- `PskAuth.configure_context` sets `OP_NO_TLSv1_3`, for the same reason, but not `OP_NO_TICKET`, which no measurement has asked of a PSK context. Sessions use the library's own PSK engine, which speaks DTLS 1.2 only, so this covers direct OpenSSL callers. (2026-12-04)
- A session, the probe and the diagnostic set `OP_NO_QUERY_MTU` next to the MTU, and a provider does not. Without it OpenSSL ignores the MTU on a memory BIO and sends 256-byte records, so an RSA-2048 client flight is ten datagrams instead of six. A Samsung freezer completed one of three handshakes with ten at once, after 8 s, and two of two with six, in under 1 s. (2026-12-08)

## Handshake failures

- `connect()` raises `CertificateRejectedError` only when the peer answers our Certificate with a readable fatal certificate alert (42 to 46, 48 or 49). Any other fatal alert stays a `SessionError`, and so does one of these that comes before a certificate was offered: an appliance can answer `unknown_ca` before it reads the certificate (#16), and `handshake_failure` names no cause. A caller otherwise needs a second, diagnostic handshake to tell a refused certificate from a passing failure. (2026-12-28)

## The certificate engine

- `FragmentingCertificateAuth` is opt-in, and nothing in the package selects it. It has completed handshakes on two appliances that already work on pyOpenSSL, and on the #20 washer and dryer it exists for (2026-11-18 and 2026-11-24). (2026-11-07, evidence updated 2026-12-03)
- `connect(cleanup_hvr_peer=True)` refuses `FragmentingCertificateAuth`, with a message that names it. The cleanup is built for the pyOpenSSL providers, and the exact-type gate that predates the engine keeps it so. (2026-12-03)
- When either pure-Python engine, certificate or PSK, refuses a server message before its own flight, it sends one epoch-zero fatal `handshake_failure`. Otherwise the peer keeps a half-open handshake for this client. Measured on a dryer on 2026-11-13, after a refusal at the server's Certificate: with the alert, a retry from the same port completed at once; without it, the dryer resent its old flight to every new ClientHello from that port for more than 10 minutes. (2026-11-13)
- A fatal alert from the peer, and a local limit (sequence space, outbound buffer), end the handshake with no alert. The peer has already ended it, or the refusal is not about what the peer sent. (2026-11-13)
- A fatal alert from the peer fails either engine with `peer sent fatal alert <number> (after <state>)`, the state being the engine's own (`sent_hello`, `sent_client_flight`, ...). TizenRT's fork sends the alert each `SSL_CHECK_FAIL` call site names, such as `handshake_failure` for a handshake error or a certificate alert for a failed verification, and mbedTLS sends `decode_error` from several parsers, so only the state says where the handshake failed (mbillow/localthings#1242). The text reaches the handshake warning in the log, not the raised error, which is redacted; the suffix starts with a parenthesis so the old `alert <number>` prefix still reads the same there. (2026-12-24)
- Neither engine refuses a received record longer than the negotiated fragment length. The oven measured on 2026-10-26 echoes the extension and still sends its handshake flight in longer records, so the check would fail that handshake. It waits until hardware needs it. (2026-11-13)
- The engine verifies the server chain for the SSL-server purpose. The pyOpenSSL path refuses a leaf whose EKU lacks serverAuth, and the two paths must give the same trust answer. (2026-11-13)

## Requests

- Under a negotiated fragment length, every CoAP message fits the length whole, and `post()` uses Block1 at the largest block size that fits. One CoAP message is one record, and a record over the length is refused. (2026-11-13)
- Under a negotiated fragment length that a 1024-byte block does not fit, `get()` sends a NON GET with Block2 NUM 0 at the largest size that fits, then a plain GET on the same token. The firmware answers neither a request for a smaller block 0 nor anything over the length, but it keeps the asked size for the plain GET (measured 2026-11-19). Each such read waits 0.3 s for an answer to the primer first. (2026-11-19)
- Under that condition, a primed read that draws nothing is checked once with a GET on a fresh token that asks for Accept 10000, and `get()` returns the answer only if it is 4.04. After a primer the firmware answers neither request for a missing resource, while a plain GET would draw block 0 at 1024 bytes for a resource that exists and end the session; the Accept 10000 answer has no body either way (4.04 missing, 4.06 present, measured on a dryer). That 4.06 is this firmware's: a stock RT-OCF or iotivity-lite board serves Accept 10000. (2026-12-24, #155)
- `PollScheduler` defers an href that returns 4.04 for the same cooldown as a timeout. Under a fragment length such a read takes the full timeout before the 4.04, so retrying it every tier would stall the tier each time. (2026-12-24, #156 review)
- Under the same condition, `subscribe()` sends the same primer on the Observe token before the register, and waits the same 0.3 s. The register is a GET, so its response meets the same limit, and an unprimed register for a 1611-byte representation lost the session (localthings#1154). If a server answers the primer with a 2.xx, the register carries Block2 NUM 0 at that size itself, because such a server stores no size; an error answer leaves the register without Block2. The measured firmware never answers the primer and would not handle a register that carries Block2. The fork keeps the primed size for 60 s, so the primer covers the register's response and notifications in that window, not the whole relation. On a dryer on 2026-12-21, a primed register came back at the primed size and three primed relations kept notifying; an observed representation over the length, the localthings#1154 case, is not yet measured. (2026-12-24)
- A request that cannot fit raises `ValueError` before anything is sent. The engine's own refusal is a bare `SSL.Error`, which no caller handles. (2026-11-13)
- The private `_create_dtls_connection` hook still works and warns with `FutureWarning`. The default filters hide a `DeprecationWarning` that is attributed to package code, so the integration that uses the hook would never see it. (2026-11-13)

## Bridge demo samples

- The `fridge_tp1x` setpoint write posts one `/temperatures/vs/0` item, the matched item's `x.com.samsung.da.id` and the new desired value, and refuses an item with no id. LocalThings 0.42.0 sends that request, and an RF32CB532012EM (`TP1X_REF_21K`) took setpoints from it (#148); the whole-array write the oven sample uses was never measured on a fridge. Writes stay off until one is sent through this descriptor. (2026-12-21)

## Deploy

- `mqtt_demo/deploy.sh` ships `mqtt_demo/.env` through `mqtt_demo/push-env.sh`, which writes the server copy as mode `600` through a temp file and, if `.env` sets `MQTT_DEMO_ENV_RESOLVER`, pipes `.env` through that command first. The hook names no password manager, so a deployer can keep references in `.env` and resolve them with any tool; the server keeps literal values, because the container must start unattended. (2026-12-24)
- `mqtt_demo/deploy.sh` refuses a `REMOTE_DIR` that is not absolute before it contacts the server, and `push-env.sh` removes its temp file when a write or move fails. Without the first check the code archive unpacked before `push-env.sh` refused the path, and a leftover temp file is a second copy of the secrets. (2026-12-26)
