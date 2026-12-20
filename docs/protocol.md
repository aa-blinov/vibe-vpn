# vibe protocol specification

This document is written to be **reviewable**: it defines the wire protocol of
vibe-vpn precisely enough that a reviewer can check the implementation
(`internal/framing`, `internal/session`, `internal/crypto`) against it. It
states the security properties the protocol claims, the invariants it relies
on, and the points that deserve scrutiny.

Version: 0.6 (as implemented; assign frame v2 adds IPv6 addressing, v1
IPv4-only assignments are still accepted by clients; capability
negotiation, batched data frames, confirmed rekey with overlapping key
epochs, authenticated transport migration, the stateless cookie gate for the
first UDP datagram, and the optional 4-byte preferred-IPv4 hint in the
encrypted handshake3 payload used by the Android client). Review status:
pending external review.

## 1. Notation and scope

- All integers are unsigned big-endian unless stated otherwise.
- `‖` denotes concatenation. `len(x)` is the byte length of `x`.
- The tunnel is point-to-point between one client and one server. The server
  multiplexes many clients; each client has exactly one session at a time.
- The session layer is transport-agnostic; the transport (UDP/TLS/raw TCP)
  only delivers complete frames. Frame boundaries are preserved by the
  transport (datagram) or by 4-byte length prefixes (stream transports).

## 2. Cryptographic primitives

- Handshake: **Noise XK** with the prologue `NotVPN_1`
  (`Noise_XK_25519_ChaChaPoly_SHA256`), implemented by `github.com/flynn/noise`.
- DH: X25519 (Curve25519), 32-byte public keys.
- AEAD: ChaCha20-Poly1305, 12-byte nonce, 16-byte tag.
- Transcript hash: SHA-256.
- Randomness: `crypto/rand` for keys, ephemerals, per-frame nonces and
  traffic-shaping randomness.

No cryptographic primitive is implemented in this project.

## 3. Wire format

### 3.1 Handshake messages

The three initial handshake messages are **raw Noise messages** with no
additional framing:

| step | direction    | content                          | plaintext length |
|------|--------------|----------------------------------|------------------|
| 1    | client→server | XK message 1, payload = session tag | 4 bytes          |
| 2    | server→client | XK message 2, payload = empty      | 0 bytes          |
| 3    | client→server | XK message 3, payload = empty      | 0 bytes          |

The session tag is 4 random bytes chosen by the client. It is encrypted inside
message 1 (XK encrypts all payloads), which is therefore 52 bytes on the wire
(32-byte ephemeral + AEAD tag over the 4-byte payload). The client appends a
32-byte cookie to message 1 (84 bytes) when the server asks for one; the
cookie is an HMAC over the source IP and the current or previous hour window.

**Stateless UDP gate.** The UDP listener runs a stateless admission check on
the first datagram from an unknown address before creating an endpoint,
pending slot or goroutine. A datagram that does not authenticate as a
`migrate` frame for an existing session must be either:

- a 52-byte handshake1 without a cookie: the server replies with the 48-byte
  cookie challenge (32-byte cookie + random filler, the same length as message
  2) and allocates nothing; or
- an 84-byte handshake1 whose 32-byte cookie verifies for the source IP and
  current/previous window: the datagram is admitted to the pending pool.

Malformed or unknown first datagrams are dropped silently without state. The
client answers a challenge by appending the cookie to message 1 and resending
it. Stream transports (TLS and raw TCP) already have a connection and keep
the pending pool; they demand a cookie after 20 handshakes from one address
inside 10 seconds, and accept either the 48-byte or the legacy 32-byte
challenge.

### 3.2 Session frames

Every session message is:

```
[ nonce: 12 bytes ][ ChaCha20-Poly1305 ciphertext ]
```

The ciphertext is over the inner plaintext:

```
[0:4]   session tag
[4]     message type
[5:9]   sequence number (uint32)
[9:11]  payload length (uint16)
[11:]   payload
[+pad]  padding (authenticated, discarded by receiver)
```

- The AEAD **associated data is empty**. Authenticity of the frame therefore
  covers the entire inner plaintext, including the session tag, type,
  sequence number and payload length.
- The receiver validates the session tag after decryption and drops frames
  with the wrong tag.
- `payload length` must satisfy `11 + payload length <= len(inner)`; padding
  is whatever follows the payload and is ignored.

### 3.3 Message types

| value | type       | direction   | framing      |
|-------|------------|-------------|--------------|
| 0x01  | handshake1 | client→server | raw Noise  |
| 0x02  | handshake2 | server→client | raw Noise  |
| 0x03  | handshake3 | client→server | raw Noise  |
| 0x04  | data       | both         | AEAD frame  |
| 0x05  | keepalive  | both         | AEAD frame  |
| 0x06  | close      | both         | AEAD frame  |
| 0x07  | rekey1     | client→server | AEAD frame  |
| 0x08  | rekey2     | server→client | AEAD frame  |
| 0x09  | rekey3     | client→server | AEAD frame  |
| 0x0A  | assign     | server→client | AEAD frame  |
| 0x0B  | decoy      | both         | AEAD frame  |
| 0x0C  | cookie     | server→client | raw 48 bytes (32-byte cookie + filler) |
| 0x0D  | rekey-ack  | server→client | AEAD frame, sealed with the new epoch |
| 0x0E  | capabilities | both       | AEAD frame, payload `[flags:1]` |
| 0x0F  | data-batch | both         | AEAD frame, repeated `[len:2][IP packet]` |
| 0x10  | migrate    | client→server | AEAD frame, empty payload, first frame on a new carrier |
| 0x11  | migrate-ack | server→client | AEAD frame, empty payload, sent on the new carrier |

Payloads: `data` = one IPv4 or IPv6 packet (≤ MTU); `data-batch` = one or
more non-empty IP packets each prefixed with a 2-byte big-endian length,
total payload ≤ MTU, at most 64 entries; `keepalive` = 8-byte monotonic
cookie; `assign` v2 = `[prefix4:1][client IP4:4][gateway IP4:4][prefix6:1]
[client IP6:16][gateway IP6:16]` (IPv6 fields zero when disabled; the v1
form is the first 9 bytes); `rekey*` = raw Noise message; `decoy`/`close`/
`migrate`/`migrate-ack` = arbitrary or empty bytes; `capabilities` bit 0
(`0x01`) = `data-batch` support, bit 1 (`0x02`) = transport migration
support.
The server verifies the source address of every data packet (including
every packet inside `data-batch`) against the address(es) assigned to that
session, in both families.

### 3.4 Capability negotiation

After the handshake, the server sends `capabilities` immediately after
`assign`, and the client sends its own `capabilities` right after it
receives `assign`. Both sides enable a feature only when the peer's
bitmask carries the matching bit. Unknown message types are ignored, so an
older peer never receives a `data-batch` frame, and a newer client talking
to an older server simply keeps sending single `data` frames. A client only
attempts transport migration when the server advertised bit 1; without it a
transport failure falls back to a full handshake. Capabilities are per-session
state and reset on reconnect.

`data-batch` amortises one 12-byte nonce, 16-byte AEAD tag and 11-byte inner
header across several small IP packets. A sender packs queued packets until
adding the next would exceed the tunnel MTU or the 64-entry cap; a batch
with one packet is always sent as plain `data`.

## 4. Handshake

Noise XK with the client pinning the server's static public key:

```
C -> S: e, es        (payload: session tag)
S -> C: e, ee        (payload: empty)
C -> S: s, se        (payload: optional preferred IPv4, 4 bytes)   -> Split()
```

The optional 4-byte payload in message 3 is the client's preferred tunnel
IPv4 address (the Android client needs `client_ip` because VpnService adds
addresses and routes before `establish()`). Older clients send an empty
payload; older servers ignore the payload. The server validates the hint
against its subnet and free pool and falls back to the first free address if
it is invalid or already allocated.

- The client is authenticated by its static key (message 3); when the server
  has a `peers` allowlist, only client keys listed there are admitted. An
  empty list is the explicit pairing-first prototype default: any client with
  a valid static key is accepted (the server logs a warning at startup), and
  `vibe-vpn enroll` populates the list for restricted deployments.
- After `Split()`:
  - client: `sendKey = C->S`, `recvKey = S->C`
  - server: `sendKey = S->C`, `recvKey = C->S`
- The server assigns a tunnel address and sends it in the first AEAD frame
  (`assign`); the client verifies the session tag.

## 5. Session keys, nonces, sequence numbers

- Two independent ChaCha20-Poly1305 keys (send, recv), each with its own
  monotonic send counter (`uint64`).
- Every frame carries a **fresh random 12-byte nonce**. This makes
  out-of-order delivery safe and prevents nonce reuse even across frame loss.
- The `sequence number` in the inner plaintext is the low 32 bits of the send
  counter and is the replay token.
- The receiver keeps an RFC 6479-style sliding window (2048 entries). A frame
  is accepted if `Check(seq)` and the AEAD authenticates; only then is the
  window advanced. Replayed or forged frames cannot advance the window.

### Invariants

- **IV1 (no nonce reuse):** the send counter is strictly monotonic per key and
  a rekey is forced before the counter reaches `2^32 - 1024`
  (`maxWireSeq`), so the 32-bit wire sequence never wraps while the key is in
  use.
- **IV2 (no unauthenticated advance):** the replay window advances only after
  successful AEAD authentication.
- **IV3 (tag binding):** every accepted AEAD frame carries the session tag
  chosen in the handshake; frames with a different tag are dropped.
- **IV4 (rekey authentication):** rekey messages are AEAD frames authenticated
  by the current keys, and the rekeyed peer's static key must match the
  original session peer.
- **IV5 (epoch overlap):** after a rekey the previous receive epoch is
  accepted for a bounded grace period (15 s) so frames reordered across the
  switch still authenticate; each epoch has its own replay window. The
  epoch is dropped after the grace period.
- **IV6 (authenticated migration):** a transport switch is requested by a
  `migrate` frame authenticated under the session's receive key (current or
  grace epoch) with the matching tag. The frame passes the normal replay
  window before the server swaps carriers; the ack is sealed under the current
  send keys on the new carrier. Keys, sequence numbers, replay windows,
  assigned addresses and rekey state are preserved.

## 6. Rekey

The client initiates a fresh Noise XK handshake inside the session when the
send counter exceeds the configured threshold, or after `rekey_after_seconds`
randomised by ±20% so rotation is not a periodic fingerprint. Rekey messages
are AEAD frames (`rekey1..3`) sealed under the current keys. Ordinary data,
keepalives and decoys keep flowing under those keys for the whole exchange:
nothing is paused or dropped while a rekey is in flight.

1. Client sends `rekey1`, retransmitting it every 500 ms until `rekey2`
   arrives (a duplicate is answered with the cached `rekey2`).
2. Server answers `rekey2`; client derives the next epoch, sends `rekey3`,
   and keeps the new keys as *pending* while still sending with the old
   epoch.
3. Server verifies the peer's static key (IV4), installs the new epoch as
   active, keeps the old receive epoch for the grace period, and immediately
   sends `rekey-ack` sealed with the new epoch. Data inside `rekey3` is
   answered with an ack again if the client retransmits.
4. On the first frame that authenticates under the pending epoch the client
   promotes it to active, moves the old epoch to the receive-only grace
   slot, and resets the rekey timer. If no confirmation arrives within 10 s
   the client reconnects instead of letting the epochs diverge.

This provides forward secrecy across rekeys and preserves traffic during key
rotation.

## 7. Transport migration and Happy Eyeballs

A live session is not bound to one carrier. When the current transport fails
(or stops delivering frames), the client dials a new carrier, sends `migrate`
as its first frame (sealed under the current send keys), and waits for
`migrate-ack` sealed under the current keys. On success the client swaps its
send path and keeps all key epochs, replay windows, assigned addresses and
rekey timers; no Noise handshake is performed. The server recognises the
frame by probing authenticated sessions with their receive keys, routes it to
the matching session, opens it through the normal replay window, sends
`migrate-ack` on the new carrier, then closes the old carrier. A replayed or
forged `migrate` frame is rejected; a failed ack attempt leaves the old
carrier active on the server, and the client falls back to a full handshake.
The migration is transport-agnostic (UDP, TLS or raw TCP).

Transports are tried with a staggered race (Happy Eyeballs): the primary
carrier starts first, the next candidate is launched after 250 ms or
immediately when a dial fails, and the first successful carrier wins; losing
successful dials are closed. After a full handshake the primary order is
restored. Migration attempts do not reset the rotation, so a blocked carrier
is not retried on every failure.

## 8. Keepalive, timeout, reconnect

- The client sends `keepalive` frames containing an 8-byte monotonic cookie;
  the server echoes it verbatim. The client derives RTT from the echoed cookie.
- A session with no authenticated traffic for `session_timeout` is closed on
  the server. On the client, a connected path with no authenticated frames
  for `dead_after = min(session_timeout, max(500 ms, 3 × keepalive))` is
  treated as dead: the client tries transport migration (waits at most 3 s)
  and then falls back to a full reconnect. A reconnecting client requests its
  previous address, which the server hands to the new session for the same
  static key.
- `decoy` frames are authenticated and discarded; they keep the flow alive and
  obscure timing without affecting protocol state.

## 9. Security claims

The protocol claims, against a network adversary (passive eavesdropper, active
injection/replay, spoofed endpoints):

- **C1 Confidentiality** of all session traffic, including frame metadata
  (type, sequence, payload lengths), under the AEAD keys.
- **C2 Integrity** of all session traffic: any modification is rejected.
- **C3 Mutual authentication**: the client authenticates the server (pinned
  static key); the server can authenticate clients (`peers`).
- **C4 Replay protection** (IV2) with tolerance of reordering.
- **C5 Forward secrecy** across sessions and rekeys (fresh ephemerals, IV4).
- **C6 Handshake unlinkability of traffic content**: handshake messages are
  random-looking Noise messages; session frames are AEAD ciphertext with fresh
  random nonces. There is no version or type in plaintext.

The protocol does **not** claim:

- **Undetectability against an active analyser.** Obfuscation (padding
  profiles, cover traffic, browser TLS fingerprint) raises the cost of passive
  classification but is not a cryptographic property. Any fixed protocol can
  be fingerprinted by a determined active adversary.
- **Availability** beyond bounded effort: the handshake cookie (a 32-byte
  token bound to the client address and an hour window, appended to message 1
  which grows it from 52 to 84 bytes) raises the cost of spoofed-source
  floods. The first UDP datagram is checked statelessly: without a matching
  migration frame or a valid cookie the server answers with a 48-byte
  challenge (smaller than the 52-byte request) and keeps no endpoint, pending
  slot or session. Only a cookie-valid handshake1 or an authenticated
  migration frame allocates pending state (default
  `max_pending_handshakes` 2048, at most 64 per source address), which never
  consumes a `MaxSessions` slot or tunnel address and is reclaimed on
  timeout. Stream transports (TLS/raw TCP) still allocate a pending slot per
  connection and apply the cookie after 20 handshakes per 10 seconds; a
  flood can exhaust that bounded pending pool for the handshake timeout. The
  migration probe costs one AEAD trial per active session for an unknown
  first datagram, which is CPU rather than state allocation.
- **Key-at-rest protection** unless `keygen -encrypt` is used (scrypt +
  ChaCha20-Poly1305).

## 10. Points for review

- AEAD associated data is empty; verify the intended semantics (metadata
  authenticated, nothing binds the frame to a specific session beyond the key
  and tag).
- The 32-bit wire sequence with forced rekey (IV1): confirm the rekey guard is
  reachable in all configurations and the window reset on rekey is sound.
- Reconnect address handover (`adopt`): verify an attacker cannot claim
  another client's address without its static key.
- Rekey state machine: verify a failed/aborted rekey leaves both sides using
  the same keys.
- The `web` padding distribution and decoy scheduler: confirm they do not
  leak information through padding or timing in a way that contradicts C1/C6.
- Key-epoch overlap (IV5) and rekey confirmation: verify the grace window,
  retransmission idempotence and that no frame can authenticate under a
  wrong epoch or advance the replay window twice.
- `data-batch` validation: rejected on truncated entries, trailing bytes,
  zero-length packets and entry counts above 64; every contained packet is
  subject to the same source-address and MTU checks as `data`.
- Stateless UDP cookie gate: verify a spoofed-source flood of 52-byte
  handshake1 datagrams allocates no endpoints, pending slots or sessions and
  only writes 48-byte challenges; verify a valid cookie is bound to the source
  IP and window, a replayed `migrate` frame is still rejected by the target's
  replay window, and the per-session migration probe cost under flood is
  acceptable.
- Transport migration (IV6): verify a replayed `migrate` frame cannot move a
  session, that a failed ack leaves the old carrier usable, and that the
  session key/replay state is identical before and after the carrier swap.
  A captured in-flight `migrate` frame can race the real one to the server and
  redirect the path (an outage equivalent to dropping the path; the client
  reconnects); assess whether path confirmation should be strengthened.
