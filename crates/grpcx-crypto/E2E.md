# `grpcx_crypto::e2e` — message flow

An end-to-end channel between an **initiator** (a device) and a
**responder** (the endpoint that holds a long-lived identity key)
through a relay that sees every byte. This note states exactly what
each message carries and what every signature and MAC covers, so the
design can be reviewed without reading the code.

## Keys

| Who | Key | Use |
|---|---|---|
| Responder | Ed25519 identity key `IK_R` | signs the transcript in message 2 |
| Initiator | ECDSA P-256 device key `DK` (may stay inside a hardware store) | signs the challenge in message 3, directly or inside a WebAuthn assertion |
| Both | X25519 ephemeral keys `e_I`, `e_R`, one per handshake | the only Diffie-Hellman input |
| Both, pairing only | 32-byte pairing key `PK` from an out-of-band pairing code | the handshake secret's HKDF salt; `Expand(PK, "pair mac", "")` MACs the transcript |
| Both | 32-byte launch key `LK` from a full or pairing handshake | MACs the transcript of a resume handshake |

The initiator knows `IK_R`'s public key in advance (from the pairing
code, then recorded). The responder knows `DK`'s public key from its
device table, or learns it during pairing.

## Notation

- `H(x)` is SHA-256. `||` is concatenation. Integers are big endian.
- `L(label, ctx) = "grpcx-e2e/1 " || label || 0x00 || ctx` — every
  derivation info, MAC input and signature input starts this way, so
  no value made for one purpose is valid for another.
- `Expand(K, label, ctx)` = HKDF-Expand-SHA256(PRK `K`, info
  `L(label, ctx)`), 32 bytes unless stated.
- `MAC(K, label, h)` = HMAC-SHA256(`K`, `L(label, h)`).
- `Seal(K, aad, p)` = ChaCha20-Poly1305 with key `K`, an all-zero
  nonce and associated data `aad`. Each handshake key seals exactly
  one message.

## Message 1, initiator → responder, 70 bytes, in the clear

```
0x01 | min u16 | cur u16 | pairing u8 (0 or 1) | e_I pub (32) | nonce_I (32)
```

`[min, cur]` is the initiator's version range. `pairing = 1` asks to
pair and makes the responder mix `PK` into the handshake secret; the
responder refuses it when it has no open pairing offer (none, or one a
device has already paired with).

## Message 2, responder → initiator, 215 bytes

Header, in the clear (71 bytes):

```
0x02 | chosen u16 | min_R u16 | cur_R u16 | e_R pub (32) | nonce_R (32)
```

`chosen` is the highest version both ranges contain. The initiator
recomputes it from its own range and `[min_R, cur_R]` and refuses any
other value (downgrade).

Key schedule (both sides):

```
dh        = X25519(e_I, e_R)                 refused when all zero
HS        = HKDF-Expand(HKDF-Extract(salt = PK or 32 zero bytes, ikm = dh),
                        L("handshake", ""))
th_hello  = H(msg1 || header2)
k_r2i     = Expand(HS, "hs r2i", th_hello)
k_i2r     = Expand(HS, "hs i2r", th_hello)
fin_R     = Expand(HS, "finished r", th_hello)
fin_I     = Expand(HS, "finished i", th_hello)
```

Body, sealed: `Seal(k_r2i, aad = header2, body2)`, where `body2` is
128 bytes:

```
IK_R pub (32) | sig_R (64) | finished_R (32)
sig_R      = Ed25519(IK_R, L("responder signature", H(msg1 || header2 || IK_R pub)))
finished_R = MAC(fin_R, "finished", H(msg1 || header2 || IK_R pub || sig_R))
```

The initiator checks, in order: `chosen`, the AEAD tag, that `IK_R
pub` is the identity it expects, `sig_R`, `finished_R`. The identity
is never visible to the relay.

Let `T = msg1 || header2 || body2` (plaintext body).

## Message 3, initiator → responder

```
0x03 | Seal(k_i2r, aad = 0x03, body3)        whole message at most 4096 bytes
```

`body3` starts with a kind byte. `prefix` below is the bytes of
`body3` from the kind byte up to (not including) the proof or the
resume MAC.

| kind | body3 |
|---|---|
| 0 full | `0x00 \| id_len u8 (1..64) \| device id \| proof \| finished_I` |
| 2 pair | `0x02 \| id_len u8 \| device id \| DK pub (65, uncompressed) \| proof \| pair_mac \| finished_I` |
| 1 resume | `0x01 \| resume_id (16) \| resume_mac \| finished_I` |

```
challenge  = H(L("initiator proof", H(T || prefix)))
proof      = 0x00 | r||s (64)                  ECDSA-P256-SHA256 over challenge (WebCrypto form)
           | 0x01 | len u8 (1..72) | DER       same signature, DER (Secure Enclave, Keystore)
           | 0x02 | len u16 | authenticatorData (<= 1024)
                  | len u16 | clientDataJSON (<= 2048)
                  | len u8 | DER signature     WebAuthn assertion whose challenge is `challenge`
K_pair     = Expand(PK, "pair mac", "")
pair_mac   = MAC(K_pair, "pair", H(T || body3 up to the end of proof))
resume_mac = MAC(LK, "resume", H(T || prefix))
finished_I = MAC(fin_I, "finished", H(T || body3 without finished_I))
```

The device signs `challenge`, which commits to message 1, message 2
(including the responder's identity and signature) and the device's
own id (and, when pairing, its public key). The device key is only
needed here, so a hardware store that asks for biometrics asks once
per full or pairing handshake; `ProofRequest::challenge()` hands the
32 bytes out and `finish` / `finish_with` take the proof back.

The responder checks, in order: the AEAD tag; `finished_I`; that the
kind fits the handshake (pair if and only if message 1 asked to pair);
then

- full: the device id is in the device table; the proof form matches
  the recorded one (signature or WebAuthn); the signature verifies with
  the recorded key, or the WebAuthn assertion passes every check below;
- pair: the pairing offer is still open; `pair_mac` with `K_pair`;
  the device id is not in the device table (a pairing never replaces a
  recorded device); the proof verifies with the `DK pub` carried in
  the message (proof of possession); then the offer closes, atomically,
  so of two pairing handshakes in flight with one key only the first
  to get here succeeds. A failed attempt leaves the offer open;
- resume: `resume_id` names a live launch; `resume_mac` with its `LK`.

The responder must not send application data before these pass.
Each failed check has its own error for the operator's log, but the
peer must get one generic refusal (or a closed connection): someone
who knows `IK_R` could otherwise tell an unknown device id
(`UnknownDevice`) from a known one with a bad proof (`BadSignature`,
`Mode`) and list the device ids.

### WebAuthn checks (WebAuthn Level 3 §7.2)

The checks are made by the `webauthn-l3` crate.
`clientDataJSON` is a strict JSON object without duplicate members;
`type == "webauthn.get"`; `challenge` equals base64url-without-padding
of `challenge`; `origin` is one of the configured origins;
`crossOrigin` is absent or false; `topOrigin` is absent;
`authenticatorData` is at least 37 bytes, its `rpIdHash` is
`H(rp id)`, the AT flag is clear, the ED flag is set exactly when
bytes follow the 37 fixed ones (so with ED clear it is exactly 37
bytes) and those bytes are one CBOR map, UP and UV are set, BS is set
only together with BE; when the stored
or the new signature counter is non-zero, the new one is greater; the
DER signature verifies over `authenticatorData || H(clientDataJSON)`
with the credential key. The new counter is returned for the caller
to store.

## Session keys

```
th_final  = H(T || body3)
M         = Expand(HS, "master", th_final)
k_i2r_app = Expand(M, "traffic i2r", "")
k_r2i_app = Expand(M, "traffic r2i", "")
exporter  = Expand(M, "exporter", "")
LK        = Expand(M, "launch", "")             full and pairing only
resume_id = first 16 bytes of Expand(M, "resume id", "")
```

A resume keeps the launch's `LK` and `resume_id`; its traffic keys
still come from the new `dh`. `Session::export(label, ctx, out)`
expands `exporter` with `L(label, H(ctx))`;
`Session::confirmation_code()` is the first 8 exported bytes for label
`"confirmation code"`, big endian, mod 10^6, for a person to compare on
both screens while pairing.

## Records

Per direction and per stream id `s` (u32):

```
K_0       = Expand(k_dir_app, "stream", s)
K_{g+1}   = Expand(K_g, "rekey", "")           K_g zeroed once K_{g+1} is installed
K_end     = Expand(k_dir_app, "stream end", s) kept for the stream's life
record    = counter u64 | ciphertext | tag (16)
nonce     = s u32 | counter u64
aad       = counter u64 | prev u64
prev      = counter of the previous record on this stream and
            direction, u64::MAX (2^64 - 1) for the first
generation of a counter = counter >> 24
```

- Stream ids of one direction only increase, as in HTTP/2 and QUIC.
  The sender gets each sealer once, for an id above every id it was
  already handed one for (`Session::next_sealer` takes the next id;
  `Session::sealer` takes an id the transport chose and refuses any
  other with `StreamInUse`). A second sealer for a stream would start
  from `K_0` and counter 0 again and reuse nonces.
- Streams of concurrent calls can arrive out of order (over QUIC,
  stream N+1's first record may come before stream N's), so the
  receiver does as QUIC does: it keeps the highest id it opened and a
  window of `OPENER_WINDOW` (1024) ids ending at it, with one bit per
  id. An id above the highest, or in the window and not opened before,
  gets an opener; an id opened before, or below the window's low edge,
  is refused (`StreamInUse`). Once the window slides past an id, that
  id never becomes usable again, opened or not. A second opener would
  accept the stream's records again, so a relay could replay a whole
  stream. The session's memory does not grow with the number of
  streams. An id is taken when its opener is made, before any record
  on it is authenticated, so a relay that forges a frame with a large
  stream id can slide the window past streams still being set up; that
  only stops those streams, which a relay can do anyway by dropping
  their packets.
- The ids of a direction run out after id `2^32 - 1` (`u32::MAX`):
  `next_sealer` then fails with `Exhausted`, and only a new handshake
  (or a resume, which derives fresh traffic keys) gives the direction
  fresh ids.
- The sender's counter starts at 0 and only increases. After 2^24
  records under one key, or one hour after the key sealed its first
  record, it moves to the first counter of the next generation and
  derives the next key. The receiver learns of every key change from
  the counter alone. A sender whose key has sealed records retires it
  at the hour even without sending (`rekey_if_due`, at
  `rekey_deadline`); a key that has sealed nothing is never retired,
  so the sender is at most one generation ahead of its last record.
- The receiver builds `prev` from its own last accepted counter, not
  from the record, so every record authenticates the one before it: a
  relay that drops a record in the middle, or the last records before
  a generation jump, makes the next record fail authentication.
- The receiver accepts a record only if its counter is greater than
  the last accepted one and its generation is the current one or the
  next; a next-generation key is installed only after a record under
  it authenticates. A receiver retires its key `1 h + 10 min` after
  the key opened its first record (`rekey_if_due`): the sender started
  that key no later, so it has moved on; a record sealed under the old
  key that arrives more than 10 minutes late is then refused.
- A refused record changes no state, but it ends the stream: records
  are never retransmitted, so the sender has spent that counter (and
  possibly moved to the next key).
- **End of stream.** The record layer cannot tell a stream the relay
  cut short from one that ended, unless the sender says so: the
  end-of-stream record has counter `u64::MAX` (never used for data),
  no payload, and is sealed under `K_end` with `aad = u64::MAX | prev`,
  so it opens in any generation and proves the last data record's
  counter. After it the sealer and the opener refuse everything
  (`Ended`). A caller treats a transport that closes before
  `RecordOpener::is_ended` as an abnormal end.
- Framing records on the transport is the caller's job.
- **Clocks and sleep.** The hour and the 10-minute grace are measured
  on `std::time::Instant`, which does not advance while the machine
  sleeps on macOS and iOS (`CLOCK_UPTIME_RAW`) or Linux
  (`CLOCK_MONOTONIC`). Two effects follow. A sender that slept keeps
  sealing under a key older than an hour of real time; a receiver that
  stayed awake has retired that key, refuses the records (`Replay`),
  and the stream ends. A receiver that slept keeps an old key past the
  10-minute grace by the length of its sleep. Neither std nor ring has
  a monotonic clock that counts sleep (`SystemTime` counts it but jumps
  when the wall clock is set), so the crate does not use one. Callers
  must be ready to rebuild a stream on a new stream id whenever a
  record is refused, which they need anyway after any refused record.
  A caller that has a clock counting sleep (`mach_continuous_time`,
  `CLOCK_BOOTTIME`) can pass `Instant::now()` plus the total time slept
  to the `*_at` and `rekey_if_due` calls instead.

## What the relay learns

Message 1 in full (including whether this is a pairing handshake and
the version range), message 2's header, the lengths of message 3 and
of every record, record counters (and therefore key generations), and
timing. It learns neither identity, nor the device id, nor the
resume id.

## Known limits

- The responder signs with an in-memory Ed25519 seed; the initiator's
  key can live in hardware.
- Secrets this module holds are zeroed on drop. Copies inside the
  AEAD and HMAC implementations are not under its control.
- A `PairingOffer` pairs one device per responder process. A caller
  that runs several responders over one pairing key, or whose device
  table can change between the responder's lookup and recording the
  new device, must close the offer and refuse an existing device id
  itself.
- `K_end` is not rotated, so the end-of-stream record carries no
  payload.
