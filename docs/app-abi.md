# App ABI

What the device offers an app, at the message level. `tiffin-app` implements it
(`crates/tiffin-app/src/wire.rs`); this is the reference for other client libraries and for
the device side (xous-core: `services/keystore`, `services/usb-bao1x`, `libs/keystore-api`).
ABI version 1. All integers little-endian.

An app is a Xous process. It finds the two services by name through xous-names and sends
each request as a **mutable lend of one 4096-byte page**: the service reads the request from
the page, writes the answer into it and returns it. The client writes a "no answer" marker
first, so a request the service ignores is recognised.

| Service | xous-names name |
| --- | --- |
| Key service | `_Keystore server_` |
| USB router | `_Xous USB device driver_` |
| Keccak (newer firmware) | `_Tiffin Keccak_` |

Who is asking is the sender's PID, which the device maps to the identity it verified when
it started the app (from the developer-signed manifest). No request carries credentials.

## Key service

| Opcode | Call | Needs |
| --- | --- | --- |
| 8192 | who am I | — |
| 8193 | X25519 public key | `keys` |
| 8194 | X25519 agree | `keys` |
| 8197 | seal | `keys` |
| 8198 | unseal | `keys` |
| 8202 | P-256 public key | `keys` |
| 8203 | P-256 sign | `keys` |
| 8204 | random | verified identity |
| 8205 | app data | `storage` |
| 8206 | wallet node | a wallet path in the manifest |

Result word (first 4 bytes of key operations): 0 ok, 1 no verified identity, 2 no permission,
3 bad input, 4 not ready (no master secret), `0xffffffff` no answer (client's initial value).

**Who am I** (8192), 204 bytes:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | status: 0 not an app, 1 verified, 2 no manifest, 3 bad manifest |
| 1 | 1 | app id length (0-64) |
| 4 | 4 | app version |
| 8 | 4 | permissions |
| 12 | 32 | identity |
| 44 | 64 | code hash |
| 108 | 64 | app id |
| 172 | 32 | developer key (ed25519) |

**X25519** (8193 public, 8194 agree), 104 bytes:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | result |
| 4 | 4 | purpose length (1-32) |
| 8 | 32 | purpose, `[a-z0-9._-]` |
| 40 | 32 | input: zero (public) or the peer's public key (agree) |
| 72 | 32 | output: the public key, or the shared secret |

The private key is `HKDF-SHA256(ikm = device master secret, salt = "tiffin.keys.v1\0" || dev_mode,
info = identity || u8(len(kind)) || u8(len(purpose)) || kind || purpose)` with kind `x25519`;
it stays in the key service. Agree refuses low-order peer keys (an all-zero shared secret)
with bad input.

**Seal / unseal** (8197 / 8198), 329 bytes:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | result |
| 4 | 4 | purpose length |
| 8 | 32 | purpose |
| 40 | 4 | data length |
| 44 | ≤ 285 | in: plaintext (seal, ≤ 256) or blob (unseal); out: blob or plaintext |

Blob: version byte 1, 12-byte nonce, ciphertext, 16-byte tag (AES-256-GCM-SIV under the same
derivation with kind `seal`, associated data `"tiffin.seal.v1\0" || u8(len(purpose)) || purpose`).
Unseal answers bad input for any blob that isn't
this identity's and purpose's, or was changed.

**App data** (8205), 448 bytes:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | result: as above, and 5 not found, 6 full, 7 write failed |
| 4 | 1 | op: 1 read, 2 write, 3 delete, 4 list, 5 room |
| 6 | 2 | record id |
| 8 | 2 | data length |
| 16 | ≤ 432 | in: the record (write); out: the record (read), the ids as u16 (list), or the records the app can still add and 432, as u16 (room) |

The key service keeps records in a 64 KiB RRAM region of 512-byte slots, each sealed with
AES-256-GCM-SIV under the derivation above with kind `data` and an empty purpose; the slot
header (owner identity, id, length, sequence number) is the associated data. A write puts the
new version in a free slot and clears the old one only then, so after a power cut a record is
its old or its new version. Details: Tiffin `docs/app-data.md`.

Wallet node page (8206):

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | result: as above |
| 4 | 1 | curve: 1 secp256k1 (BIP32), 2 ed25519 (SLIP-10), 3 NIST P-256 (SLIP-10) |
| 5 | 1 | depth: 0 to 10 |
| 6 | 2 | zero |
| 8 | 40 | the path: 10 indexes u32, with the hardened bit, zero past the depth |
| 48 | 64 | out: the node, private key \|\| chain code |

Every step must be hardened (`BadInput` otherwise). Answered only if the manifest names the
path or one above it on the same curve (`NoPermission` otherwise).

## USB router

| Opcode | Call | Needs |
| --- | --- | --- |
| 1280 | listen: wait for the next frame for this app | `usb-frames` |
| 1281 | reply to a frame | the frame was delivered to this app |

Page (both directions):

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | status |
| 4 | 4 | payload length (≤ 2048) |
| 8 | 4 | sequence number |
| 32 | ≤ 2048 | payload |

Listen: the client sets status 1 (refused); the router answers 0 with a frame, 2 if another
thread of the app is already listening, or leaves 1 (no `usb-frames`). The call blocks until
a frame arrives. Reply (a non-mutable lend): status 0 answers the host with the payload, 1
answers `err app`. A reply for a sequence number the app wasn't given is dropped.

The host addresses an app as `app_id` or `app_id@<identity hex prefix>`. A bare id that two
running apps share is refused (`ambiguous`), so hosts that care pin the identity.

## Keccak

Keccak-f[1600] on many states at once, shared by the chip's hash engine, three BIO cores and the CPU (about 20 µs
each, 16 in chains, against 40 µs for the CPU alone). Any app may use it; firmware without it hasn't the name.

Opcode 0 lends whole pages that start with the states, 25 little-endian 64-bit lanes each. The
message's `valid` is their number (at most 512) and `offset` how many lanes of each result are
wanted (1-25; 25 if none). Each state is permuted in place: the wanted lanes are the result's and
the others undefined. `valid` comes back as it was, or as none if the request was refused.

Opcode 1 (newer firmware) does chains of hashes, each of one Keccak-256 block: a hash's result goes into the
next one's input, and only the last comes back. The lent pages hold little-endian lanes:

| Lanes | What |
| --- | --- |
| 0-24 | the first hash's state |
| 25-31, 32-38, 39-45 | lanes 4 to 10 of the second, third and fourth hash's state; the rest is the first's |
| 46-63 | not used |
| 64 and on | 6 for each chain, its job |

`valid` is the number of chains (at most 1024) and `offset` how many hashes each has (1-4). A job's lanes are
XORed into lanes 4 to 9 of its first hash's state. In a later hash, lanes 4 and 5 get the same, and
lanes 6 and 7 the first two of the result before. Put no secret into lanes 25-45, which the device
keeps longer. The last result's first two lanes replace the job's
first two; everything else stays as it was. `valid` comes back as with opcode 0.

## Manifest and identity

```
identity   = SHA-512("tiffin.id.v1\0" || developer_key || u32(len(app_id)) || app_id)[0..32]
code hash  = SHA-512("tiffin.code.v1\0" || entry || u32(n) || n * (virt, size_and_flags) || data)
signed     = "tiffin.app.v1\0" || format || app_version || permissions || u32(len) || app_id
             || developer_key || code_hash || wallet paths [224]
```

The manifest (464 bytes: format 3, version, permissions, id length, app id[64], developer key,
code hash, signature, wallet paths) is in `crates/tiffin-manifest`. The wallet paths are eight
28-byte slots after the signature (curve as above, depth 2 to 6, two zero bytes, six indexes
u32 without the hardened bit, zero past the depth; unused slots zero, after the used ones),
signed after the code hash. The device computes the code hash of what
it loads and starts the app only if it matches a manifest whose signature verifies.

Permission bits: `keys` 1, `usb-frames` 2, `user-presence` 4, `fido` 8, `storage` 0x10,
`ledger-hid` 0x20; system (firmware only):
`host-console` 0x100, `reset` 0x200, `keystore-admin` 0x400, `io` 0x800.
