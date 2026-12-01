# PeerSync Wire Protocol

This document is the single source of truth for the PeerSync message format.
The C++ client, the tests and the relay must all agree with this document.
Any change here must be reflected in a matching protocol version bump.

- Version: 1
- Transport: TCP (direct IPv6, or a byte-relay). All frames are end-to-end
  encrypted between the two peers (see Security section).
- Endianness: every multi-byte integer is **big-endian** (network byte order).

---

## 1 Frame header

Every frame is:

| Offset | Size | Field         |
|--------|------|---------------|
| 0      | 4    | message type  |
| 4      | 4    | payload length|
| 8      | N    | payload       |

- `message type`: a 4-byte unsigned integer, one of the types in section 2.
- `payload length`: 4-byte unsigned integer, the number of payload bytes.
- `payload`: opaque message data, layout defined per message in section 3.

### Maximum sizes

- `MAX_FRAME_SIZE = 4 * 1024 * 1024` (4 MiB). A frame whose payload length
  exceeds this is rejected with `ERROR`.
- `TRANSFER_CHUNK = 64 * 1024` (64 KiB). File payloads are split into chunks of
  at most `TRANSFER_CHUNK` bytes so a large file never needs a huge allocation.
- The whole 8-byte header is read first, then exactly `length` payload bytes.
  `send_all`/`recv_all` helpers loop until the full buffer has moved, because a
  single `send`/`recv` call may handle only part of a message.

---

## 2 Message types

| Value    | Name          | Direction           |
|----------|---------------|---------------------|
| 0x00000001| `HELLO`       | handshake, plaintext |
| 0x00000002| `FILE_LIST`   | encrypted           |
| 0x00000003| `FILE_REQUEST`| encrypted           |
| 0x00000004| `FILE_DATA`   | encrypted           |
| 0x00000005| `DELETE`      | encrypted           |
| 0x00000006| `RENAME`      | encrypted           |
| 0x00000007| `KEEPALIVE`   | encrypted           |
| 0x00000008| `ERROR`       | encrypted           |

The `HELLO` frame is sent once by each endpoint **before** any encrypted
traffic. It is the handshake. Everything after a successful handshake is
wrapped in the encrypted stream (section 4).

---

## 3 Message layouts

All integers big-endian. Lengths that refer to strings/paths are
`u16`. Paths are stored relative to the sync root, always `/` separated,
never start with `/`. Path strings are UTF-8.

### HELLO (plaintext)

Only two endpoints exchange one HELLO each (each side sends its own HELLO when
it opens the connection).

| Field                          | Size    |
|--------------------------------|---------|
| protocol version (u16)         | 2       |
| capabilities (u8)              | 1       |
| timestamp seconds since epoch  | 8       |
| identity public key (Ed25519)  | 32      |
| ephemeral public key (X25519)  | 32      |
| signature over the fields above| 64      |

The signature covers exactly the preceding bytes in order:
`version || capabilities || timestamp || identity_pub || eph_pub`.
A received HELLO is rejected if the signature is invalid, the timestamp is
older than 120 s, or the identity public key is not in the local trusted list.

### FILE_LIST (encrypted, possibly fragmented)

A file list is sent as a sequence of one or more `FILE_LIST` frames. The first
frame carries the total count; later frames may continue the list. The
receiver concatenates entries until `total_count` entries have arrived, then
treats the list as complete. Entry order is not significant.

| Field               | Size |
|---------------------|------|
| total_entry_count   | 4    |
| entry_count in frame| 4    |
| entries (see below) | N    |

File entry:

| Field        | Size                        |
|--------------|-----------------------------|
| is_dir       | 1 (0x01 = directory)        |
| deleted      | 1 (tombstone)               |
| path_len     | 2                           |
| path         | path_len                    |
| size         | 8                           |
| mtime        | 8 (seconds since epoch)     |
| sha256       | 32                          |

Directory entries carry `path` and are sent with `size = 0` and a zeroed hash,
when they are needed for create/delete of folders. Tombstones carry `deleted =
1` so a peer can learn of a deletion that happened before it came online.

### FILE_REQUEST (encrypted)

Sent by a peer that wants a file (or a missing part of a file) that the other
peer holds. Used both for initial sync and for resume.

| Field     | Size |
|-----------|------|
| seq       | 4    |
| path_len  | 2    |
| path      | path_len |
| offset    | 8 (start byte) |
| length    | 8 (0 = whole file from offset) |

The responder reads its local file from `offset`, sends `FILE_DATA` frames
covering the requested bytes, and finally reports completion through a
`FILE_DATA` frame with the `last_chunk` flag set (length 0).

### FILE_DATA (encrypted)

One chunk of a requested file. Exactly one is sent for each `TRANSFER_CHUNK`
byte-range, plus a final zero-length chunk with the `last_chunk` flag.

| Field     | Size |
|-----------|------|
| seq       | 4    |
| path_len  | 2    |
| path      | path_len |
| offset    | 8    |
| chunk_len | 4    |
| last_chunk| 1    |
| data      | chunk_len |

`seq` ties each `FILE_DATA` chunk to the `FILE_REQUEST.seq` that asked for it.

### DELETE (encrypted)

| Field   | Size |
|---------|------|
| path_len| 2    |
| path    | path_len |

### RENAME (encrypted)

| Field        | Size |
|--------------|------|
| from_path_len| 2    |
| from_path    | from_path_len |
| to_path_len  | 2    |
| to_path      | to_path_len |
| sha256       | 32   |
| size         | 8    |
| mtime        | 8    |

The final content arrives through the normal `FILE_LIST`/`FILE_REQUEST`
cycle; `sha256/size/mtime` describe the content so the receiver can create a
matching database entry and know whether it already has the content.

### KEEPALIVE (encrypted)

Empty payload. Sent every 30 s of silence so both sides notice a dead peer
quickly and middleboxes do not drop idle connections.

### ERROR (encrypted)

| Field   | Size |
|---------|------|
| code    | 4    |
| msg_len | 2    |
| message | msg_len |

Codes: `1 = PROTOCOL_ERROR`, `2 = UNSUPPORTED`, `3 = VERIFY_FAILED`,
`4 = MISBEHAVING_PEER`, `5 = BUSY`. An application error (e.g. a mangled
`FILE_LIST`) is reported and the sender immediately closes the connection.

---

## 4 Security

1. Before anything else, both endpoints exchange `HELLO` (plaintext).
   The HELLO carries the identity key, a fresh ephemeral X25519 key and a
   signature proving possession of the identity private key.
2. Each endpoint checks the other's identity key is in its trusted list
   (out of band fingerprint verification), and that the signature is valid.
   Unknown identities are rejected.
3. Both sides perform an X25519 key exchange of their ephemeral keys and
   derive a 32-byte session key via SHA-256. Because ephemeral keys are fresh
   per connection this provides forward secrecy.
4. All subsequent frames are written through
   `crypto_secretstream_xchacha20poly1305` initialised with that session key.
   The stream header is the first thing on the encrypted channel.
   The receiver `pull`s every chunk and verifies its Poly1305 tag; any
   modification, reordering or truncation is detected and rejected.
   The relay and the rendezvous server see only encrypted bytes.

The `ERROR` message (when it can be sent at all) is itself encrypted.

---

## 5 Notes

- Timeouts and limits: `connect` attempts time out after 10 s of direct
  failure before falling back to the relay. Relay pair timeout is 15 s.
- Duplicate connection policy: the peer with the smaller identity fingerprint
  is the initiator and owns the connection it opens; the other peer accepts
  and only keeps an accepted connection if it is the only one (see
  `docs/architecture.md`).