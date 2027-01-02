# Legacy encrypted-email deletion wire subset

The `wire::EmailDeleteRequest` codec covers only type D under the legacy
v4 communication profile. The exact packet is 102 bytes:

| Field | Size |
| --- | ---: |
| Communication magic | 4 |
| Type D (0x44) | 1 |
| Version 4 | 1 |
| Request ID | 32 |
| Claimed DHT key | 32 |
| Opaque deletion token | 32 |

The format agrees with the factual layouts in the archived
[Java EmailPacketDeleteRequest](https://github.com/i2p/i2p.i2p-bote/blob/0775c4dd499ccc09ab4332e7d5faf7bb3b9e8540/core/src/main/java/i2p/bote/packet/dht/EmailPacketDeleteRequest.java),
[UniqueId](https://github.com/i2p/i2p.i2p-bote/blob/0775c4dd499ccc09ab4332e7d5faf7bb3b9e8540/core/src/main/java/i2p/bote/UniqueId.java),
and [pboted 0.7.12 Packet.h](https://github.com/PurpleBote/pboted/blob/0.7.12/src/Packet.h).
The independent vectors are constructed from these field widths, not stock
router captures. No GPL implementation code is copied.

Decoding requires exactly the specified length, magic, type and version.
The token is an opaque value; its debug formatter omits the bytes, while
the explicitly requested wire representation preserves all 32 bytes.
This is not zeroization, credential storage, token verification, proof of
ownership, a deletion receipt, or authority to modify DHT storage.

## Deferred index deletion

The archived [Java IndexPacketDeleteRequest](https://github.com/i2p/i2p.i2p-bote/blob/0775c4dd499ccc09ab4332e7d5faf7bb3b9e8540/core/src/main/java/i2p/bote/packet/dht/IndexPacketDeleteRequest.java)
uses type X, a 32-byte destination hash and unsigned big-endian 16-bit
count followed by key/token pairs of 64 bytes each. The pinned pboted
0.7.12 type X reads a 32-byte destination key and **one-byte** count,
followed by the same pair widths. The common v4 type/version do not
distinguish these layouts. This codec does not accept either X dialect,
infer a dialect from length, or fall back to one on error.

The [host-local typed store](protocol.md#explicitly-authorized-local-index-deletion)
qualifies single-entry deletion authority independently of this wire dialect.
Network index deletion, deletion-information records, authenticated transport,
wire replay and status handling remain separate qualification steps.
