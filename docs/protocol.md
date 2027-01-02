# Protocol scope

The supported scope is a strict subset of the legacy v4 communication packet
format: the four-byte magic, one-byte type, one-byte version, 32-byte request
ID, and fixed-size lookup key. Retrieve includes a one-byte record type.
Only encrypted-email and index retrieval are supported. Response envelopes
(type N) carry a status byte and a big-endian 16-bit payload length. The
seven Java legacy status codes (0–6) are supported (pboted's additional
status 7 is outside this profile). A non-success status may not
carry a payload in this strict profile; success may carry no record or one
supported data record, including peer-list wire records. Peer-list correlation
and acceptance are not supported.

Data records begin with type and version (two bytes):

- Encrypted email (E): claimed key (32 bytes), signed big-endian 32-bit
  seconds, deletion verification hash (32 bytes), opaque algorithm byte,
  big-endian 16-bit ciphertext length and that exact ciphertext. The strict
  profile requires at least 32 ciphertext bytes, matching the pboted minimum
  packet length. It does not interpret the algorithm byte or verify hashes.
- Index (I): destination key (32 bytes), nonnegative big-endian 32-bit count,
  then that many entries, each with email key (32 bytes), deletion hash
  (32 bytes), and signed big-endian 32-bit seconds. The count is bounded
  before allocation, and the encoded length must match exactly. Empty
  indexes and duplicate entries are represented as wire data, not accepted
  into a mailbox or DHT by this codec.
- Peer list (L): unsigned big-endian 16-bit count followed by precisely that
  many 384-byte public-key slots. The count is bounded to 26 by the 10 KiB
  ceiling before allocating; both standalone and nested response lengths
  allow 26 slots. The v4 format omits the destination certificate and does
  not reliably represent newer key types. Slots are therefore opaque bytes,
  not reconstructed or verified transport identities, and empty lists and
  duplicates have no implied peer-acceptance semantics. Type P and version 5
  are outside this strict common profile; extra bytes are rejected.

The 10 KiB ceiling follows the legacy Java profile; it applies separately
to standalone data records and whole response datagrams (including the
41-byte outer header). Unsupported versions, record types, statuses,
truncated and trailing bytes are rejected without downgrade. Signed time
fields are retained as raw signed seconds, without assigning freshness or
expiry. Authenticated sender binding, content hash verification,
cryptographic policy, and storage acceptance are separate requirements.

## Local retrieve correlation

The bounded `correlation::PendingRetrieves` table registers Retrieve
requests with a distinct request ID, expected sender identity, record kind,
claimed record key, and explicit lifetime (1–120,000 milliseconds). The
caller provides a monotonic clock and must obtain the sender identity from
an independently authenticated transport before invoking the table.

A fully decoded response with matching sender and request ID can consume
its registration once: success requires a matching record kind and claimed
key (a peer list is a wrong record kind and does not consume the registration); a non-success status with no payload remains a terminal wire status.
A success without a record is not accepted as a correlated retrieval.
Malformed and unrelated responses do not consume a live registration.
Expiration uses an exclusive deadline, and explicit cancellation or expiry
retires the ID. Clock regression is rejected.

The table caps pending requests at 64 and recent retired IDs at 128; the
caller must generate unique request IDs, including across restarts. Recent
IDs prevent immediate reuse, not permanent replay protection. An expired or
consumed response is not retried by this layer. Peer-list correlation is
not supported. Correlation does not verify record hashes, authorize storage
or deletion, decide freshness, or authenticate a sender itself.

Independent implementation references:

- [I2P-Bote legacy source](https://github.com/i2p/i2p.i2p-bote), communication
  packet, FindClosePeersPacket and RetrieveRequest formats. For the common
  v4 peer-list layout, see [PeerList.java at 0775c4d](https://github.com/i2p/i2p.i2p-bote/blob/0775c4dd499ccc09ab4332e7d5faf7bb3b9e8540/core/src/main/java/i2p/bote/packet/PeerList.java)
  and [Util.createDestination](https://github.com/i2p/i2p.i2p-bote/blob/0775c4dd499ccc09ab4332e7d5faf7bb3b9e8540/core/src/main/java/i2p/bote/Util.java#L243-L251).
- [PurpleBote pboted 0.7.12](https://github.com/PurpleBote/pboted/tree/0.7.12),
  communication and record code assignments; pinned
  [PeerListPacketV4 at 64284ab](https://github.com/PurpleBote/pboted/blob/64284ab76a7d66ef09e24eae967a96e28d92e417/src/Packet.h#L874-L966)
  verifies the same count and slot layout. The v5 packet is deliberately
  not selected by this codec.
- [Bote draft specifications](https://bote.readthedocs.io/en/latest/),
  version-specific formats.

The included vectors are constructed from the wire layout; they are not
captured packets from either implementation. Interoperability is not yet
qualified. The library does not authenticate a sender. Transport authentication
must be supplied by an explicitly authorized I2P datagram boundary.

Bote identities and I2P transport destinations are separate. Postman SMTP/POP3
mail is also a separate protocol: compatibility requires explicit routing, not
an automatic fallback from Bote. Any future gateway must disclose its trust
boundary and cannot promise end-to-end confidentiality for ordinary mail.

Legacy cryptography and newer cryptography require independent, versioned
implementations and cross-implementation vectors. The host-local store
uses maintained RustCrypto SHA-256 and subtle's constant-time digest
comparison; encryption, signatures and identity verification remain
outside this crate's current scope.

## Explicitly authorized local email deletion

The legacy E content key is SHA-256 of the two-byte big-endian ciphertext
length followed by the ciphertext. Its deletion verification hash is
SHA-256 of the exact 32-byte deletion authorization token. Both formulas
are shared by the pinned Java and pboted implementations:

- [Java EncryptedEmailPacket](https://github.com/i2p/i2p.i2p-bote/blob/0775c4dd499ccc09ab4332e7d5faf7bb3b9e8540/core/src/main/java/i2p/bote/packet/dht/EncryptedEmailPacket.java),
  [EmailPacketFolder.process](https://github.com/i2p/i2p.i2p-bote/blob/0775c4dd499ccc09ab4332e7d5faf7bb3b9e8540/core/src/main/java/i2p/bote/folder/EmailPacketFolder.java)
  and [Util.isDeleteAuthorizationValid](https://github.com/i2p/i2p.i2p-bote/blob/0775c4dd499ccc09ab4332e7d5faf7bb3b9e8540/core/src/main/java/i2p/bote/Util.java).
- [pboted 0.7.12 Packet.h](https://github.com/PurpleBote/pboted/blob/64284ab76a7d66ef09e24eae967a96e28d92e417/src/Packet.h)
  (EmailEncryptedPacket.fromBuffer and da_valid) and
  [DHTworker.cpp](https://github.com/PurpleBote/pboted/blob/64284ab76a7d66ef09e24eae967a96e28d92e417/src/DHTworker.cpp)
  (receiveEmailPacketDeleteRequest).

The content key does **not** authenticate the deletion hash, algorithm or
timestamp. Never construct a trusted expectation by echoing values from an
arbitrary received E record, including a correlated Retrieve response.
The host must independently establish the expected key, deletion hash and
algorithm before admitting a record. The store checks these values and
recomputes the content key. It freezes same-key metadata and ciphertext
(including the opaque stored-seconds field), and duplicates do not refresh
the local record deadline. This API does not establish that trust itself.

The already admitted active record is the only deletion authority: type D
supplies a key and token, not a new verifier. A matching token digest
transitions that entry to a tombstone without allocating another entry,
releasing its ciphertext budget. A matching token repeated before the
tombstone's expiry is already deleted; a wrong token, missing key, or
expired entry never deletes anything. A tombstoned content key cannot be
re-admitted until explicit expiry. The store retains only the verifier,
never the raw token; it does not produce, forward or log deletion requests
or assign wire status codes. Java and pboted retain raw authorizations for
their network deletion records; this offline store cannot perform that
propagation or their persistent deletion queries.

Local lifetime is caller configured from 1 ms up to 100 days, with
an exclusive monotonic deadline for records and tombstones independently.
Wire time is not used for expiry. A local clock regression fails closed;
time tracking advances on attempts, but invalid operations do not modify
records, tombstones or byte accounting. Explicit cleanup frees expired
entries; admission never silently expires or evicts another entry.
Records and tombstones share 64 entries and active ciphertext has a
256 KiB aggregate cap, with the strict original per-record wire size cap.
A full table refuses new admission without changing retained records.
Replay protection ends after explicit expiry or process restart: this is
an in-memory host-only store, not a durable mailbox, DHT or transport.
The email store does not delete index entries, perform dialect fallback,
authenticate sessions or encrypt/decrypt data.


## Explicitly authorized local index deletion

`index_store::AuthorizedIndexStore` owns bounded, independent index
entries. Both
[Java IndexPacketFolder.process](https://github.com/i2p/i2p.i2p-bote/blob/0775c4dd499ccc09ab4332e7d5faf7bb3b9e8540/core/src/main/java/i2p/bote/folder/IndexPacketFolder.java)
and [pboted IndexPacket.erase_entry](https://github.com/PurpleBote/pboted/blob/64284ab76a7d66ef09e24eae967a96e28d92e417/src/Packet.h)
and its [DHTworker.cpp](https://github.com/PurpleBote/pboted/blob/64284ab76a7d66ef09e24eae967a96e28d92e417/src/DHTworker.cpp)
select the destination and email key, then compare SHA-256 of the 32-byte
authorization token against the existing entry verifier.

The host must independently establish a trusted destination key, email key
and deletion verifier before admission. An I record or correlated response
does not establish that trust. Admission validates a single matching entry;
siblings are never automatically admitted, duplicate keys are rejected,
and later conflicting metadata cannot replace an admitted entry. Its wire
timestamp is opaque and does not determine local expiry.

A local `IndexEntryDelete` names exactly one destination and email key.
The store checks the token digest against that prior entry, using
constant-time digest comparison, and replaces only that entry with a
tombstone. Another entry, including an email store record with the same
email key, is unaffected. If a trusted caller assigns the same verifier to
different entries, the matching token is valid for each individually;
deletion never cascades. Raw tokens are not retained, forwarded or logged.

Live entries and tombstones share a cap of 16 per destination and 64 total.
Both lifetimes are configured from 1 ms to 100 days using one local monotonic
clock; exact expiry is exclusive, explicit cleanup is required, and neither
duplicate admission nor replay refreshes a deadline. An invalid operation
may advance the clock but cannot change retained entries. No implicit
eviction, raw-token persistence, transport, or wire result mapping is
provided. Local replay protection ends after explicit expiry or restart.
The legacy X dialects remain unsupported and are never inferred or tried
as fallbacks; this is not a claim of network interoperability.
