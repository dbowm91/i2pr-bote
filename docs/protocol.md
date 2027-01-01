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
implementations and cross-implementation vectors. No cryptographic algorithm
is implemented by this crate at present.
