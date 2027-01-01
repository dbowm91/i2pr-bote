# Protocol scope

The supported scope is a strict subset of the legacy v4 communication packet
format: the four-byte magic, one-byte type, one-byte version, 32-byte request
ID, and fixed-size lookup key. Retrieve includes a one-byte record type.
Only encrypted-email and index retrieval are supported. Response envelopes
(type N) carry a status byte and a big-endian 16-bit payload length. The
seven Java legacy status codes (0–6) are supported (pboted's additional
status 7 is outside this profile). A non-success status may not
carry a payload in this strict profile; success may carry no record or one
supported data record. Peer-list responses are not supported.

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

The 10 KiB ceiling follows the legacy Java profile; it applies separately
to standalone data records and whole response datagrams (including the
41-byte outer header). Unsupported versions, record types, statuses,
truncated and trailing bytes are rejected without downgrade. Signed time
fields are retained as raw signed seconds, without assigning freshness or
expiry. Request correlation, authenticated sender binding, content hash
verification, cryptographic policy, and storage acceptance are separate
requirements.

Independent implementation references:

- [I2P-Bote legacy source](https://github.com/i2p/i2p.i2p-bote), communication
  packet, FindClosePeersPacket and RetrieveRequest formats.
- [PurpleBote pboted 0.7.12](https://github.com/PurpleBote/pboted/tree/0.7.12),
  communication and record code assignments.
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
