# Protocol scope

The initial scope is a strict subset of the legacy v4 communication packet
format: the four-byte magic, one-byte type, one-byte version, 32-byte request
ID, and fixed-size lookup key. Retrieve includes a one-byte record type.
Only encrypted-email and index retrieval are supported. The 10 KiB datagram
ceiling follows the legacy Java profile.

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
