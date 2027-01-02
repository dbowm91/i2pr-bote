# I2PR-Bote

An experimental Rust foundation for serverless I2P mail.

The library currently encodes and decodes the legacy v4 Find Close Peers and
Retrieve requests, responses, encrypted-email and index records, and opaque
legacy peer-list records. Decoded
records are untrusted. The bounded local retrieve-correlation table checks
expected sender/ID/record kind/key and consumes a matching response once.
It does not authenticate the sender. A separate host-local email store
verifies the legacy content key and deletion token against a separately
established trusted record expectation; it retains bounded tombstones.
An independent local index store admits and deletes individual entries
with a separately trusted destination, email key and deletion verifier.
The library
does not yet send mail, run a DHT, establish I2P sessions, or provide
encryption.

```rust
use i2pr_bote::wire::Request;

let request = Request::FindClosePeers {
    id: [1; 32],
    key: [2; 32],
};
let bytes = request.encode();
assert_eq!(Request::decode(&bytes), Ok(request));
```

Run local tests with `cargo test`. See [protocol scope](docs/protocol.md) for
the supported wire subset and its limits.
