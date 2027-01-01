use i2pr_bote::wire::{DeletionToken, EmailDeleteRequest, MAX_DATAGRAM, WireError};

fn golden() -> Vec<u8> {
    let mut bytes = vec![0x6d, 0x30, 0x52, 0xe9, 0x44, 0x04];
    bytes.extend(0_u8..32);
    bytes.extend(32_u8..64);
    bytes.extend(192_u8..224);
    bytes
}

#[test]
fn exact_shared_legacy_email_delete_vector() {
    let request = EmailDeleteRequest {
        id: std::array::from_fn(|i| i as u8),
        key: std::array::from_fn(|i| (i + 32) as u8),
        token: DeletionToken::from_bytes(std::array::from_fn(|i| (i + 192) as u8)),
    };
    assert_eq!(golden().len(), 102);
    assert_eq!(EmailDeleteRequest::decode(&golden()), Ok(request));
    assert_eq!(request.encode().as_slice(), golden());
    assert_eq!(request.token.as_bytes()[0], 192);
    assert_eq!(request.token.as_bytes()[31], 223);
}

#[test]
fn every_truncation_and_trailing_byte_refused() {
    let raw = golden();
    for end in 0..raw.len() {
        assert_eq!(
            EmailDeleteRequest::decode(&raw[..end]),
            Err(WireError::InvalidLength)
        );
    }
    let mut extra = raw;
    extra.push(0);
    assert_eq!(
        EmailDeleteRequest::decode(&extra),
        Err(WireError::InvalidLength)
    );
    assert_eq!(
        EmailDeleteRequest::decode(&vec![0; MAX_DATAGRAM + 1]),
        Err(WireError::Oversized)
    );
}

#[test]
fn unsupported_versions_and_types_no_fallback() {
    let mut raw = golden();
    raw[0] ^= 1;
    assert_eq!(
        EmailDeleteRequest::decode(&raw),
        Err(WireError::InvalidMagic)
    );
    raw = golden();
    raw[5] = 5;
    assert_eq!(
        EmailDeleteRequest::decode(&raw),
        Err(WireError::UnsupportedVersion)
    );
    raw = golden();
    raw[4] = b'X';
    assert_eq!(
        EmailDeleteRequest::decode(&raw),
        Err(WireError::UnsupportedType)
    );

    // Both known incompatible index-delete layouts are explicitly excluded.
    for count_field in [vec![1], vec![0, 1]] {
        let mut index = vec![0x6d, 0x30, 0x52, 0xe9, b'X', 4];
        index.extend([1; 32]);
        index.extend([2; 32]);
        index.extend(count_field);
        index.extend([3; 64]);
        assert_eq!(
            EmailDeleteRequest::decode(&index),
            Err(WireError::UnsupportedType)
        );
    }
}

#[test]
fn opaque_tokens_roundtrip_without_debug_disclosure() {
    // All byte values are structural wire data, never a validity verdict.
    for token in [[0; 32], [255; 32]] {
        let request = EmailDeleteRequest {
            id: [1; 32],
            key: [2; 32],
            token: DeletionToken::from_bytes(token),
        };
        assert_eq!(EmailDeleteRequest::decode(&request.encode()), Ok(request));
        assert_eq!(request.token.as_bytes(), &token);
        assert_eq!(format!("{:?}", request.token), "DeletionToken([redacted])");
        assert!(format!("{request:?}").contains("DeletionToken([redacted])"));
    }
}
