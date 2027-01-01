use i2pr_bote::wire::{MAX_DATAGRAM, RecordKind, Request, WireError};

fn find_fixture() -> Vec<u8> {
    let mut bytes = vec![0x6d, 0x30, 0x52, 0xe9, 0x46, 0x04];
    bytes.extend(0_u8..32);
    bytes.extend(32_u8..64);
    bytes
}

fn retrieve_fixture(record: u8) -> Vec<u8> {
    let mut bytes = find_fixture();
    bytes[4] = 0x51;
    bytes.insert(38, record);
    bytes
}

#[test]
fn fixed_wire_vectors() {
    let id = std::array::from_fn(|i| i as u8);
    let key = std::array::from_fn(|i| 32 + i as u8);
    let find = Request::FindClosePeers { id, key };
    assert_eq!(find.encode(), find_fixture());
    assert_eq!(Request::decode(&find_fixture()), Ok(find));
    for (record, kind) in [
        (0x45, RecordKind::EncryptedEmail),
        (0x49, RecordKind::Index),
    ] {
        let request = Request::Retrieve { id, kind, key };
        assert_eq!(request.encode(), retrieve_fixture(record));
        assert_eq!(Request::decode(&retrieve_fixture(record)), Ok(request));
    }
}

#[test]
fn all_truncations_and_trailing_bytes_rejected() {
    for packet in [find_fixture(), retrieve_fixture(0x45)] {
        for len in 0..packet.len() {
            assert_eq!(
                Request::decode(&packet[..len]),
                Err(WireError::InvalidLength)
            );
        }
        let mut trailing = packet;
        trailing.push(0);
        assert_eq!(Request::decode(&trailing), Err(WireError::InvalidLength));
    }
}

#[test]
fn rejects_other_formats_without_downgrade() {
    let mut bytes = find_fixture();
    bytes[0] ^= 1;
    assert_eq!(Request::decode(&bytes), Err(WireError::InvalidMagic));
    bytes = find_fixture();
    bytes[5] = 5;
    assert_eq!(Request::decode(&bytes), Err(WireError::UnsupportedVersion));
    bytes = find_fixture();
    bytes[4] = b'S';
    assert_eq!(Request::decode(&bytes), Err(WireError::UnsupportedType));
    assert_eq!(
        Request::decode(&retrieve_fixture(b'U')),
        Err(WireError::UnsupportedRecord)
    );
    assert_eq!(
        Request::decode(&vec![0; MAX_DATAGRAM + 1]),
        Err(WireError::Oversized)
    );
}
