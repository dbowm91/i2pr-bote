use i2pr_bote::wire::{
    DataRecord, EncryptedEmail, Index, IndexEntry, MAX_DATAGRAM, PeerList, Response,
    ResponseStatus, WireError,
};

fn email_bytes() -> Vec<u8> {
    let mut bytes = vec![0x45, 0x04];
    bytes.extend(0_u8..32);
    bytes.extend([0xff, 0xff, 0xff, 0xfe]);
    bytes.extend(32_u8..64);
    bytes.extend([0x02, 0x00, 0x20]);
    bytes.extend(64_u8..96);
    bytes
}

fn index_bytes() -> Vec<u8> {
    let mut bytes = vec![0x49, 0x04];
    bytes.extend([0x11; 32]);
    bytes.extend([0, 0, 0, 2]);
    bytes.extend([0x22; 32]);
    bytes.extend([0x33; 32]);
    bytes.extend([0x80, 0, 0, 0]);
    bytes.extend([0x44; 32]);
    bytes.extend([0x55; 32]);
    bytes.extend([0x7f, 0xff, 0xff, 0xff]);
    bytes
}

fn response_bytes(status: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x6d, 0x30, 0x52, 0xe9, 0x4e, 0x04];
    bytes.extend(96_u8..128);
    bytes.push(status);
    bytes.extend(u16::try_from(payload.len()).unwrap().to_be_bytes());
    bytes.extend(payload);
    bytes
}

#[test]
fn independent_encrypted_email_and_index_vectors() {
    let raw = email_bytes();
    let ciphertext: Vec<u8> = (64..96).collect();
    let expected = DataRecord::EncryptedEmail(EncryptedEmail {
        key: std::array::from_fn(|i| i as u8),
        stored_seconds: -2,
        deletion_hash: std::array::from_fn(|i| (i + 32) as u8),
        algorithm: 2,
        ciphertext: &ciphertext,
    });
    assert_eq!(DataRecord::decode(&raw), Ok(expected.clone()));
    assert_eq!(expected.encode().unwrap(), raw);

    let expected = DataRecord::Index(Index {
        destination_key: [0x11; 32],
        entries: vec![
            IndexEntry {
                email_key: [0x22; 32],
                deletion_hash: [0x33; 32],
                stored_seconds: i32::MIN,
            },
            IndexEntry {
                email_key: [0x44; 32],
                deletion_hash: [0x55; 32],
                stored_seconds: i32::MAX,
            },
        ],
    });
    assert_eq!(DataRecord::decode(&index_bytes()), Ok(expected.clone()));
    assert_eq!(expected.encode().unwrap(), index_bytes());
}

#[test]
fn nested_response_vectors_and_all_statuses() {
    for payload in [email_bytes(), index_bytes()] {
        let bytes = response_bytes(0, &payload);
        let expected = Response {
            id: std::array::from_fn(|i| (i + 96) as u8),
            status: ResponseStatus::Ok,
            record: Some(DataRecord::decode(&payload).unwrap()),
        };
        assert_eq!(Response::decode(&bytes), Ok(expected.clone()));
        assert_eq!(expected.encode().unwrap(), bytes);
    }
    for (code, status) in [
        ResponseStatus::Ok,
        ResponseStatus::GeneralError,
        ResponseStatus::NoDataFound,
        ResponseStatus::InvalidPacket,
        ResponseStatus::InvalidHashcash,
        ResponseStatus::InsufficientHashcash,
        ResponseStatus::NoDiskSpace,
    ]
    .into_iter()
    .enumerate()
    {
        let bytes = response_bytes(code as u8, &[]);
        let expected = Response {
            id: std::array::from_fn(|i| (i + 96) as u8),
            status,
            record: None,
        };
        assert_eq!(Response::decode(&bytes), Ok(expected.clone()));
        assert_eq!(expected.encode().unwrap(), bytes);
    }
}

#[test]
fn every_truncation_and_trailing_byte_is_rejected() {
    for packet in [email_bytes(), index_bytes()] {
        for len in 0..packet.len() {
            assert_eq!(
                DataRecord::decode(&packet[..len]),
                Err(WireError::InvalidLength)
            );
        }
        let mut trailing = packet.clone();
        trailing.push(0);
        assert_eq!(DataRecord::decode(&trailing), Err(WireError::InvalidLength));
        let response = response_bytes(0, &packet);
        for len in 0..response.len() {
            assert_eq!(
                Response::decode(&response[..len]),
                Err(WireError::InvalidLength)
            );
        }
        let mut trailing = response;
        trailing.push(0);
        assert_eq!(Response::decode(&trailing), Err(WireError::InvalidLength));
    }
}

#[test]
fn malformed_fields_and_nested_formats_are_rejected() {
    let mut bytes = email_bytes();
    bytes[0] = b'P';
    assert_eq!(
        DataRecord::decode(&bytes),
        Err(WireError::UnsupportedRecord)
    );
    bytes = email_bytes();
    bytes[1] = 5;
    assert_eq!(
        Response::decode(&response_bytes(0, &bytes)),
        Err(WireError::UnsupportedVersion)
    );
    bytes = email_bytes();
    bytes[71..73].copy_from_slice(&u16::MAX.to_be_bytes());
    assert_eq!(DataRecord::decode(&bytes), Err(WireError::InvalidLength));
    bytes = index_bytes();
    bytes[34..38].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(DataRecord::decode(&bytes), Err(WireError::Oversized));
    assert_eq!(
        Response::decode(&response_bytes(0, &bytes)),
        Err(WireError::Oversized)
    );
    bytes = response_bytes(255, &[]);
    assert_eq!(Response::decode(&bytes), Err(WireError::UnsupportedStatus));
    assert_eq!(
        Response::decode(&response_bytes(7, &[])),
        Err(WireError::UnsupportedStatus)
    );
    bytes = response_bytes(1, &email_bytes());
    assert_eq!(Response::decode(&bytes), Err(WireError::UnexpectedPayload));
    bytes = response_bytes(0, &[b'L', 4, 0, 1]);
    assert_eq!(Response::decode(&bytes), Err(WireError::InvalidLength));
    bytes = response_bytes(0, &[]);
    bytes[0] ^= 1;
    assert_eq!(Response::decode(&bytes), Err(WireError::InvalidMagic));
    bytes[0] ^= 1;
    bytes[4] = b'Q';
    assert_eq!(Response::decode(&bytes), Err(WireError::UnsupportedType));
    bytes[4] = b'N';
    bytes[5] = 5;
    assert_eq!(Response::decode(&bytes), Err(WireError::UnsupportedVersion));
}

#[test]
fn standalone_and_nested_bounds_are_independent() {
    let ciphertext = vec![0x99; MAX_DATAGRAM - 73];
    let email = EncryptedEmail {
        key: [1; 32],
        stored_seconds: 0,
        deletion_hash: [2; 32],
        algorithm: 255,
        ciphertext: &ciphertext,
    };
    let record = DataRecord::EncryptedEmail(email.clone());
    let raw = record.encode().unwrap();
    assert_eq!(raw.len(), MAX_DATAGRAM);
    assert_eq!(DataRecord::decode(&raw), Ok(record.clone()));
    let response = Response {
        id: [3; 32],
        status: ResponseStatus::Ok,
        record: Some(record),
    };
    assert_eq!(response.encode(), Err(WireError::Oversized));

    let record = DataRecord::EncryptedEmail(EncryptedEmail {
        ciphertext: &ciphertext[..ciphertext.len() - 41],
        ..email.clone()
    });
    let response = Response {
        id: [3; 32],
        status: ResponseStatus::Ok,
        record: Some(record),
    };
    let raw = response.encode().unwrap();
    assert_eq!(raw.len(), MAX_DATAGRAM);
    assert_eq!(Response::decode(&raw), Ok(response));
    let too_long = vec![0; ciphertext.len() + 1];
    assert_eq!(
        DataRecord::EncryptedEmail(EncryptedEmail {
            ciphertext: &too_long,
            ..email.clone()
        })
        .encode(),
        Err(WireError::Oversized)
    );
    assert_eq!(
        DataRecord::EncryptedEmail(EncryptedEmail {
            ciphertext: &[0; 31],
            ..email
        })
        .encode(),
        Err(WireError::InvalidLength)
    );

    let entry = IndexEntry {
        email_key: [4; 32],
        deletion_hash: [5; 32],
        stored_seconds: 0,
    };
    for count in [0, 149, 150] {
        let record = DataRecord::Index(Index {
            destination_key: [9; 32],
            entries: vec![entry.clone(); count],
        });
        let raw = record.encode().unwrap();
        assert_eq!(DataRecord::decode(&raw), Ok(record.clone()));
        let response = Response {
            id: [3; 32],
            status: ResponseStatus::Ok,
            record: Some(record),
        };
        if count == 150 {
            assert_eq!(response.encode(), Err(WireError::Oversized));
        } else {
            let raw = response.encode().unwrap();
            assert_eq!(Response::decode(&raw), Ok(response));
        }
    }
    assert_eq!(
        DataRecord::Index(Index {
            destination_key: [9; 32],
            entries: vec![entry; 151],
        })
        .encode(),
        Err(WireError::Oversized)
    );
    assert_eq!(
        Response::decode(&vec![0; MAX_DATAGRAM + 1]),
        Err(WireError::Oversized)
    );
    assert_eq!(
        DataRecord::decode(&vec![0; MAX_DATAGRAM + 1]),
        Err(WireError::Oversized)
    );
}

#[test]
fn legacy_peer_list_golden_and_strict_lengths() {
    // Independent v4 layout: L, version, uint16 BE count, 384-byte slots.
    let mut bytes = vec![0x4c, 0x04, 0x00, 0x02];
    bytes.extend([0x11; 384]);
    bytes.extend([0x22; 384]);
    let expected = DataRecord::PeerList(PeerList {
        peers: vec![[0x11; 384], [0x22; 384]],
    });
    assert_eq!(DataRecord::decode(&bytes), Ok(expected.clone()));
    assert_eq!(expected.encode().unwrap(), bytes);
    let envelope = response_bytes(0, &bytes);
    assert_eq!(Response::decode(&envelope).unwrap().record, Some(expected));
    assert_eq!(
        Response::decode(&envelope).unwrap().encode().unwrap(),
        envelope
    );
    for end in 0..bytes.len() {
        assert_eq!(
            DataRecord::decode(&bytes[..end]),
            Err(WireError::InvalidLength)
        );
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(DataRecord::decode(&trailing), Err(WireError::InvalidLength));
    let mut newer = bytes.clone();
    newer[1] = 5;
    assert_eq!(
        DataRecord::decode(&newer),
        Err(WireError::UnsupportedVersion)
    );
    let mut other_type = bytes.clone();
    other_type[0] = b'P';
    assert_eq!(
        DataRecord::decode(&other_type),
        Err(WireError::UnsupportedRecord)
    );
    assert_eq!(
        Response::decode(&response_bytes(1, &bytes)),
        Err(WireError::UnexpectedPayload)
    );
    let empty = [b'L', 4, 0, 0];
    assert_eq!(
        DataRecord::decode(&empty),
        Ok(DataRecord::PeerList(PeerList { peers: vec![] }))
    );
}

#[test]
fn legacy_peer_list_bounds_before_allocation() {
    let mut bytes = vec![b'L', 4, 0, 26];
    bytes.extend([0x55; 26 * 384]);
    let list = DataRecord::PeerList(PeerList {
        peers: vec![[0x55; 384]; 26],
    });
    assert_eq!(DataRecord::decode(&bytes), Ok(list.clone()));
    assert_eq!(list.encode().unwrap(), bytes);
    let envelope = response_bytes(0, &bytes);
    assert_eq!(
        Response::decode(&envelope).unwrap().encode().unwrap(),
        envelope
    );
    assert_eq!(
        DataRecord::decode(&[b'L', 4, 0, 27]),
        Err(WireError::Oversized)
    );
    assert_eq!(
        DataRecord::decode(&[b'L', 4, 255, 255]),
        Err(WireError::Oversized)
    );
    assert_eq!(
        DataRecord::PeerList(PeerList {
            peers: vec![[0; 384]; 27]
        })
        .encode(),
        Err(WireError::Oversized)
    );
}
