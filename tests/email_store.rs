use i2pr_bote::email_store::{
    AdmitOutcome, AuthorizedEmailStore, DeleteOutcome, MAX_CIPHERTEXT_BYTES, MAX_ENTRIES,
    MAX_LIFETIME_MS, StoreError, TrustedEmailExpectation,
};
use i2pr_bote::wire::{
    DataRecord, DeletionToken, EmailDeleteRequest, EncryptedEmail, MAX_DATAGRAM,
};
use sha2::{Digest, Sha256};

fn bytes(hex: &str) -> [u8; 32] {
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

const BODY: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
fn golden() -> TrustedEmailExpectation {
    // Independently generated with Python hashlib.sha256(BE16(32) || BODY)
    // and hashlib.sha256(BODY), not the production verification path.
    TrustedEmailExpectation {
        key: bytes("b20fa6309e7cd4510678b14a6767af52e98a025cab0eb69d17c5b7d1dbf554b1"),
        deletion_hash: bytes("630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd"),
        algorithm: 2,
    }
}
fn sample<'a>(e: TrustedEmailExpectation, ciphertext: &'a [u8]) -> EncryptedEmail<'a> {
    EncryptedEmail {
        key: e.key,
        stored_seconds: -17,
        deletion_hash: e.deletion_hash,
        algorithm: e.algorithm,
        ciphertext,
    }
}
fn request(key: [u8; 32], token: [u8; 32]) -> EmailDeleteRequest {
    EmailDeleteRequest {
        id: [0xa1; 32],
        key,
        token: DeletionToken::from_bytes(token),
    }
}

#[test]
fn independent_vectors_through_real_v4_codecs_and_authorized_transition() {
    let mut store = AuthorizedEmailStore::new(100, 200).unwrap();
    let e = golden();
    let encoded = DataRecord::EncryptedEmail(sample(e, &BODY))
        .encode()
        .unwrap();
    let DataRecord::EncryptedEmail(decoded) = DataRecord::decode(&encoded).unwrap() else {
        panic!("wrong record kind");
    };
    assert_eq!(store.admit(e, &decoded, 1), Ok(AdmitOutcome::Inserted));
    assert_eq!(store.get(&e.key, 2), Ok(decoded));
    let req = EmailDeleteRequest::decode(&request(e.key, BODY).encode()).unwrap();
    assert_eq!(store.delete(&req, 3), Ok(DeleteOutcome::Deleted));
    assert_eq!(store.get(&e.key, 3), Err(StoreError::Tombstoned));
    assert_eq!(store.ciphertext_bytes(), 0);
    assert_eq!(store.entry_count(), 1);
    assert_eq!(
        store.admit(e, &sample(e, &BODY), 4),
        Err(StoreError::Tombstoned)
    );
    assert_eq!(store.delete(&req, 4), Ok(DeleteOutcome::AlreadyDeleted));
    assert_eq!(
        store.delete(&request(e.key, [0; 32]), 4),
        Err(StoreError::InvalidToken)
    );
}

#[test]
fn unrelated_key_wrong_token_and_untrusted_metadata_never_delete() {
    let mut store = AuthorizedEmailStore::new(100, 100).unwrap();
    let e = golden();
    let good = sample(e, &BODY);
    let mut altered = good.clone();
    altered.deletion_hash = [0; 32];
    assert_eq!(
        store.admit(e, &altered, 1),
        Err(StoreError::UntrustedMetadata)
    );
    assert_eq!(store.entry_count(), 0);
    altered = good.clone();
    altered.algorithm ^= 1;
    assert_eq!(
        store.admit(e, &altered, 1),
        Err(StoreError::UntrustedMetadata)
    );
    altered = good.clone();
    altered.ciphertext = &[0; 32];
    assert_eq!(
        store.admit(e, &altered, 1),
        Err(StoreError::ContentKeyMismatch)
    );
    assert_eq!(store.admit(e, &good, 1), Ok(AdmitOutcome::Inserted));
    let mut changed_expectation = e;
    changed_expectation.deletion_hash = [0; 32];
    assert_eq!(
        store.admit(changed_expectation, &sample(changed_expectation, &BODY), 2),
        Err(StoreError::Conflict)
    );
    changed_expectation = e;
    changed_expectation.algorithm ^= 1;
    assert_eq!(
        store.admit(changed_expectation, &sample(changed_expectation, &BODY), 2),
        Err(StoreError::Conflict)
    );
    let mut shifted = good.clone();
    shifted.stored_seconds += 1;
    assert_eq!(store.admit(e, &shifted, 2), Err(StoreError::Conflict));
    assert_eq!(
        store.delete(&request([0; 32], BODY), 2),
        Err(StoreError::Missing)
    );
    for i in [0, 31] {
        let mut bad = BODY;
        bad[i] ^= 1;
        assert_eq!(
            store.delete(&request(e.key, bad), 2),
            Err(StoreError::InvalidToken)
        );
    }
    assert_eq!(store.get(&e.key, 2), Ok(good));
    assert_eq!(store.entry_count(), 1);
    assert_eq!(store.ciphertext_bytes(), 32);
}

#[test]
fn local_expiry_is_exclusive_and_replay_does_not_extend_it() {
    let e = golden();
    let mut store = AuthorizedEmailStore::new(10, 20).unwrap();
    assert_eq!(
        store.admit(e, &sample(e, &BODY), 0),
        Ok(AdmitOutcome::Inserted)
    );
    assert_eq!(
        store.admit(e, &sample(e, &BODY), 9),
        Ok(AdmitOutcome::AlreadyPresent)
    );
    assert_eq!(
        store.delete(&request(e.key, BODY), 10),
        Err(StoreError::Expired)
    );
    assert_eq!(store.get(&e.key, 9), Err(StoreError::ClockRegression));
    assert_eq!(store.expire(10), Ok(1));
    assert_eq!(
        store.delete(&request(e.key, BODY), 10),
        Err(StoreError::Missing)
    );
    assert_eq!(
        store.admit(e, &sample(e, &BODY), 10),
        Ok(AdmitOutcome::Inserted)
    );
    assert_eq!(
        store.delete(&request(e.key, BODY), 11),
        Ok(DeleteOutcome::Deleted)
    );
    assert_eq!(
        store.delete(&request(e.key, BODY), 30),
        Ok(DeleteOutcome::AlreadyDeleted)
    );
    assert_eq!(
        store.delete(&request(e.key, BODY), 31),
        Err(StoreError::Expired)
    );
    assert_eq!(store.expire(31), Ok(1));
    assert_eq!(store.entry_count(), 0);
}

fn generated(ciphertext: &[u8]) -> TrustedEmailExpectation {
    // Only quota fixtures; golden verification uses independent constants above.
    let mut input = (ciphertext.len() as u16).to_be_bytes().to_vec();
    input.extend_from_slice(ciphertext);
    TrustedEmailExpectation {
        key: Sha256::digest(input).into(),
        ..golden()
    }
}

#[test]
fn full_table_never_evicts_tombstones_or_live_records() {
    let mut store = AuthorizedEmailStore::new(100, 100).unwrap();
    for i in 0..MAX_ENTRIES {
        let body = [i as u8; 32];
        let e = generated(&body);
        assert_eq!(
            store.admit(e, &sample(e, &body), 2),
            Ok(AdmitOutcome::Inserted)
        );
        assert_eq!(
            store.delete(&request(e.key, BODY), 2),
            Ok(DeleteOutcome::Deleted)
        );
    }
    let body = [0xff; 32];
    let e = generated(&body);
    assert_eq!(
        store.admit(e, &sample(e, &body), 2),
        Err(StoreError::Capacity)
    );
    assert_eq!(store.entry_count(), MAX_ENTRIES);
    assert_eq!(store.ciphertext_bytes(), 0);
    let first = generated(&[0; 32]);
    assert_eq!(
        store.delete(&request(first.key, BODY), 2),
        Ok(DeleteOutcome::AlreadyDeleted)
    );
    assert_eq!(store.expire(102), Ok(MAX_ENTRIES));
    assert_eq!(
        store.admit(e, &sample(e, &body), 102),
        Ok(AdmitOutcome::Inserted)
    );
}

#[test]
fn exact_byte_cap_and_delete_releases_only_ciphertext() {
    let mut store = AuthorizedEmailStore::new(100, 100).unwrap();
    let maximum = MAX_DATAGRAM - 73;
    let mut remaining = MAX_CIPHERTEXT_BYTES;
    let mut i = 0u8;
    while remaining != 0 {
        let n = remaining.min(maximum);
        let body = vec![i; n];
        let e = generated(&body);
        assert_eq!(
            store.admit(e, &sample(e, &body), 1),
            Ok(AdmitOutcome::Inserted)
        );
        remaining -= n;
        i += 1;
    }
    let e = generated(&BODY);
    assert_eq!(store.ciphertext_bytes(), MAX_CIPHERTEXT_BYTES);
    assert_eq!(
        store.admit(e, &sample(e, &BODY), 1),
        Err(StoreError::Capacity)
    );
    let first = generated(&vec![0; maximum]);
    let count = store.entry_count();
    assert_eq!(
        store.delete(&request(first.key, BODY), 2),
        Ok(DeleteOutcome::Deleted)
    );
    assert_eq!(store.ciphertext_bytes(), MAX_CIPHERTEXT_BYTES - maximum);
    assert_eq!(store.entry_count(), count);
    assert_eq!(
        store.admit(e, &sample(e, &BODY), 2),
        Ok(AdmitOutcome::Inserted)
    );
}

#[test]
fn invalid_limits_lengths_and_deadline_overflow_fail_closed() {
    assert!(matches!(
        AuthorizedEmailStore::new(0, 1),
        Err(StoreError::InvalidLifetime)
    ));
    assert!(matches!(
        AuthorizedEmailStore::new(1, MAX_LIFETIME_MS + 1),
        Err(StoreError::InvalidLifetime)
    ));
    let e = golden();
    let mut store = AuthorizedEmailStore::new(1, 20).unwrap();
    assert_eq!(
        store.admit(e, &sample(e, &[0; 31]), 1),
        Err(StoreError::InvalidRecord)
    );
    assert_eq!(
        store.admit(e, &sample(e, &vec![0; MAX_DATAGRAM]), 1),
        Err(StoreError::InvalidRecord)
    );
    assert_eq!(
        store.admit(e, &sample(e, &BODY), u64::MAX - 10),
        Ok(AdmitOutcome::Inserted)
    );
    assert_eq!(
        store.delete(&request(e.key, BODY), u64::MAX - 10),
        Err(StoreError::InvalidLifetime)
    );
    assert_eq!(store.get(&e.key, u64::MAX - 10), Ok(sample(e, &BODY)));
    assert_eq!(store.expire(u64::MAX), Ok(1));
    assert_eq!(
        store.admit(e, &sample(e, &BODY), u64::MAX),
        Err(StoreError::InvalidLifetime)
    );
    assert_eq!(store.entry_count(), 0);
}

#[test]
fn valid_token_for_another_existing_record_is_not_authority() {
    let mut store = AuthorizedEmailStore::new(100, 100).unwrap();
    let first = golden();
    let second_body = std::array::from_fn::<_, 32, _>(|i| i as u8 + 32);
    let second = TrustedEmailExpectation {
        key: bytes("43ad5db8479e6b96f7d650fa8adb490c82376badb25fea774c69cc004018473f"),
        deletion_hash: bytes("72dbb7336c76780023f83da4c355f2eeea85733b13d3477697917790c1229084"),
        algorithm: 2,
    };
    assert_eq!(
        store.admit(first, &sample(first, &BODY), 0),
        Ok(AdmitOutcome::Inserted)
    );
    assert_eq!(
        store.admit(second, &sample(second, &second_body), 0),
        Ok(AdmitOutcome::Inserted)
    );
    assert_eq!(
        store.delete(&request(second.key, BODY), 1),
        Err(StoreError::InvalidToken)
    );
    assert_eq!(store.get(&first.key, 1), Ok(sample(first, &BODY)));
    assert_eq!(store.get(&second.key, 1), Ok(sample(second, &second_body)));
    assert_eq!(
        store.delete(&request(first.key, BODY), 2),
        Ok(DeleteOutcome::Deleted)
    );
    assert_eq!(store.get(&second.key, 2), Ok(sample(second, &second_body)));
    assert_eq!(
        store.delete(&request(second.key, second_body), 2),
        Ok(DeleteOutcome::Deleted)
    );
}
