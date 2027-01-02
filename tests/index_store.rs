use i2pr_bote::index_store::{
    AuthorizedIndexStore, IndexAdmitOutcome, IndexDeleteOutcome, IndexEntryDelete, IndexStoreError,
    MAX_PER_DESTINATION, MAX_TOTAL, TrustedIndexExpectation,
};
use i2pr_bote::wire::{DataRecord, DeletionToken, DhtKey, Index, IndexEntry, MAX_DATAGRAM};

const MAX_INDEX_ENTRIES: usize = (MAX_DATAGRAM - 38) / 68;

fn hex32(s: &str) -> DhtKey {
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}
fn token_a() -> [u8; 32] {
    std::array::from_fn(|i| i as u8)
}
fn token_b() -> [u8; 32] {
    std::array::from_fn(|i| i as u8 + 32)
}
// Independent Python hashlib SHA-256 values for sequential token bytes.
fn verifier_a() -> DhtKey {
    hex32("630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd")
}
fn verifier_b() -> DhtKey {
    hex32("72dbb7336c76780023f83da4c355f2eeea85733b13d3477697917790c1229084")
}

fn trusted(destination: u8, email: u8, verifier: DhtKey) -> TrustedIndexExpectation {
    TrustedIndexExpectation {
        destination: [destination; 32],
        email: [email; 32],
        verifier,
    }
}
fn value(t: TrustedIndexExpectation) -> IndexEntry {
    IndexEntry {
        email_key: t.email,
        deletion_hash: t.verifier,
        stored_seconds: -17,
    }
}
fn index(t: TrustedIndexExpectation) -> Index {
    Index {
        destination_key: t.destination,
        entries: vec![value(t)],
    }
}
fn remove(t: TrustedIndexExpectation, token: [u8; 32]) -> IndexEntryDelete {
    IndexEntryDelete {
        destination: t.destination,
        email: t.email,
        token: DeletionToken::from_bytes(token),
    }
}
fn decoded(t: TrustedIndexExpectation, others: &[IndexEntry]) -> Index {
    let mut i = index(t);
    i.entries.extend_from_slice(others);
    let bytes = DataRecord::Index(i).encode().unwrap();
    let DataRecord::Index(i) = DataRecord::decode(&bytes).unwrap() else {
        panic!("wrong type")
    };
    i
}

#[test]
fn independent_i_wire_scoped_token_and_single_entry_removal() {
    let a = trusted(1, 4, verifier_a());
    let b = trusted(1, 5, verifier_b());
    let c = trusted(2, 4, verifier_b());
    // Hand-built strict legacy I vector (no production encoder used).
    let mut raw = vec![b'I', 4];
    raw.extend_from_slice(&[1; 32]);
    raw.extend_from_slice(&[0, 0, 0, 2]);
    raw.extend_from_slice(&[4; 32]);
    raw.extend_from_slice(&verifier_a());
    raw.extend_from_slice(&[0xff, 0xff, 0xff, 0xef]);
    raw.extend_from_slice(&[5; 32]);
    raw.extend_from_slice(&verifier_b());
    raw.extend_from_slice(&[0xff, 0xff, 0xff, 0xef]);
    let DataRecord::Index(i) = DataRecord::decode(&raw).unwrap() else {
        panic!("wrong type")
    };
    assert_eq!(i, decoded(a, &[value(b)]));
    let mut s = AuthorizedIndexStore::new(100, 100).unwrap();
    assert_eq!(s.admit(&i, a, 0), Ok(IndexAdmitOutcome::Inserted));
    // A peer-provided sibling never becomes trusted by association.
    assert_eq!(
        s.get(&b.destination, &b.email, 0),
        Err(IndexStoreError::Missing)
    );
    assert_eq!(s.admit(&i, b, 0), Ok(IndexAdmitOutcome::Inserted));
    assert_eq!(
        s.admit(&decoded(c, &[]), c, 0),
        Ok(IndexAdmitOutcome::Inserted)
    );
    assert_eq!(
        s.delete(&remove(c, token_a()), 1),
        Err(IndexStoreError::InvalidToken)
    );
    assert_eq!(
        s.delete(&remove(b, token_a()), 1),
        Err(IndexStoreError::InvalidToken)
    );
    assert_eq!(
        s.delete(&remove(a, token_a()), 1),
        Ok(IndexDeleteOutcome::Deleted)
    );
    assert_eq!(
        s.get(&a.destination, &a.email, 1),
        Err(IndexStoreError::Tombstoned)
    );
    assert_eq!(s.get(&b.destination, &b.email, 1), Ok(&value(b)));
    assert_eq!(s.get(&c.destination, &c.email, 1), Ok(&value(c)));
    assert_eq!(
        s.delete(&remove(c, token_b()), 2),
        Ok(IndexDeleteOutcome::Deleted)
    );
    assert_eq!(s.get(&b.destination, &b.email, 2), Ok(&value(b)));
}

#[test]
fn altered_verifier_duplicate_index_and_wrong_destination_refused() {
    let t = trusted(1, 4, verifier_a());
    let mut s = AuthorizedIndexStore::new(100, 100).unwrap();
    let mut changed = t;
    changed.verifier = verifier_b();
    assert_eq!(
        s.admit(&index(changed), t, 0),
        Err(IndexStoreError::UntrustedMetadata)
    );
    assert_eq!(
        s.admit(&decoded(t, &[value(changed)]), t, 0),
        Err(IndexStoreError::InvalidRecord)
    );
    let wrong = trusted(2, 4, verifier_a());
    assert_eq!(
        s.admit(&index(wrong), t, 0),
        Err(IndexStoreError::UntrustedMetadata)
    );
    assert_eq!(s.entry_count(), 0);
    assert_eq!(s.admit(&index(t), t, 0), Ok(IndexAdmitOutcome::Inserted));
    assert_eq!(
        s.admit(&index(changed), changed, 1),
        Err(IndexStoreError::Conflict)
    );
    let mut shifted = index(t);
    shifted.entries[0].stored_seconds += 1;
    assert_eq!(s.admit(&shifted, t, 1), Err(IndexStoreError::Conflict));
    let absent = trusted(1, 9, verifier_a());
    assert_eq!(
        s.delete(&remove(absent, token_a()), 1),
        Err(IndexStoreError::Missing)
    );
    assert_eq!(s.get(&t.destination, &t.email, 1), Ok(&value(t)));
}

#[test]
fn explicit_expiration_duplicate_and_replay_never_refresh() {
    let t = trusted(1, 4, verifier_a());
    let mut s = AuthorizedIndexStore::new(10, 20).unwrap();
    assert_eq!(s.admit(&index(t), t, 0), Ok(IndexAdmitOutcome::Inserted));
    assert_eq!(
        s.admit(&index(t), t, 9),
        Ok(IndexAdmitOutcome::AlreadyPresent)
    );
    assert_eq!(
        s.delete(&remove(t, token_a()), 10),
        Err(IndexStoreError::Expired)
    );
    assert_eq!(
        s.get(&t.destination, &t.email, 9),
        Err(IndexStoreError::ClockRegression)
    );
    assert_eq!(s.expire(10), Ok(1));
    assert_eq!(s.admit(&index(t), t, 10), Ok(IndexAdmitOutcome::Inserted));
    assert_eq!(
        s.delete(&remove(t, token_a()), 11),
        Ok(IndexDeleteOutcome::Deleted)
    );
    assert_eq!(
        s.delete(&remove(t, token_b()), 12),
        Err(IndexStoreError::InvalidToken)
    );
    assert_eq!(s.admit(&index(t), t, 30), Err(IndexStoreError::Tombstoned));
    assert_eq!(
        s.delete(&remove(t, token_a()), 30),
        Ok(IndexDeleteOutcome::AlreadyDeleted)
    );
    assert_eq!(
        s.delete(&remove(t, token_a()), 31),
        Err(IndexStoreError::Expired)
    );
    assert_eq!(s.expire(31), Ok(1));
    assert!(s.entry_count() == 0);
}

#[test]
fn combined_caps_isolate_destinations_and_never_evict_tombstones() {
    let mut s = AuthorizedIndexStore::new(100, 100).unwrap();
    for d in 1..=4 {
        for id in 0..MAX_PER_DESTINATION as u8 {
            let t = trusted(d, id, verifier_a());
            assert_eq!(s.admit(&index(t), t, 0), Ok(IndexAdmitOutcome::Inserted));
            assert_eq!(
                s.delete(&remove(t, token_a()), 0),
                Ok(IndexDeleteOutcome::Deleted)
            );
        }
        let full = trusted(d, 0xff, verifier_a());
        assert_eq!(
            s.admit(&index(full), full, 0),
            Err(IndexStoreError::Capacity)
        );
    }
    assert_eq!(s.entry_count(), MAX_TOTAL);
    let other = trusted(5, 0, verifier_a());
    assert_eq!(
        s.admit(&index(other), other, 0),
        Err(IndexStoreError::Capacity)
    );
    let prior = trusted(1, 0, verifier_a());
    assert_eq!(
        s.delete(&remove(prior, token_a()), 0),
        Ok(IndexDeleteOutcome::AlreadyDeleted)
    );
    assert_eq!(s.expire(100), Ok(MAX_TOTAL));
    assert_eq!(
        s.admit(&index(other), other, 100),
        Ok(IndexAdmitOutcome::Inserted)
    );
}

#[test]
fn malformed_typed_index_deadline_overflow_and_no_implicit_email_delete() {
    use i2pr_bote::email_store::{AdmitOutcome, AuthorizedEmailStore, TrustedEmailExpectation};
    use i2pr_bote::wire::EncryptedEmail;
    let body = token_a();
    let e = TrustedEmailExpectation {
        key: hex32("b20fa6309e7cd4510678b14a6767af52e98a025cab0eb69d17c5b7d1dbf554b1"),
        deletion_hash: verifier_a(),
        algorithm: 2,
    };
    let email = EncryptedEmail {
        key: e.key,
        stored_seconds: 0,
        deletion_hash: e.deletion_hash,
        algorithm: e.algorithm,
        ciphertext: &body,
    };
    let mut emails = AuthorizedEmailStore::new(100, 100).unwrap();
    assert_eq!(emails.admit(e, &email, 0), Ok(AdmitOutcome::Inserted));
    let t = TrustedIndexExpectation {
        destination: [1; 32],
        email: e.key,
        verifier: e.deletion_hash,
    };
    let mut s = AuthorizedIndexStore::new(1, 20).unwrap();
    let mut too_many = index(t);
    too_many.entries.resize(MAX_INDEX_ENTRIES + 1, value(t));
    assert_eq!(
        s.admit(&too_many, t, 0),
        Err(IndexStoreError::InvalidRecord)
    );
    assert!(matches!(
        AuthorizedIndexStore::new(0, 1),
        Err(IndexStoreError::InvalidLifetime)
    ));
    assert_eq!(
        s.admit(&index(t), t, u64::MAX - 10),
        Ok(IndexAdmitOutcome::Inserted)
    );
    assert_eq!(
        s.delete(&remove(t, body), u64::MAX - 10),
        Err(IndexStoreError::InvalidLifetime)
    );
    assert_eq!(
        s.get(&t.destination, &t.email, u64::MAX - 10),
        Ok(&value(t))
    );
    let mut s = AuthorizedIndexStore::new(100, 100).unwrap();
    assert_eq!(s.admit(&index(t), t, 0), Ok(IndexAdmitOutcome::Inserted));
    assert_eq!(
        s.delete(&remove(t, body), 1),
        Ok(IndexDeleteOutcome::Deleted)
    );
    assert_eq!(emails.get(&e.key, 1), Ok(email));
}
