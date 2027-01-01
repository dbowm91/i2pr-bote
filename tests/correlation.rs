use i2pr_bote::{
    correlation::{CorrelationError, MAX_LIFETIME_MS, MAX_PENDING, MAX_RECENT, PendingRetrieves},
    wire::{DataRecord, RecordKind, Request, ResponseStatus, WireError},
};

fn retrieve(id: u8, kind: RecordKind, key: u8) -> Request {
    Request::Retrieve {
        id: [id; 32],
        kind,
        key: [key; 32],
    }
}

fn reply(id: u8, status: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x6d, 0x30, 0x52, 0xe9, b'N', 4];
    bytes.extend([id; 32]);
    bytes.push(status);
    bytes.extend(u16::try_from(payload.len()).unwrap().to_be_bytes());
    bytes.extend(payload);
    bytes
}

fn email(key: u8) -> Vec<u8> {
    let mut bytes = vec![b'E', 4];
    bytes.extend([key; 32]);
    bytes.extend([0xff; 4]);
    bytes.extend([0x11; 32]);
    bytes.extend([0xfa, 0, 32]);
    bytes.extend([0x83; 32]);
    bytes
}

fn index(key: u8) -> Vec<u8> {
    let mut bytes = vec![b'I', 4];
    bytes.extend([key; 32]);
    bytes.extend([0; 4]);
    bytes
}

#[test]
fn matching_wire_record_consumes_once() {
    let mut table = PendingRetrieves::default();
    let sender = [2; 32];
    let request = retrieve(7, RecordKind::EncryptedEmail, 9);
    table.register(request, sender, 100, 50).unwrap();
    let packet = reply(7, 0, &email(9));
    let matched = table.accept(sender, &packet, 149).unwrap();
    assert_eq!(matched.status, ResponseStatus::Ok);
    match matched.record.unwrap() {
        DataRecord::EncryptedEmail(record) => {
            assert_eq!(record.key, [9; 32]);
            assert_eq!(record.algorithm, 0xfa);
            assert_eq!(record.stored_seconds, -1);
            assert_eq!(record.ciphertext, &[0x83; 32]);
        }
        _ => panic!("wrong record kind"),
    }
    assert!(table.is_empty());
    assert_eq!(
        table.accept(sender, &packet, 149),
        Err(CorrelationError::UnknownId)
    );
    assert_eq!(
        table.register(request, sender, 150, 50),
        Err(CorrelationError::DuplicateId)
    );
}

#[test]
fn invalid_or_unrelated_responses_do_not_consume() {
    let mut table = PendingRetrieves::default();
    let sender = [2; 32];
    table
        .register(retrieve(7, RecordKind::Index, 9), sender, 100, 50)
        .unwrap();
    let cases = [
        (
            [3; 32],
            reply(7, 0, &index(9)),
            CorrelationError::WrongSender,
        ),
        (sender, reply(8, 0, &index(9)), CorrelationError::UnknownId),
        (
            sender,
            reply(7, 0, &email(9)),
            CorrelationError::WrongRecordKind,
        ),
        (
            sender,
            reply(7, 0, &index(8)),
            CorrelationError::WrongRecordKey,
        ),
        (sender, reply(7, 0, &[]), CorrelationError::MissingRecord),
        (
            sender,
            reply(7, 0, &[b'L', 4, 0, 0]),
            CorrelationError::WrongRecordKind,
        ),
        (
            sender,
            reply(7, 2, &index(9)),
            CorrelationError::Wire(WireError::UnexpectedPayload),
        ),
        (
            sender,
            reply(7, 255, &[]),
            CorrelationError::Wire(WireError::UnsupportedStatus),
        ),
    ];
    for (peer, packet, reason) in cases {
        assert_eq!(table.accept(peer, &packet, 101), Err(reason));
        assert_eq!(table.len(), 1);
    }
    let packet = reply(7, 0, &index(9));
    for end in 0..packet.len() {
        assert_eq!(
            table.accept(sender, &packet[..end], 102),
            Err(CorrelationError::Wire(WireError::InvalidLength))
        );
        assert_eq!(table.len(), 1);
    }
    let matched = table.accept(sender, &packet, 103).unwrap();
    assert!(matches!(matched.record, Some(DataRecord::Index(_))));
    assert!(table.is_empty());
}

#[test]
fn concurrent_requests_do_not_cross_correlate() {
    let mut table = PendingRetrieves::default();
    table
        .register(retrieve(1, RecordKind::Index, 9), [1; 32], 0, 10)
        .unwrap();
    table
        .register(retrieve(2, RecordKind::Index, 9), [2; 32], 0, 10)
        .unwrap();
    let first = reply(1, 0, &index(9));
    let second = reply(2, 0, &index(9));
    assert_eq!(
        table.accept([2; 32], &first, 1),
        Err(CorrelationError::WrongSender)
    );
    assert_eq!(table.len(), 2);
    assert!(table.accept([2; 32], &second, 2).is_ok());
    assert_eq!(table.len(), 1);
    assert!(table.accept([1; 32], &first, 3).is_ok());
    assert!(table.is_empty());
}

#[test]
fn non_success_status_remains_terminal_wire_status() {
    let mut table = PendingRetrieves::default();
    for status in 1..=6 {
        let now = u64::from(status) * 2;
        table
            .register(retrieve(status, RecordKind::Index, 4), [2; 32], now, 100)
            .unwrap();
        let packet = reply(status, status, &[]);
        assert_eq!(
            table.accept([3; 32], &packet, now),
            Err(CorrelationError::WrongSender)
        );
        let matched = table.accept([2; 32], &packet, now + 1).unwrap();
        assert_eq!(matched.status as u8, status);
        assert!(matched.record.is_none());
        assert_eq!(
            table.accept([2; 32], &packet, now + 1),
            Err(CorrelationError::UnknownId)
        );
        assert!(table.is_empty());
    }
}

#[test]
fn expiry_clock_regression_and_cancellation() {
    let mut table = PendingRetrieves::default();
    let sender = [2; 32];
    let request = retrieve(7, RecordKind::Index, 9);
    table.register(request, sender, 100, 20).unwrap();
    let packet = reply(7, 0, &index(9));
    assert_eq!(
        table.accept(sender, &packet, 99),
        Err(CorrelationError::ClockRegression)
    );
    assert_eq!(
        table.accept(sender, &packet, 120),
        Err(CorrelationError::Expired)
    );
    assert!(table.is_empty());
    assert_eq!(
        table.register(request, sender, 120, 20),
        Err(CorrelationError::DuplicateId)
    );
    table
        .register(retrieve(8, RecordKind::Index, 9), sender, 120, 20)
        .unwrap();
    assert!(table.cancel([8; 32]));
    assert!(!table.cancel([8; 32]));
    assert_eq!(
        table.accept(sender, &reply(8, 0, &index(9)), 121),
        Err(CorrelationError::UnknownId)
    );
    table
        .register(retrieve(9, RecordKind::Index, 9), sender, 121, 1)
        .unwrap();
    assert_eq!(table.expire(121).unwrap(), 0);
    assert_eq!(table.expire(122).unwrap(), 1);
    assert!(table.is_empty());
}

#[test]
fn capacity_and_bounded_recent_ids() {
    let mut table = PendingRetrieves::default();
    let sender = [2; 32];
    for id in 0..MAX_PENDING {
        table
            .register(retrieve(id as u8, RecordKind::Index, 9), sender, 0, 20)
            .unwrap();
    }
    assert_eq!(table.len(), MAX_PENDING);
    assert_eq!(
        table.register(retrieve(0, RecordKind::Index, 9), sender, 0, 20),
        Err(CorrelationError::DuplicateId)
    );
    assert_eq!(
        table.register(
            retrieve(MAX_PENDING as u8, RecordKind::Index, 9),
            sender,
            0,
            20
        ),
        Err(CorrelationError::Capacity)
    );
    assert_eq!(table.expire(20).unwrap(), MAX_PENDING);
    for id in MAX_PENDING..=MAX_RECENT {
        table
            .register(retrieve(id as u8, RecordKind::Index, 9), sender, 20, 20)
            .unwrap();
        assert!(table.cancel([id as u8; 32]));
    }
    assert_eq!(
        table.register(retrieve(1, RecordKind::Index, 9), sender, 20, 20),
        Err(CorrelationError::DuplicateId)
    );
    // Only the bounded recent-ID ring is guaranteed; callers never reuse IDs.
    assert!(
        table
            .register(retrieve(0, RecordKind::Index, 9), sender, 20, 20)
            .is_ok()
    );
    assert_eq!(
        table.register(retrieve(250, RecordKind::Index, 9), sender, 20, 0),
        Err(CorrelationError::InvalidLifetime)
    );
    assert_eq!(
        table.register(
            retrieve(250, RecordKind::Index, 9),
            sender,
            20,
            MAX_LIFETIME_MS + 1
        ),
        Err(CorrelationError::InvalidLifetime)
    );
    assert_eq!(
        table.register(retrieve(250, RecordKind::Index, 9), sender, u64::MAX, 1),
        Err(CorrelationError::InvalidLifetime)
    );
    assert_eq!(
        table.register(
            Request::FindClosePeers {
                id: [1; 32],
                key: [9; 32]
            },
            sender,
            20,
            1
        ),
        Err(CorrelationError::UnsupportedRequest)
    );
}
