//! Bounded, local correlation of retrieve responses; not DHT record acceptance.

use std::collections::{BTreeMap, VecDeque};

use crate::wire::{
    DataRecord, DhtKey, RecordKind, Request, RequestId, Response, ResponseStatus, WireError,
};

pub const MAX_PENDING: usize = 64;
pub const MAX_RECENT: usize = 128;
pub const MAX_LIFETIME_MS: u64 = 120_000;

/// Identity supplied by a future authenticated transport boundary.
pub type SenderIdentity = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CorrelationError {
    Wire(WireError),
    UnsupportedRequest,
    DuplicateId,
    Capacity,
    InvalidLifetime,
    ClockRegression,
    UnknownId,
    Expired,
    WrongSender,
    MissingRecord,
    WrongRecordKind,
    WrongRecordKey,
}

#[derive(Clone, Copy)]
struct Pending {
    sender: SenderIdentity,
    kind: RecordKind,
    key: DhtKey,
    deadline: u64,
}

/// One successful correlation consumes its registration. IDs must be
/// generated uniquely by the caller; the bounded recent-ID guard is not
/// persistent replay protection.
#[derive(Default)]
pub struct PendingRetrieves {
    pending: BTreeMap<RequestId, Pending>,
    recent: VecDeque<RequestId>,
    last_tick: Option<u64>,
}

impl PendingRetrieves {
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    fn tick(&mut self, now: u64) -> Result<(), CorrelationError> {
        if self.last_tick.is_some_and(|last| now < last) {
            return Err(CorrelationError::ClockRegression);
        }
        self.last_tick = Some(now);
        Ok(())
    }

    fn retire(&mut self, id: RequestId) {
        self.pending.remove(&id);
        if self.recent.len() == MAX_RECENT {
            self.recent.pop_front();
        }
        self.recent.push_back(id);
    }

    pub fn expire(&mut self, now_ms: u64) -> Result<usize, CorrelationError> {
        self.tick(now_ms)?;
        let expired: Vec<_> = self
            .pending
            .iter()
            .filter_map(|(id, value)| (now_ms >= value.deadline).then_some(*id))
            .collect();
        let count = expired.len();
        for id in expired {
            self.retire(id);
        }
        Ok(count)
    }

    pub fn register(
        &mut self,
        request: Request,
        sender: SenderIdentity,
        now_ms: u64,
        lifetime_ms: u64,
    ) -> Result<(), CorrelationError> {
        let Request::Retrieve { id, kind, key } = request else {
            return Err(CorrelationError::UnsupportedRequest);
        };
        if lifetime_ms == 0 || lifetime_ms > MAX_LIFETIME_MS {
            return Err(CorrelationError::InvalidLifetime);
        }
        let deadline = now_ms
            .checked_add(lifetime_ms)
            .ok_or(CorrelationError::InvalidLifetime)?;
        self.expire(now_ms)?;
        if self.pending.contains_key(&id) || self.recent.contains(&id) {
            return Err(CorrelationError::DuplicateId);
        }
        if self.pending.len() >= MAX_PENDING {
            return Err(CorrelationError::Capacity);
        }
        self.pending.insert(
            id,
            Pending {
                sender,
                kind,
                key,
                deadline,
            },
        );
        Ok(())
    }

    pub fn cancel(&mut self, id: RequestId) -> bool {
        if !self.pending.contains_key(&id) {
            return false;
        }
        self.retire(id);
        true
    }

    /// Parse the entire wire response and match the caller-supplied sender.
    /// A matching terminal status or matching record consumes the request.
    /// Returned bytes remain untrusted; no content hash, encryption or
    /// sender authentication is performed by this table.
    pub fn accept<'a>(
        &mut self,
        authenticated_sender: SenderIdentity,
        bytes: &'a [u8],
        now_ms: u64,
    ) -> Result<Response<'a>, CorrelationError> {
        let response = Response::decode(bytes).map_err(CorrelationError::Wire)?;
        self.tick(now_ms)?;
        let expected = *self
            .pending
            .get(&response.id)
            .ok_or(CorrelationError::UnknownId)?;
        if expected.sender != authenticated_sender {
            return Err(CorrelationError::WrongSender);
        }
        if now_ms >= expected.deadline {
            self.retire(response.id);
            return Err(CorrelationError::Expired);
        }
        if response.status == ResponseStatus::Ok {
            let (kind, key) = match &response.record {
                Some(DataRecord::EncryptedEmail(email)) => (RecordKind::EncryptedEmail, email.key),
                Some(DataRecord::Index(index)) => (RecordKind::Index, index.destination_key),
                Some(DataRecord::PeerList(_)) => return Err(CorrelationError::WrongRecordKind),
                None => return Err(CorrelationError::MissingRecord),
            };
            if kind != expected.kind {
                return Err(CorrelationError::WrongRecordKind);
            }
            if key != expected.key {
                return Err(CorrelationError::WrongRecordKey);
            }
        }
        self.retire(response.id);
        Ok(response)
    }
}
