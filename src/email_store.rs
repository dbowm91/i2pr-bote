//! Bounded host-local encrypted email records with explicitly supplied authority.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::wire::{DhtKey, EmailDeleteRequest, EncryptedEmail, MAX_DATAGRAM};

const EMAIL_HEADER: usize = 73;
const MIN_CIPHERTEXT: usize = 32;
pub const MAX_ENTRIES: usize = 64;
pub const MAX_CIPHERTEXT_BYTES: usize = 256 * 1024;
/// Local policy ceiling, not a negotiated or network retention guarantee.
pub const MAX_LIFETIME_MS: u64 = 100 * 24 * 60 * 60 * 1000;

/// Must be obtained separately from a trusted local authority. The legacy
/// content key alone does not bind the deletion verifier or algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustedEmailExpectation {
    pub key: DhtKey,
    pub deletion_hash: DhtKey,
    pub algorithm: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    InvalidLifetime,
    ClockRegression,
    InvalidRecord,
    UntrustedMetadata,
    ContentKeyMismatch,
    Conflict,
    Missing,
    Expired,
    Tombstoned,
    InvalidToken,
    Capacity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmitOutcome {
    Inserted,
    AlreadyPresent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeleteOutcome {
    Deleted,
    AlreadyDeleted,
}

struct Active {
    expectation: TrustedEmailExpectation,
    stored_seconds: i32,
    ciphertext: Vec<u8>,
    deadline: u64,
}

enum Entry {
    Active(Active),
    Tombstone {
        deletion_hash: DhtKey,
        deadline: u64,
    },
}

impl Entry {
    fn deadline(&self) -> u64 {
        match self {
            Self::Active(active) => active.deadline,
            Self::Tombstone { deadline, .. } => *deadline,
        }
    }
}

/// In-memory host-owned storage only. No public transport, authenticity
/// oracle, disk persistence, token forwarding or index deletion.
pub struct AuthorizedEmailStore {
    entries: BTreeMap<DhtKey, Entry>,
    ciphertext_bytes: usize,
    record_lifetime_ms: u64,
    tombstone_lifetime_ms: u64,
    last_tick: Option<u64>,
}

impl AuthorizedEmailStore {
    pub fn new(record_lifetime_ms: u64, tombstone_lifetime_ms: u64) -> Result<Self, StoreError> {
        if !(1..=MAX_LIFETIME_MS).contains(&record_lifetime_ms)
            || !(1..=MAX_LIFETIME_MS).contains(&tombstone_lifetime_ms)
        {
            return Err(StoreError::InvalidLifetime);
        }
        Ok(Self {
            entries: BTreeMap::new(),
            ciphertext_bytes: 0,
            record_lifetime_ms,
            tombstone_lifetime_ms,
            last_tick: None,
        })
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    pub fn ciphertext_bytes(&self) -> usize {
        self.ciphertext_bytes
    }

    fn tick(&mut self, now_ms: u64) -> Result<(), StoreError> {
        if self.last_tick.is_some_and(|last| now_ms < last) {
            return Err(StoreError::ClockRegression);
        }
        self.last_tick = Some(now_ms);
        Ok(())
    }

    /// Explicit cleanup; expired entries are not silently evicted by admission.
    pub fn expire(&mut self, now_ms: u64) -> Result<usize, StoreError> {
        self.tick(now_ms)?;
        let before = self.entries.len();
        self.entries.retain(|_, entry| {
            if now_ms < entry.deadline() {
                true
            } else {
                if let Entry::Active(active) = entry {
                    self.ciphertext_bytes -= active.ciphertext.len();
                }
                false
            }
        });
        Ok(before - self.entries.len())
    }

    /// Admit only a previously authorized record. The caller is responsible
    /// for authenticating the independently established expectation.
    pub fn admit(
        &mut self,
        expectation: TrustedEmailExpectation,
        email: &EncryptedEmail<'_>,
        now_ms: u64,
    ) -> Result<AdmitOutcome, StoreError> {
        self.tick(now_ms)?;
        let length = email.ciphertext.len();
        if !(MIN_CIPHERTEXT..=MAX_DATAGRAM - EMAIL_HEADER).contains(&length) {
            return Err(StoreError::InvalidRecord);
        }
        if expectation.key != email.key
            || !bool::from(expectation.deletion_hash.ct_eq(&email.deletion_hash))
            || expectation.algorithm != email.algorithm
        {
            return Err(StoreError::UntrustedMetadata);
        }

        let mut hasher = Sha256::new();
        hasher.update((length as u16).to_be_bytes());
        hasher.update(email.ciphertext);
        let content_key: DhtKey = hasher.finalize().into();
        if !bool::from(content_key.ct_eq(&expectation.key)) {
            return Err(StoreError::ContentKeyMismatch);
        }

        if let Some(entry) = self.entries.get(&expectation.key) {
            if now_ms >= entry.deadline() {
                return Err(StoreError::Expired);
            }
            return match entry {
                Entry::Tombstone { .. } => Err(StoreError::Tombstoned),
                Entry::Active(active)
                    if active.expectation == expectation
                        && active.stored_seconds == email.stored_seconds
                        && active.ciphertext == email.ciphertext =>
                {
                    Ok(AdmitOutcome::AlreadyPresent)
                }
                Entry::Active(_) => Err(StoreError::Conflict),
            };
        }

        let deadline = now_ms
            .checked_add(self.record_lifetime_ms)
            .ok_or(StoreError::InvalidLifetime)?;
        let bytes = self
            .ciphertext_bytes
            .checked_add(length)
            .ok_or(StoreError::Capacity)?;
        if self.entries.len() >= MAX_ENTRIES || bytes > MAX_CIPHERTEXT_BYTES {
            return Err(StoreError::Capacity);
        }
        self.entries.insert(
            expectation.key,
            Entry::Active(Active {
                expectation,
                stored_seconds: email.stored_seconds,
                ciphertext: email.ciphertext.to_vec(),
                deadline,
            }),
        );
        self.ciphertext_bytes = bytes;
        Ok(AdmitOutcome::Inserted)
    }

    /// Inspect an active host-local record; no stale ciphertext is returned.
    pub fn get(&mut self, key: &DhtKey, now_ms: u64) -> Result<EncryptedEmail<'_>, StoreError> {
        self.tick(now_ms)?;
        let entry = self.entries.get(key).ok_or(StoreError::Missing)?;
        if now_ms >= entry.deadline() {
            return Err(StoreError::Expired);
        }
        match entry {
            Entry::Tombstone { .. } => Err(StoreError::Tombstoned),
            Entry::Active(record) => Ok(EncryptedEmail {
                key: *key,
                stored_seconds: record.stored_seconds,
                deletion_hash: record.expectation.deletion_hash,
                algorithm: record.expectation.algorithm,
                ciphertext: &record.ciphertext,
            }),
        }
    }

    /// Authorize against the already established record, never the incoming
    /// request's claimed data. Results are local outcomes, not wire replies.
    pub fn delete(
        &mut self,
        request: &EmailDeleteRequest,
        now_ms: u64,
    ) -> Result<DeleteOutcome, StoreError> {
        self.tick(now_ms)?;
        let entry = self.entries.get(&request.key).ok_or(StoreError::Missing)?;
        if now_ms >= entry.deadline() {
            return Err(StoreError::Expired);
        }
        let expected = match entry {
            Entry::Active(record) => &record.expectation.deletion_hash,
            Entry::Tombstone { deletion_hash, .. } => deletion_hash,
        };
        let actual: DhtKey = Sha256::digest(request.token.as_bytes()).into();
        if !bool::from(actual.ct_eq(expected)) {
            return Err(StoreError::InvalidToken);
        }
        let Entry::Active(record) = entry else {
            return Ok(DeleteOutcome::AlreadyDeleted);
        };
        let deadline = now_ms
            .checked_add(self.tombstone_lifetime_ms)
            .ok_or(StoreError::InvalidLifetime)?;
        let ciphertext_len = record.ciphertext.len();
        let deletion_hash = *expected;
        self.entries.insert(
            request.key,
            Entry::Tombstone {
                deletion_hash,
                deadline,
            },
        );
        self.ciphertext_bytes -= ciphertext_len;
        Ok(DeleteOutcome::Deleted)
    }
}
