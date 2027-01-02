//! Bounded host-local index entries with explicitly established deletion authority.
use crate::email_store::MAX_LIFETIME_MS;
use crate::wire::{DeletionToken, DhtKey, Index, IndexEntry, MAX_DATAGRAM};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;

const MAX_INDEX_ENTRIES: usize = (MAX_DATAGRAM - 38) / 68;
pub const MAX_PER_DESTINATION: usize = 16;
pub const MAX_TOTAL: usize = 64;

type Slot = (DhtKey, DhtKey);

/// The destination, email key and deletion verifier must be independently
/// established by a trusted local authority, never copied from an incoming I record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustedIndexExpectation {
    pub destination: DhtKey,
    pub email: DhtKey,
    pub verifier: DhtKey,
}

/// A local single-entry deletion operation, not a legacy X wire packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IndexEntryDelete {
    pub destination: DhtKey,
    pub email: DhtKey,
    pub token: DeletionToken,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexStoreError {
    InvalidLifetime,
    ClockRegression,
    InvalidRecord,
    UntrustedMetadata,
    Conflict,
    Capacity,
    Missing,
    Expired,
    Tombstoned,
    InvalidToken,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexAdmitOutcome {
    Inserted,
    AlreadyPresent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexDeleteOutcome {
    Deleted,
    AlreadyDeleted,
}

enum Entry {
    Active { value: IndexEntry, deadline: u64 },
    Tombstone { verifier: DhtKey, deadline: u64 },
}

impl Entry {
    fn deadline(&self) -> u64 {
        match self {
            Self::Active { deadline, .. } | Self::Tombstone { deadline, .. } => *deadline,
        }
    }
}

/// In-memory only. No token forwarding, wire replies, encryption, or disk persistence.
pub struct AuthorizedIndexStore {
    entries: BTreeMap<Slot, Entry>,
    last_tick: Option<u64>,
    entry_lifetime: u64,
    tombstone_lifetime: u64,
}

impl AuthorizedIndexStore {
    /// Configure independent local lifetimes in milliseconds (1 ms to 100 days).
    /// All time arguments use the same monotonic millisecond clock.
    pub fn new(entry_lifetime: u64, tombstone_lifetime: u64) -> Result<Self, IndexStoreError> {
        if !(1..=MAX_LIFETIME_MS).contains(&entry_lifetime)
            || !(1..=MAX_LIFETIME_MS).contains(&tombstone_lifetime)
        {
            return Err(IndexStoreError::InvalidLifetime);
        }
        Ok(Self {
            entries: BTreeMap::new(),
            last_tick: None,
            entry_lifetime,
            tombstone_lifetime,
        })
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    fn tick(&mut self, now_ms: u64) -> Result<(), IndexStoreError> {
        if self.last_tick.is_some_and(|last| now_ms < last) {
            return Err(IndexStoreError::ClockRegression);
        }
        self.last_tick = Some(now_ms);
        Ok(())
    }

    /// Explicit cleanup; admission never silently evicts expired entries.
    pub fn expire(&mut self, now_ms: u64) -> Result<usize, IndexStoreError> {
        self.tick(now_ms)?;
        let before = self.entries.len();
        self.entries.retain(|_, entry| now_ms < entry.deadline());
        Ok(before - self.entries.len())
    }

    /// Admit one separately authorized tuple, never an entire untrusted I packet.
    pub fn admit(
        &mut self,
        index: &Index,
        trusted: TrustedIndexExpectation,
        now_ms: u64,
    ) -> Result<IndexAdmitOutcome, IndexStoreError> {
        self.tick(now_ms)?;
        if index.entries.len() > MAX_INDEX_ENTRIES {
            return Err(IndexStoreError::InvalidRecord);
        }
        if index.destination_key != trusted.destination {
            return Err(IndexStoreError::UntrustedMetadata);
        }
        let mut seen = BTreeSet::new();
        let mut selected = None;
        for value in &index.entries {
            if !seen.insert(value.email_key) {
                return Err(IndexStoreError::InvalidRecord);
            }
            if value.email_key == trusted.email {
                selected = Some(value);
            }
        }
        let value = selected.ok_or(IndexStoreError::Missing)?;
        if !bool::from(value.deletion_hash.ct_eq(&trusted.verifier)) {
            return Err(IndexStoreError::UntrustedMetadata);
        }
        let slot = (trusted.destination, trusted.email);
        if let Some(entry) = self.entries.get(&slot) {
            if now_ms >= entry.deadline() {
                return Err(IndexStoreError::Expired);
            }
            return match entry {
                Entry::Active { value: old, .. } if old == value => {
                    Ok(IndexAdmitOutcome::AlreadyPresent)
                }
                Entry::Active { .. } => Err(IndexStoreError::Conflict),
                Entry::Tombstone { .. } => Err(IndexStoreError::Tombstoned),
            };
        }
        let deadline = now_ms
            .checked_add(self.entry_lifetime)
            .ok_or(IndexStoreError::InvalidLifetime)?;
        if self.entries.len() >= MAX_TOTAL
            || self
                .entries
                .keys()
                .filter(|(d, _)| *d == trusted.destination)
                .count()
                >= MAX_PER_DESTINATION
        {
            return Err(IndexStoreError::Capacity);
        }
        self.entries.insert(
            slot,
            Entry::Active {
                value: value.clone(),
                deadline,
            },
        );
        Ok(IndexAdmitOutcome::Inserted)
    }

    /// Read an active entry for this exact destination and email key.
    pub fn get(
        &mut self,
        destination: &DhtKey,
        email: &DhtKey,
        now_ms: u64,
    ) -> Result<&IndexEntry, IndexStoreError> {
        self.tick(now_ms)?;
        let entry = self
            .entries
            .get(&(*destination, *email))
            .ok_or(IndexStoreError::Missing)?;
        if now_ms >= entry.deadline() {
            return Err(IndexStoreError::Expired);
        }
        match entry {
            Entry::Active { value, .. } => Ok(value),
            Entry::Tombstone { .. } => Err(IndexStoreError::Tombstoned),
        }
    }

    /// Verify the token against the prior entry at the specified destination and key.
    /// No other entry or email store is modified.
    pub fn delete(
        &mut self,
        request: &IndexEntryDelete,
        now_ms: u64,
    ) -> Result<IndexDeleteOutcome, IndexStoreError> {
        self.tick(now_ms)?;
        let slot = (request.destination, request.email);
        let entry = self.entries.get(&slot).ok_or(IndexStoreError::Missing)?;
        if now_ms >= entry.deadline() {
            return Err(IndexStoreError::Expired);
        }
        let expected = match entry {
            Entry::Active { value, .. } => value.deletion_hash,
            Entry::Tombstone { verifier, .. } => *verifier,
        };
        let actual: DhtKey = Sha256::digest(request.token.as_bytes()).into();
        if !bool::from(actual.ct_eq(&expected)) {
            return Err(IndexStoreError::InvalidToken);
        }
        if matches!(entry, Entry::Tombstone { .. }) {
            return Ok(IndexDeleteOutcome::AlreadyDeleted);
        }
        let deadline = now_ms
            .checked_add(self.tombstone_lifetime)
            .ok_or(IndexStoreError::InvalidLifetime)?;
        self.entries.insert(
            slot,
            Entry::Tombstone {
                verifier: expected,
                deadline,
            },
        );
        Ok(IndexDeleteOutcome::Deleted)
    }
}
