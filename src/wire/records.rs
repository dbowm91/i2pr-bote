use super::{DhtKey, HEADER_LEN, MAGIC, MAX_DATAGRAM, RequestId, VERSION, WireError};

const EMAIL_HEADER: usize = 73;
const INDEX_HEADER: usize = 38;
const ENTRY_LEN: usize = 68;
const PEER_HEADER: usize = 4;
pub const LEGACY_PEER_LEN: usize = 384;
pub const MAX_LEGACY_PEERS: usize = (MAX_DATAGRAM - PEER_HEADER) / LEGACY_PEER_LEN;
const RESPONSE_HEADER: usize = HEADER_LEN + 3;
const MIN_CIPHERTEXT: usize = 32;

/// An unverified legacy email record. The algorithm byte and claimed hashes
/// are wire fields, not authenticated values or permission to decrypt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncryptedEmail<'a> {
    pub key: DhtKey,
    pub stored_seconds: i32,
    pub deletion_hash: DhtKey,
    pub algorithm: u8,
    pub ciphertext: &'a [u8],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexEntry {
    pub email_key: DhtKey,
    pub deletion_hash: DhtKey,
    pub stored_seconds: i32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Index {
    pub destination_key: DhtKey,
    pub entries: Vec<IndexEntry>,
}

/// Opaque v4 peer public-key fields; the certificate is absent on wire.
/// These are not verified transport identities or an accepted peer list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerList {
    pub peers: Vec<[u8; LEGACY_PEER_LEN]>,
}

/// Structurally decoded, untrusted data records.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataRecord<'a> {
    EncryptedEmail(EncryptedEmail<'a>),
    Index(Index),
    PeerList(PeerList),
}

fn fixed<const N: usize>(bytes: &[u8], start: usize) -> Result<[u8; N], WireError> {
    bytes
        .get(start..start + N)
        .ok_or(WireError::InvalidLength)?
        .try_into()
        .map_err(|_| WireError::InvalidLength)
}

fn limit(length: usize) -> Result<(), WireError> {
    if length > MAX_DATAGRAM {
        Err(WireError::Oversized)
    } else {
        Ok(())
    }
}

impl<'a> DataRecord<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self, WireError> {
        limit(bytes.len())?;
        if bytes.len() < 2 {
            return Err(WireError::InvalidLength);
        }
        if bytes[1] != VERSION {
            return Err(WireError::UnsupportedVersion);
        }
        match bytes[0] {
            b'E' => {
                if bytes.len() < EMAIL_HEADER {
                    return Err(WireError::InvalidLength);
                }
                let length = usize::from(u16::from_be_bytes(fixed(bytes, 71)?));
                if length < MIN_CIPHERTEXT || bytes.len() != EMAIL_HEADER + length {
                    return Err(WireError::InvalidLength);
                }
                Ok(Self::EncryptedEmail(EncryptedEmail {
                    key: fixed(bytes, 2)?,
                    stored_seconds: i32::from_be_bytes(fixed(bytes, 34)?),
                    deletion_hash: fixed(bytes, 38)?,
                    algorithm: bytes[70],
                    ciphertext: &bytes[EMAIL_HEADER..],
                }))
            }
            b'I' => {
                if bytes.len() < INDEX_HEADER {
                    return Err(WireError::InvalidLength);
                }
                let count = usize::try_from(u32::from_be_bytes(fixed(bytes, 34)?))
                    .map_err(|_| WireError::Oversized)?;
                if count > (MAX_DATAGRAM - INDEX_HEADER) / ENTRY_LEN {
                    return Err(WireError::Oversized);
                }
                if bytes.len() != INDEX_HEADER + count * ENTRY_LEN {
                    return Err(WireError::InvalidLength);
                }
                let mut entries = Vec::with_capacity(count);
                for entry in bytes[INDEX_HEADER..].as_chunks::<ENTRY_LEN>().0 {
                    entries.push(IndexEntry {
                        email_key: fixed(entry, 0)?,
                        deletion_hash: fixed(entry, 32)?,
                        stored_seconds: i32::from_be_bytes(fixed(entry, 64)?),
                    });
                }
                Ok(Self::Index(Index {
                    destination_key: fixed(bytes, 2)?,
                    entries,
                }))
            }
            b'L' => {
                if bytes.len() < PEER_HEADER {
                    return Err(WireError::InvalidLength);
                }
                let count = usize::from(u16::from_be_bytes(fixed(bytes, 2)?));
                if count > MAX_LEGACY_PEERS {
                    return Err(WireError::Oversized);
                }
                if bytes.len() != PEER_HEADER + count * LEGACY_PEER_LEN {
                    return Err(WireError::InvalidLength);
                }
                let peers = bytes[PEER_HEADER..]
                    .as_chunks::<LEGACY_PEER_LEN>()
                    .0
                    .to_vec();
                Ok(Self::PeerList(PeerList { peers }))
            }
            _ => Err(WireError::UnsupportedRecord),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        match self {
            Self::EncryptedEmail(email) => {
                if email.ciphertext.len() > MAX_DATAGRAM - EMAIL_HEADER {
                    return Err(WireError::Oversized);
                }
                if email.ciphertext.len() < MIN_CIPHERTEXT {
                    return Err(WireError::InvalidLength);
                }
                let length =
                    u16::try_from(email.ciphertext.len()).map_err(|_| WireError::Oversized)?;
                let mut bytes = Vec::with_capacity(EMAIL_HEADER + usize::from(length));
                bytes.extend_from_slice(&[b'E', VERSION]);
                bytes.extend_from_slice(&email.key);
                bytes.extend_from_slice(&email.stored_seconds.to_be_bytes());
                bytes.extend_from_slice(&email.deletion_hash);
                bytes.push(email.algorithm);
                bytes.extend_from_slice(&length.to_be_bytes());
                bytes.extend_from_slice(email.ciphertext);
                Ok(bytes)
            }
            Self::Index(index) => {
                if index.entries.len() > (MAX_DATAGRAM - INDEX_HEADER) / ENTRY_LEN {
                    return Err(WireError::Oversized);
                }
                let count = u32::try_from(index.entries.len()).map_err(|_| WireError::Oversized)?;
                let mut bytes = Vec::with_capacity(INDEX_HEADER + index.entries.len() * ENTRY_LEN);
                bytes.extend_from_slice(&[b'I', VERSION]);
                bytes.extend_from_slice(&index.destination_key);
                bytes.extend_from_slice(&count.to_be_bytes());
                for entry in &index.entries {
                    bytes.extend_from_slice(&entry.email_key);
                    bytes.extend_from_slice(&entry.deletion_hash);
                    bytes.extend_from_slice(&entry.stored_seconds.to_be_bytes());
                }
                Ok(bytes)
            }
            Self::PeerList(list) => {
                if list.peers.len() > MAX_LEGACY_PEERS {
                    return Err(WireError::Oversized);
                }
                let count = u16::try_from(list.peers.len()).map_err(|_| WireError::Oversized)?;
                let mut bytes =
                    Vec::with_capacity(PEER_HEADER + list.peers.len() * LEGACY_PEER_LEN);
                bytes.extend_from_slice(&[b'L', VERSION]);
                bytes.extend_from_slice(&count.to_be_bytes());
                for peer in &list.peers {
                    bytes.extend_from_slice(peer);
                }
                Ok(bytes)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ResponseStatus {
    Ok = 0,
    GeneralError = 1,
    NoDataFound = 2,
    InvalidPacket = 3,
    InvalidHashcash = 4,
    InsufficientHashcash = 5,
    NoDiskSpace = 6,
}

impl TryFrom<u8> for ResponseStatus {
    type Error = WireError;

    fn try_from(code: u8) -> Result<Self, WireError> {
        match code {
            0 => Ok(Self::Ok),
            1 => Ok(Self::GeneralError),
            2 => Ok(Self::NoDataFound),
            3 => Ok(Self::InvalidPacket),
            4 => Ok(Self::InvalidHashcash),
            5 => Ok(Self::InsufficientHashcash),
            6 => Ok(Self::NoDiskSpace),
            _ => Err(WireError::UnsupportedStatus),
        }
    }
}

/// A wire response, not a correlated answer from an authenticated DHT peer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Response<'a> {
    pub id: RequestId,
    pub status: ResponseStatus,
    pub record: Option<DataRecord<'a>>,
}

impl<'a> Response<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self, WireError> {
        limit(bytes.len())?;
        if bytes.len() < RESPONSE_HEADER {
            return Err(WireError::InvalidLength);
        }
        if bytes[..4] != MAGIC {
            return Err(WireError::InvalidMagic);
        }
        if bytes[5] != VERSION {
            return Err(WireError::UnsupportedVersion);
        }
        if bytes[4] != b'N' {
            return Err(WireError::UnsupportedType);
        }
        let status = ResponseStatus::try_from(bytes[HEADER_LEN])?;
        let length = usize::from(u16::from_be_bytes(fixed(bytes, HEADER_LEN + 1)?));
        if bytes.len() != RESPONSE_HEADER + length {
            return Err(WireError::InvalidLength);
        }
        if status != ResponseStatus::Ok && length != 0 {
            return Err(WireError::UnexpectedPayload);
        }
        let record = if length == 0 {
            None
        } else {
            Some(DataRecord::decode(&bytes[RESPONSE_HEADER..])?)
        };
        Ok(Self {
            id: fixed(bytes, 6)?,
            status,
            record,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if self.status != ResponseStatus::Ok && self.record.is_some() {
            return Err(WireError::UnexpectedPayload);
        }
        let payload = self.record.as_ref().map(DataRecord::encode).transpose()?;
        let payload = payload.as_deref().unwrap_or_default();
        limit(RESPONSE_HEADER + payload.len())?;
        let length = u16::try_from(payload.len()).map_err(|_| WireError::Oversized)?;
        let mut bytes = Vec::with_capacity(RESPONSE_HEADER + payload.len());
        bytes.extend_from_slice(&MAGIC);
        bytes.extend_from_slice(&[b'N', VERSION]);
        bytes.extend_from_slice(&self.id);
        bytes.push(self.status as u8);
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(payload);
        Ok(bytes)
    }
}
