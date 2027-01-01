use std::fmt;

mod deletion;
mod records;
pub use deletion::{DeletionToken, EmailDeleteRequest};
pub use records::{
    DataRecord, EncryptedEmail, Index, IndexEntry, LEGACY_PEER_LEN, MAX_LEGACY_PEERS, PeerList,
    Response, ResponseStatus,
};

const MAGIC: [u8; 4] = [0x6d, 0x30, 0x52, 0xe9];
const VERSION: u8 = 4;
const HEADER_LEN: usize = 38;
pub const MAX_DATAGRAM: usize = 10 * 1024;

pub type RequestId = [u8; 32];
pub type DhtKey = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordKind {
    EncryptedEmail,
    Index,
}

impl RecordKind {
    fn code(self) -> u8 {
        match self {
            Self::EncryptedEmail => b'E',
            Self::Index => b'I',
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request {
    FindClosePeers {
        id: RequestId,
        key: DhtKey,
    },
    Retrieve {
        id: RequestId,
        kind: RecordKind,
        key: DhtKey,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireError {
    Oversized,
    InvalidLength,
    InvalidMagic,
    UnsupportedVersion,
    UnsupportedType,
    UnsupportedRecord,
    UnsupportedStatus,
    UnexpectedPayload,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Oversized => "datagram exceeds the legacy compatibility limit",
            Self::InvalidLength => "unexpected datagram length",
            Self::InvalidMagic => "invalid communication packet prefix",
            Self::UnsupportedVersion => "unsupported protocol version",
            Self::UnsupportedType => "unsupported communication packet type",
            Self::UnsupportedRecord => "unsupported record type",
            Self::UnsupportedStatus => "unsupported response status",
            Self::UnexpectedPayload => "unexpected response payload",
        })
    }
}

impl std::error::Error for WireError {}

impl Request {
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() > MAX_DATAGRAM {
            return Err(WireError::Oversized);
        }
        if bytes.len() < HEADER_LEN {
            return Err(WireError::InvalidLength);
        }
        if bytes[..4] != MAGIC {
            return Err(WireError::InvalidMagic);
        }
        if bytes[5] != VERSION {
            return Err(WireError::UnsupportedVersion);
        }
        let id = bytes[6..HEADER_LEN]
            .try_into()
            .map_err(|_| WireError::InvalidLength)?;
        match bytes[4] {
            b'F' => {
                let key = bytes[HEADER_LEN..]
                    .try_into()
                    .map_err(|_| WireError::InvalidLength)?;
                Ok(Self::FindClosePeers { id, key })
            }
            b'Q' => {
                let body = &bytes[HEADER_LEN..];
                if body.len() != 33 {
                    return Err(WireError::InvalidLength);
                }
                let kind = match body[0] {
                    b'E' => RecordKind::EncryptedEmail,
                    b'I' => RecordKind::Index,
                    _ => return Err(WireError::UnsupportedRecord),
                };
                let key = body[1..].try_into().map_err(|_| WireError::InvalidLength)?;
                Ok(Self::Retrieve { id, kind, key })
            }
            _ => Err(WireError::UnsupportedType),
        }
    }

    pub fn encode(self) -> Vec<u8> {
        let (code, id, record, key) = match self {
            Self::FindClosePeers { id, key } => (b'F', id, None, key),
            Self::Retrieve { id, kind, key } => (b'Q', id, Some(kind.code()), key),
        };
        let mut bytes = Vec::with_capacity(HEADER_LEN + 32 + usize::from(record.is_some()));
        bytes.extend_from_slice(&MAGIC);
        bytes.extend_from_slice(&[code, VERSION]);
        bytes.extend_from_slice(&id);
        if let Some(record) = record {
            bytes.push(record);
        }
        bytes.extend_from_slice(&key);
        bytes
    }
}
