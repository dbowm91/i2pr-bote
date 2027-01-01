use std::fmt;

use super::{DhtKey, HEADER_LEN, MAGIC, MAX_DATAGRAM, RequestId, VERSION, WireError};

const EMAIL_DELETE_LEN: usize = HEADER_LEN + 64;

/// Opaque claimed deletion token. This codec does not validate authorization.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct DeletionToken([u8; 32]);

impl DeletionToken {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for DeletionToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DeletionToken([redacted])")
    }
}

/// Unverified legacy v4 encrypted-email deletion request (type D).
/// Decoding never authorizes or performs a deletion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EmailDeleteRequest {
    pub id: RequestId,
    pub key: DhtKey,
    pub token: DeletionToken,
}

impl EmailDeleteRequest {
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
        if bytes[4] != b'D' {
            return Err(WireError::UnsupportedType);
        }
        if bytes.len() != EMAIL_DELETE_LEN {
            return Err(WireError::InvalidLength);
        }

        Ok(Self {
            id: bytes[6..HEADER_LEN]
                .try_into()
                .map_err(|_| WireError::InvalidLength)?,
            key: bytes[HEADER_LEN..HEADER_LEN + 32]
                .try_into()
                .map_err(|_| WireError::InvalidLength)?,
            token: DeletionToken::from_bytes(
                bytes[HEADER_LEN + 32..]
                    .try_into()
                    .map_err(|_| WireError::InvalidLength)?,
            ),
        })
    }

    pub fn encode(self) -> [u8; EMAIL_DELETE_LEN] {
        let mut bytes = [0; EMAIL_DELETE_LEN];
        bytes[..4].copy_from_slice(&MAGIC);
        bytes[4] = b'D';
        bytes[5] = VERSION;
        bytes[6..HEADER_LEN].copy_from_slice(&self.id);
        bytes[HEADER_LEN..HEADER_LEN + 32].copy_from_slice(&self.key);
        bytes[HEADER_LEN + 32..].copy_from_slice(self.token.as_bytes());
        bytes
    }
}
