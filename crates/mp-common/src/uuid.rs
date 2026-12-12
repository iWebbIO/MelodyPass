use std::fmt;
use std::str::FromStr;

use rand::RngCore;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha1::{Digest, Sha1};

use crate::error::{MpError, Result};

/// 16-byte UUID with full Xray-core `uuid.ParseString` compatibility
/// (including deterministic UUIDv5 mapping for 1..=30 byte arbitrary strings).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct XrayUuid([u8; 16]);

impl XrayUuid {
    pub const NIL: Self = Self([0u8; 16]);

    /// Generate a random UUIDv4.
    pub fn new_v4() -> Self {
        let mut bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut bytes);
        bytes[6] = (bytes[6] & 0x0f) | (4 << 4);
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Self(bytes)
    }

    /// Construct from raw 16 bytes.
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Parse from a byte slice (must be length 16).
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        if slice.len() != 16 {
            return Err(MpError::InvalidUuid(format!(
                "expected 16 bytes, got {}",
                slice.len()
            )));
        }
        let mut arr = [0u8; 16];
        arr.copy_from_slice(slice);
        Ok(Self(arr))
    }

    /// Parse a UUID string using Xray-core's exact rules:
    /// - 1..=30 bytes: deterministic UUIDv5 using nil namespace (`SHA1([0;16] || input)`).
    /// - 32..=36 bytes: standard hex UUID (with or without dashes).
    pub fn parse(input: &str) -> Result<Self> {
        let text = input.as_bytes();
        let len = text.len();
        if !(32..=36).contains(&len) {
            if len == 0 || len > 30 {
                return Err(MpError::InvalidUuid(input.to_string()));
            }
            let mut hasher = Sha1::new();
            hasher.update([0u8; 16]);
            hasher.update(text);
            let digest = hasher.finalize();
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&digest[..16]);
            bytes[6] = (bytes[6] & 0x0f) | (5 << 4);
            bytes[8] = (bytes[8] & 0x3f) | 0x80;
            return Ok(Self(bytes));
        }

        const BYTE_GROUPS: [usize; 5] = [8, 4, 4, 4, 12];
        let mut out = [0u8; 16];
        let mut rest = text;
        let mut offset = 0usize;

        for group in BYTE_GROUPS {
            if rest.first() == Some(&b'-') {
                rest = &rest[1..];
            }
            if rest.len() < group {
                return Err(MpError::InvalidUuid(input.to_string()));
            }
            let nbytes = group / 2;
            hex::decode_to_slice(&rest[..group], &mut out[offset..offset + nbytes])
                .map_err(|_| MpError::InvalidUuid(input.to_string()))?;
            rest = &rest[group..];
            offset += nbytes;
        }
        Ok(Self(out))
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for XrayUuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}-{}-{}-{}-{}",
            hex::encode(&self.0[0..4]),
            hex::encode(&self.0[4..6]),
            hex::encode(&self.0[6..8]),
            hex::encode(&self.0[8..10]),
            hex::encode(&self.0[10..16]),
        )
    }
}

impl fmt::Debug for XrayUuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "XrayUuid({})", self)
    }
}

impl FromStr for XrayUuid {
    type Err = MpError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl Serialize for XrayUuid {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for XrayUuid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_standard_uuid_roundtrip() {
        let s = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let u = XrayUuid::parse(s).unwrap();
        assert_eq!(u.to_string(), s);
    }

    #[test]
    fn test_xray_uuidv5_mapping() {
        // Matches `xray uuid -i "example"`
        let u = XrayUuid::parse("example").unwrap();
        assert_eq!(u.to_string(), "feb54431-301b-52bb-a6dd-e1e93e81bb9e");
    }
}
