use crate::{ChunkMeta, Error, Result};
use derse::{Deserialize, DownwardBytes, Serialize};

/// Only the ordinary replica log needs to distinguish Put from Remove.
/// Immutable V1 keeps its original bytes. Staging engines reject this keyspace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WriteIntent {
    Untagged,
    Put,
    Remove,
}

// Stored under the existing writing key in the same synchronous write.
// V1 tag | CRC32C LE | canonical ChunkMeta | 0. An older derse reader
// sees a 1- or 2-byte struct, too short even for the first u64. An old
// prepared ChunkMeta always ends with uncommitted=true, never the trailer.
const PUT: u8 = 1;
const REMOVE: u8 = 2;

fn checksum(id: &[u8], tag: u8, meta: &[u8]) -> u32 {
    let initial = crc32c::crc32c(&(id.len() as u64).to_le_bytes());
    let keyed = crc32c::crc32c_append(initial, id);
    crc32c::crc32c_append(crc32c::crc32c_append(keyed, &[tag]), meta)
}

fn invalid() -> Error {
    Error::MetaError("invalid pending write record".into())
}

// derse's length is a big-endian base-128 integer. Check both lengths
// before decoding: TinyVec reserves the declared ETag capacity up front.
fn payload(mut bytes: &[u8], trailing: usize) -> Result<&[u8]> {
    if bytes.first() == Some(&0x80) {
        return Err(invalid());
    }
    let mut length = 0usize;
    loop {
        let (&b, rest) = bytes.split_first().ok_or_else(invalid)?;
        length = length
            .checked_mul(128)
            .and_then(|v| v.checked_add(usize::from(b & 127)))
            .ok_or_else(invalid)?;
        bytes = rest;
        if b & 128 == 0 {
            break;
        }
    }
    if length.checked_add(trailing) != Some(bytes.len()) {
        return Err(invalid());
    }
    Ok(bytes)
}

impl WriteIntent {
    pub(crate) fn encode(self, id: &[u8], meta: &ChunkMeta, out: &mut DownwardBytes) -> Result<()> {
        let tag = match self {
            Self::Untagged => return meta.serialize_to(out).map_err(Error::SerializationError),
            Self::Put => PUT,
            Self::Remove => REMOVE,
        };
        if !out.is_empty() || id.is_empty() || !meta.uncommitted {
            return Err(invalid());
        }
        out.prepend([0]);
        meta.serialize_to(out).map_err(Error::SerializationError)?;
        let crc = checksum(id, tag, &out[..out.len() - 1]);
        out.prepend(crc.to_le_bytes());
        out.prepend([tag]);
        Ok(())
    }

    pub(crate) fn decode(id: &[u8], value: &[u8]) -> Result<(Self, ChunkMeta)> {
        if id.is_empty() {
            return Err(invalid());
        }
        let (intent, body) = match value.first().copied() {
            Some(tag @ (PUT | REMOVE)) => {
                let record = value.strip_suffix(&[0]).ok_or_else(invalid)?;
                let body = record.get(5..).ok_or_else(invalid)?;
                if record[1..5] != checksum(id, tag, body).to_le_bytes() {
                    return Err(invalid());
                }
                (if tag == PUT { Self::Put } else { Self::Remove }, body)
            }
            _ => (Self::Untagged, value),
        };
        // Position, four u32 fields and four u64 fields precede the ETag.
        let fields = payload(body, 0)?;
        let etag = fields.get(8 + 4 * 4 + 4 * 8..).ok_or_else(invalid)?;
        payload(etag, 1)?;
        if fields.last() != Some(&1) {
            return Err(invalid());
        }
        let meta = ChunkMeta::deserialize(body).map_err(Error::SerializationError)?;
        Ok((intent, meta))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_records_bind_operation_key_and_all_metadata() {
        let id = b"ab-chunk";
        for n in [0usize, 1, 14, 69, 70, 127, 128, 16_384] {
            let mut meta = ChunkMeta {
                uncommitted: true,
                chain_ver: u32::MAX,
                ..Default::default()
            };
            meta.etag.resize(n, 42);
            let original = meta.serialize::<DownwardBytes>().unwrap();
            let mut out = DownwardBytes::new();
            WriteIntent::Untagged.encode(id, &meta, &mut out).unwrap();
            assert_eq!(original.as_slice(), out.as_slice());
            assert_eq!(
                WriteIntent::decode(id, &out).unwrap(),
                (WriteIntent::Untagged, meta.clone())
            );
            for intent in [WriteIntent::Put, WriteIntent::Remove] {
                out.clear();
                intent.encode(id, &meta, &mut out).unwrap();
                assert_eq!(original.len() + 6, out.len());
                assert_eq!(
                    WriteIntent::decode(id, &out).unwrap(),
                    (intent, meta.clone())
                );
                assert!(ChunkMeta::deserialize(out.as_slice()).is_err());
                assert!(WriteIntent::decode(b"ab-other", &out).is_err());
                if n <= 128 {
                    let mut bytes = out.as_slice().to_vec();
                    for i in 0..bytes.len() {
                        assert!(WriteIntent::decode(id, &bytes[..i]).is_err());
                        for bit in 0..8 {
                            bytes[i] ^= 1 << bit;
                            assert!(WriteIntent::decode(id, &bytes).is_err());
                            bytes[i] ^= 1 << bit;
                        }
                    }
                    bytes.push(0);
                    assert!(WriteIntent::decode(id, &bytes).is_err());
                }
            }
        }
    }

    #[test]
    fn only_canonical_prepared_legacy_metadata_can_be_reconciled() {
        let meta = ChunkMeta {
            uncommitted: true,
            ..Default::default()
        };
        let original = meta.serialize::<DownwardBytes>().unwrap();
        let mut data = original.as_slice().to_vec();
        assert_eq!(data.len(), 59);
        let id = b"ab-key";
        for end in 0..data.len() {
            assert!(WriteIntent::decode(id, &data[..end]).is_err());
        }
        data[58] = 0;
        assert!(WriteIntent::decode(id, &data).is_err());
        data[58] = 1;
        data[57] = 127;
        assert!(WriteIntent::decode(id, &data).is_err());
        data[57] = 0;
        data.insert(0, 0x80);
        assert!(WriteIntent::decode(id, &data).is_err());
        data = original.as_slice().to_vec();
        data.splice(57..58, [0xff; 10]);
        data[0] += 9;
        assert!(WriteIntent::decode(id, &data).is_err());
        data.fill(0xff);
        assert!(WriteIntent::decode(id, &data).is_err());
    }
}
