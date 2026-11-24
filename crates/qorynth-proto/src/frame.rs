use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;

use crate::decode_exact;

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("frame payload length {length} exceeds limit {max}")]
    TooLarge { length: usize, max: usize },
    #[error("invalid postcard payload: {0}")]
    Postcard(#[from] postcard::Error),
}

/// Encode one postcard payload preceded by its length as a big-endian u32.
/// The limit applies to the payload, in bytes.
pub fn encode_frame<T: Serialize>(value: &T, max: u32) -> Result<Bytes, FrameError> {
    let payload = postcard::to_allocvec(value)?;
    if payload.len() > max as usize {
        return Err(FrameError::TooLarge {
            length: payload.len(),
            max: max as usize,
        });
    }
    let mut frame = BytesMut::new();
    frame.put_u32(payload.len() as u32);
    frame.extend_from_slice(&payload);
    Ok(frame.freeze())
}

/// Decode one frame and advance the buffer on success. An incomplete prefix or
/// payload returns Ok(None). An invalid frame returns an error without advancing.
pub fn decode_frame<T: DeserializeOwned>(
    input: &mut BytesMut,
    max: u32,
) -> Result<Option<T>, FrameError> {
    let Some(mut prefix) = input.get(..4) else {
        return Ok(None);
    };
    let length = prefix.get_u32();
    if length > max {
        return Err(FrameError::TooLarge {
            length: length as usize,
            max: max as usize,
        });
    }
    let Some(payload) = input[4..].get(..length as usize) else {
        return Ok(None);
    };
    let value = decode_exact(payload)?;
    input.advance(4 + length as usize);
    Ok(Some(value))
}
