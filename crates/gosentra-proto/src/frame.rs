//! TCP framing: a `u32` little-endian length followed by that many bytes.

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::ProtoError;
use crate::secure::MAX_MSG;

const PREFIX_LEN: usize = 4;

/// Takes the next complete frame off `buf`, or returns `None` to wait for more
/// data. A bad length is rejected as soon as the prefix has arrived.
pub fn split_frame(buf: &mut BytesMut) -> Result<Option<Bytes>, ProtoError> {
    let Some(prefix) = buf.first_chunk::<PREFIX_LEN>() else {
        return Ok(None);
    };
    let len = u32::from_le_bytes(*prefix) as usize;
    check_len(len)?;
    if buf.len() < PREFIX_LEN + len {
        return Ok(None);
    }
    buf.advance(PREFIX_LEN);
    Ok(Some(buf.split_to(len).freeze()))
}

/// Appends `msg` to `out` as one frame. Refuses a length that [`split_frame`]
/// would, leaving `out` as it was.
pub fn write_frame(msg: &[u8], out: &mut BytesMut) -> Result<(), ProtoError> {
    check_len(msg.len())?;
    out.put_u32_le(msg.len() as u32);
    out.put_slice(msg);
    Ok(())
}

fn check_len(len: usize) -> Result<(), ProtoError> {
    if len == 0 {
        return Err(ProtoError::Malformed("zero-length frame"));
    }
    if len > MAX_MSG {
        return Err(ProtoError::TooLarge);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_for_complete_frame() {
        let mut b = BytesMut::from(&[0x05, 0, 0, 0, b'#', b'p'][..]);
        assert!(split_frame(&mut b).unwrap().is_none());
        b.extend_from_slice(b"ing");
        assert_eq!(&split_frame(&mut b).unwrap().unwrap()[..], b"#ping");
        assert!(b.is_empty());
    }

    #[test]
    fn splits_back_to_back_frames() {
        let mut b = BytesMut::new();
        write_frame(b"one", &mut b).unwrap();
        write_frame(b"three", &mut b).unwrap();
        assert_eq!(&split_frame(&mut b).unwrap().unwrap()[..], b"one");
        assert_eq!(&split_frame(&mut b).unwrap().unwrap()[..], b"three");
    }

    #[test]
    fn rejects_bad_lengths_before_buffering() {
        assert!(matches!(
            split_frame(&mut BytesMut::from(&[0u8, 0, 0, 0][..])),
            Err(ProtoError::Malformed(_))
        ));
        assert!(matches!(
            split_frame(&mut BytesMut::from(&65537u32.to_le_bytes()[..])),
            Err(ProtoError::TooLarge)
        ));
    }

    #[test]
    fn write_frame_rejects_empty_and_oversized() {
        let mut b = BytesMut::new();
        assert!(matches!(
            write_frame(b"", &mut b),
            Err(ProtoError::Malformed(_))
        ));
        assert!(matches!(
            write_frame(&vec![0; MAX_MSG + 1], &mut b),
            Err(ProtoError::TooLarge)
        ));
        assert!(b.is_empty(), "a refused message must leave no bytes");
        write_frame(&vec![0; MAX_MSG], &mut b).unwrap();
        assert_eq!(split_frame(&mut b).unwrap().unwrap().len(), MAX_MSG);
    }

    #[test]
    fn writes_little_endian_prefix() {
        let mut b = BytesMut::new();
        write_frame(b"#pong", &mut b).unwrap();
        assert_eq!(&b[..], [5, 0, 0, 0, b'#', b'p', b'o', b'n', b'g']);
    }
}
