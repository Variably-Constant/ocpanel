//! The DER that ocpanel reads and writes by hand: one element at a time,
//! with a definite length of up to four bytes.

use zeroize::Zeroizing;

pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const OBJECT_IDENTIFIER: u8 = 0x06;
pub const SEQUENCE: u8 = 0x30;

/// A DER element's tag, its contents, all of its bytes, and the bytes after
/// it.
pub type Element<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

/// The DER element at the start of `der`.
pub fn element(der: &[u8]) -> Option<Element<'_>> {
    let (&tag, after_tag) = der.split_first()?;
    let (&first, after_first) = after_tag.split_first()?;
    let (length, body) = match first {
        0x00..=0x7f => (usize::from(first), after_first),
        0x81..=0x84 => {
            let (bytes, body) = after_first.split_at_checked(usize::from(first & 0x7f))?;
            let length = bytes
                .iter()
                .fold(0, |length: usize, byte| (length << 8) | usize::from(*byte));
            (length, body)
        }
        _unsupported => return None,
    };
    let (contents, rest) = body.split_at_checked(length)?;
    Some((tag, contents, &der[..der.len() - rest.len()], rest))
}

/// `contents` as one DER element tagged `tag`.
pub fn encode(tag: u8, contents: &[u8]) -> Zeroizing<Vec<u8>> {
    let length = contents.len().to_be_bytes();
    let zeros = length.iter().take_while(|byte| **byte == 0).count();
    let significant = &length[zeros..];
    let mut out = Zeroizing::new(Vec::with_capacity(2 + significant.len() + contents.len()));
    out.push(tag);
    match significant {
        [] => out.push(0),
        [short] if *short < 0x80 => out.push(*short),
        long => {
            out.push(0x80 | long.len() as u8);
            out.extend_from_slice(long);
        }
    }
    out.extend_from_slice(contents);
    out
}
