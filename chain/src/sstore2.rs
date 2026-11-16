//! SSTORE2 chunking: proof bytes <-> code-only "data contracts".
//!
//! Runtime code of a data contract is `0x00 ++ data` (the STOP prefix makes calls no-ops).
//! Init code is the 10-byte prefix
//! `PUSH2 len; DUP1; PUSH1 0x0a; RETURNDATASIZE; CODECOPY; RETURNDATASIZE; RETURN`
//! which copies everything after itself into memory and returns it as the runtime code.

use anyhow::{Result, bail};

/// EIP-170 contract size limit.
pub const MAX_CODE: usize = 24_576;
/// Data bytes per chunk (one byte goes to the STOP prefix).
pub const MAX_CHUNK: usize = MAX_CODE - 1;

const PREFIX_LEN: usize = 10;

/// Split `data` into chunks of at most `MAX_CHUNK` bytes.
pub fn split(data: &[u8]) -> Vec<&[u8]> {
    data.chunks(MAX_CHUNK).collect()
}

/// Expected runtime code of the data contract holding `chunk`.
pub fn runtime(chunk: &[u8]) -> Vec<u8> {
    let mut code = Vec::with_capacity(chunk.len() + 1);
    code.push(0x00);
    code.extend_from_slice(chunk);
    code
}

/// Contract-creation init code that deploys `chunk` as a data contract.
pub fn initcode(chunk: &[u8]) -> Vec<u8> {
    assert!(chunk.len() <= MAX_CHUNK, "chunk too large");
    let n = (chunk.len() + 1) as u16;
    let mut code = Vec::with_capacity(PREFIX_LEN + n as usize);
    code.extend_from_slice(&[0x61, (n >> 8) as u8, n as u8, 0x80, 0x60, 0x0a, 0x3d, 0x39, 0x3d, 0xf3]);
    code.extend_from_slice(&runtime(chunk));
    code
}

/// Data bytes stored in a data contract's runtime code.
pub fn decode(code: &[u8]) -> Result<&[u8]> {
    match code.split_first() {
        Some((0x00, data)) if !data.is_empty() => Ok(data),
        _ => bail!("not an SSTORE2 data contract ({} code bytes)", code.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_sizes() {
        let data = vec![7u8; 345_816];
        let parts = split(&data);
        assert_eq!(parts.len(), 15);
        assert!(parts.iter().all(|p| p.len() <= MAX_CHUNK));
        assert_eq!(parts.concat(), data);
    }

    #[test]
    fn initcode_layout() {
        let chunk = [1u8, 2, 3];
        let init = initcode(&chunk);
        assert_eq!(&init[..3], &[0x61, 0x00, 0x04]);
        assert_eq!(&init[PREFIX_LEN..], &[0, 1, 2, 3]);
        assert_eq!(decode(&init[PREFIX_LEN..]).unwrap(), &chunk);
        let full = initcode(&vec![9u8; MAX_CHUNK]);
        assert_eq!(full.len() - PREFIX_LEN, MAX_CODE);
    }

    #[test]
    fn decode_rejects_non_data() {
        assert!(decode(&[]).is_err());
        assert!(decode(&[0x00]).is_err());
        assert!(decode(&[0x60, 0x00]).is_err());
    }
}
