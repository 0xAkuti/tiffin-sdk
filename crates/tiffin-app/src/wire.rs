//! The Tiffin app ABI: names, opcodes and the byte layouts of the pages an app lends to the key
//! service and the USB router (`docs/app-abi.md`). Fixed layouts, little-endian, so neither side
//! needs a serializer. This module has no syscalls and is tested on the host.

/// xous-names name of the key service.
pub const KEYS_SERVER: &str = "_Keystore server_";
/// xous-names name of the USB service, which carries the router.
pub const USB_SERVER: &str = "_Xous USB device driver_";

/// Key service opcodes (lent page, `PAGE` bytes).
pub const OP_WHOAMI: usize = 8192;
pub const OP_X25519_PUBLIC: usize = 8193;
pub const OP_X25519_AGREE: usize = 8194;
pub const OP_SEAL: usize = 8197;
pub const OP_UNSEAL: usize = 8198;
/// USB router opcodes (lent page, `PAGE` bytes).
pub const OP_FRAME_LISTEN: usize = 1280;
pub const OP_FRAME_REPLY: usize = 1281;

/// Every request lends one page of this size.
pub const PAGE: usize = 4096;

/// Longest frame payload in either direction.
pub const MAX_PAYLOAD: usize = 2048;
/// Longest secret `seal` takes.
pub const MAX_SEAL_PLAINTEXT: usize = 256;
/// A sealed blob is this much longer than its secret: version (1), nonce (12), tag (16).
pub const SEAL_OVERHEAD: usize = 1 + 12 + 16;
/// Longest purpose label.
pub const MAX_PURPOSE: usize = 32;
/// Longest app id.
pub const MAX_APP_ID: usize = tiffin_manifest::MAX_APP_ID;

fn u32_at(b: &[u8], off: usize) -> u32 { u32::from_le_bytes(b[off..off + 4].try_into().unwrap()) }

/// True for 1-32 bytes of `[a-z0-9._-]`.
pub fn valid_purpose(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= MAX_PURPOSE
        && p.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'_' || c == b'-')
}

/// Result word of key operations.
pub const KEY_OK: u32 = 0;
pub const KEY_NO_IDENTITY: u32 = 1;
pub const KEY_NO_PERMISSION: u32 = 2;
pub const KEY_BAD_INPUT: u32 = 3;
pub const KEY_NOT_READY: u32 = 4;
/// The client's initial value: the key service did not answer.
pub const KEY_NO_ANSWER: u32 = 0xffff_ffff;

/// `OP_WHOAMI` page: status u8, app_id_len u8, 2 zero bytes, app_version u32,
/// permissions u32, identity[32], code_hash[64], app_id[64], dev_pubkey[32].
pub mod whoami {
    pub const LEN: usize = 204;
    pub const STATUS_UNKNOWN: u8 = 0;
    pub const STATUS_VERIFIED: u8 = 1;
    pub const STATUS_NO_MANIFEST: u8 = 2;
    pub const STATUS_BAD_MANIFEST: u8 = 3;
}

/// Key operation page (`OP_X25519_*`): result u32, purpose_len u32, purpose[32], input[32],
/// output[32].
pub mod key_op {
    pub const LEN: usize = 104;

    pub fn request(page: &mut [u8], purpose: &[u8], input: &[u8; 32]) {
        page[..LEN].fill(0);
        page[0..4].copy_from_slice(&super::KEY_NO_ANSWER.to_le_bytes());
        let n = purpose.len().min(super::MAX_PURPOSE);
        page[4..8].copy_from_slice(&(n as u32).to_le_bytes());
        page[8..8 + n].copy_from_slice(&purpose[..n]);
        page[40..72].copy_from_slice(input);
    }

    pub fn result(page: &[u8]) -> (u32, [u8; 32]) { (super::u32_at(page, 0), page[72..104].try_into().unwrap()) }
}

/// Seal page (`OP_SEAL` / `OP_UNSEAL`): result u32, purpose_len u32, purpose[32], data_len u32,
/// data (plaintext or blob, up to `MAX_SEAL_PLAINTEXT + SEAL_OVERHEAD`).
pub mod seal_op {
    pub const DATA: usize = 44;
    pub const LEN: usize = DATA + super::MAX_SEAL_PLAINTEXT + super::SEAL_OVERHEAD;

    pub fn request(page: &mut [u8], purpose: &[u8], data: &[u8]) {
        page[..LEN].fill(0);
        page[0..4].copy_from_slice(&super::KEY_NO_ANSWER.to_le_bytes());
        let n = purpose.len().min(super::MAX_PURPOSE);
        page[4..8].copy_from_slice(&(n as u32).to_le_bytes());
        page[8..8 + n].copy_from_slice(&purpose[..n]);
        let d = data.len().min(LEN - DATA);
        page[40..44].copy_from_slice(&(d as u32).to_le_bytes());
        page[DATA..DATA + d].copy_from_slice(&data[..d]);
    }

    pub fn result(page: &[u8]) -> (u32, &[u8]) {
        let d = (super::u32_at(page, 40) as usize).min(LEN - DATA);
        (super::u32_at(page, 0), &page[DATA..DATA + d])
    }
}

/// Frame page (`OP_FRAME_LISTEN` / `OP_FRAME_REPLY`): status u32, payload_len u32, seq u32,
/// 20 zero bytes, payload.
pub mod frame {
    pub const PAYLOAD: usize = 32;
    /// Listen answer: a frame arrived.
    pub const FRAME: u32 = 0;
    /// The client's initial value; still set if the router refused (no `usb-frames`).
    pub const REFUSED: u32 = 1;
    /// Another thread of this app is already listening.
    pub const BUSY: u32 = 2;
    /// Reply status: the app answered.
    pub const REPLY_OK: u32 = 0;
    /// Reply status: the host gets `err app`.
    pub const REPLY_ERR: u32 = 1;

    pub fn write(p: &mut [u8], status: u32, seq: u32, payload: &[u8]) {
        let n = payload.len().min(super::MAX_PAYLOAD);
        p[..PAYLOAD + n].fill(0);
        p[0..4].copy_from_slice(&status.to_le_bytes());
        p[4..8].copy_from_slice(&(n as u32).to_le_bytes());
        p[8..12].copy_from_slice(&seq.to_le_bytes());
        p[PAYLOAD..PAYLOAD + n].copy_from_slice(&payload[..n]);
    }

    /// (status, seq, payload), or None if the length is out of range.
    pub fn read(p: &[u8]) -> Option<(u32, u32, &[u8])> {
        let n = super::u32_at(p, 4) as usize;
        if n > super::MAX_PAYLOAD {
            return None;
        }
        Some((super::u32_at(p, 0), super::u32_at(p, 8), p.get(PAYLOAD..PAYLOAD + n)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_op_layout() {
        let mut p = [0xaau8; PAGE];
        key_op::request(&mut p, b"age", &[7; 32]);
        assert_eq!(&p[0..4], &[0xff; 4]);
        assert_eq!(&p[4..8], &3u32.to_le_bytes());
        assert_eq!(&p[8..11], b"age");
        assert!(p[11..40].iter().all(|&b| b == 0));
        assert_eq!(&p[40..72], &[7; 32]);
        assert!(p[72..104].iter().all(|&b| b == 0));
        assert_eq!(p[104], 0xaa, "the request writes only its own bytes");
        p[0..4].copy_from_slice(&0u32.to_le_bytes());
        p[72..104].copy_from_slice(&[9; 32]);
        assert_eq!(key_op::result(&p), (KEY_OK, [9; 32]));
    }

    #[test]
    fn seal_op_layout() {
        let mut p = [0u8; PAGE];
        seal_op::request(&mut p, b"totp", b"secret");
        assert_eq!(&p[4..8], &4u32.to_le_bytes());
        assert_eq!(&p[8..12], b"totp");
        assert_eq!(&p[40..44], &6u32.to_le_bytes());
        assert_eq!(&p[44..50], b"secret");
        assert_eq!(seal_op::LEN, 329);
        p[40..44].copy_from_slice(&10_000u32.to_le_bytes());
        assert_eq!(seal_op::result(&p).1.len(), seal_op::LEN - seal_op::DATA, "length is clamped");
    }

    #[test]
    fn frame_layout() {
        let mut p = [0u8; PAGE];
        frame::write(&mut p, frame::REPLY_ERR, 0x0102_0304, b"hi");
        assert_eq!(&p[0..12], &[1, 0, 0, 0, 2, 0, 0, 0, 4, 3, 2, 1]);
        assert_eq!(&p[32..34], b"hi");
        assert_eq!(frame::read(&p), Some((1, 0x0102_0304, &b"hi"[..])));
        p[4..8].copy_from_slice(&(MAX_PAYLOAD as u32 + 1).to_le_bytes());
        assert_eq!(frame::read(&p), None);
    }

    #[test]
    fn purposes() {
        assert!(valid_purpose("age"));
        assert!(valid_purpose("a.b_c-1"));
        assert!(!valid_purpose(""));
        assert!(!valid_purpose("Age"));
        assert!(!valid_purpose(&"x".repeat(33)));
    }
}
