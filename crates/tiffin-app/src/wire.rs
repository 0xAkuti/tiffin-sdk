//! The Tiffin app ABI: names, opcodes and the byte layouts of the pages an app lends to the key
//! service and the USB router (`docs/app-abi.md`). Fixed layouts, little-endian, so neither side
//! needs a serializer. This module has no syscalls and is tested on the host.

/// xous-names name of the key service.
pub const KEYS_SERVER: &str = "_Keystore server_";
/// xous-names name of the USB service, which carries the router.
pub const USB_SERVER: &str = "_Xous USB device driver_";

/// xous-names name of the Keccak service, in firmware that has it.
pub const KECCAK_SERVER: &str = "_Tiffin Keccak_";
/// Opcode: as many states as the message's `valid` says are permuted in the lent memory,
/// and the first `offset` lanes of each are the result.
pub const OP_KECCAK: usize = 0;
/// Most states in one request.
pub const MAX_KECCAK: usize = 512;
/// Keccak service, newer firmware: chains of hashes (`docs/app-abi.md`).
pub const OP_KECCAK_CHAINS: usize = 1;
/// Lanes of the head in front of the chains' jobs, lanes of a job, and most hashes of a chain.
pub const KECCAK_HEAD: usize = 64;
pub const KECCAK_JOB: usize = 6;
pub const MAX_KECCAK_STEPS: usize = 4;
/// Most chains of one request.
pub const MAX_KECCAK_JOBS: usize = 1024;
/// Keccak service, firmware 2026.12.15.1 on: chains of hashes of 20-byte nodes (`docs/app-abi.md`).
pub const OP_KECCAK_CHAINS_20: usize = 2;

/// Key service opcodes (lent page, `PAGE` bytes).
pub const OP_WHOAMI: usize = 8192;
pub const OP_X25519_PUBLIC: usize = 8193;
pub const OP_X25519_AGREE: usize = 8194;
pub const OP_SEAL: usize = 8197;
pub const OP_UNSEAL: usize = 8198;
pub const OP_P256_PUBLIC: usize = 8202;
pub const OP_P256_SIGN: usize = 8203;
pub const OP_RANDOM: usize = 8204;
/// The app's records on the device (layout in [`data`]).
pub const OP_DATA: usize = 8205;
/// Keys of the device's BIP39 seed at the app's wallet paths, used inside the key service
/// (layout in [`wallet_op`]). 8206 handed out the node itself, on firmware before 2026.12.12.4.
pub const OP_WALLET: usize = 8207;
/// USB router opcodes (lent page, `PAGE` bytes).
pub const OP_FRAME_LISTEN: usize = 1280;
pub const OP_FRAME_REPLY: usize = 1281;
/// User presence (lent page, `PAGE` bytes; layout in [`hid`]). 1283, 1284, 1289 and 1290 were
/// the FIDO and Ledger interfaces of firmware before 2026.12.13.3, now [`OP_USB_RECV`] and
/// [`OP_USB_SEND`].
pub const OP_PRESENCE_WAIT: usize = 1285;
/// The USB interfaces the app declares (lent page, layout in [`port`]): reports on a HID
/// interface or the Ledger channel, by the declaration's index.
pub const OP_USB_RECV: usize = 1291;
pub const OP_USB_SEND: usize = 1292;
/// The app's smart card applets (lent page, layout in [`port`]): the next command APDU for
/// one of them, and the response to it.
pub const OP_APDU_RECV: usize = 1293;
pub const OP_APDU_REPLY: usize = 1294;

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
/// permissions u32, identity[32], code_hash[64], app_id[64], dev_pubkey[32], origin u8.
pub mod whoami {
    pub const LEN: usize = 205;
    pub const STATUS_UNKNOWN: u8 = 0;
    pub const STATUS_VERIFIED: u8 = 1;
    pub const STATUS_NO_MANIFEST: u8 = 2;
    pub const STATUS_BAD_MANIFEST: u8 = 3;
    /// After the identity: how the device's master was made (Tiffin docs/recovery.md).
    pub const ORIGIN: usize = 204;
    pub const ORIGIN_NONE: u8 = 0;
    pub const ORIGIN_GENERATED: u8 = 2;
    pub const ORIGIN_IMPORTED: u8 = 3;
    pub const ORIGIN_NO_WORDS: u8 = 4;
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

/// `OP_P256_PUBLIC` / `OP_P256_SIGN` page: result u32, purpose_len u32, purpose[32],
/// input[32], digest[32], output[64] (x || y, or r || s).
pub mod p256_op {
    pub const LEN: usize = 168;

    pub fn request(page: &mut [u8], purpose: &[u8], input: &[u8; 32], digest: &[u8; 32]) {
        super::key_op::request(page, purpose, input);
        page[72..104].copy_from_slice(digest);
        page[104..LEN].fill(0);
    }

    pub fn result(page: &[u8]) -> (u32, [u8; 64]) { (super::u32_at(page, 0), page[104..LEN].try_into().unwrap()) }
}

/// `OP_RANDOM` page: result u32, 32 random bytes.
pub mod random_op {
    pub const LEN: usize = 36;

    pub fn request(page: &mut [u8]) {
        page[..LEN].fill(0);
        page[0..4].copy_from_slice(&super::KEY_NO_ANSWER.to_le_bytes());
    }

    pub fn result(page: &[u8]) -> (u32, [u8; 32]) { (super::u32_at(page, 0), page[4..36].try_into().unwrap()) }
}

/// `OP_WALLET` page: result u32 at 0, curve u8 at 4 (`tiffin_manifest::Curve`), depth u8 at 5,
/// op u8 at 6, input length u8 at 7, the path's indexes u32 from 8 ([`wallet_op::MAX_DEPTH`], with
/// the hardened bit where hardened), the input at [`wallet_op::INPUT`], the output at
/// [`wallet_op::OUTPUT`].
///
/// | Op | Input | Output |
/// | --- | --- | --- |
/// | 1 public | - | public key (65, SEC1 uncompressed), chain code (32) |
/// | 2 ECDSA | hash (32) | r, s (64, low s, RFC 6979 nonce), recovery id u8 |
/// | 3 BIP340 | message (32), aux random (32) | signature (64) |
/// | 4 ECDH | peer public key (32 x-only, 33 or 65 SEC1) | x of the shared point (32) |
pub mod wallet_op {
    /// Most steps of a path.
    pub const MAX_DEPTH: usize = 10;
    pub const PUBLIC: u8 = 1;
    pub const SIGN_ECDSA: u8 = 2;
    pub const SIGN_SCHNORR: u8 = 3;
    pub const ECDH: u8 = 4;
    pub const INPUT: usize = 8 + 4 * MAX_DEPTH;
    pub const MAX_INPUT: usize = 65;
    pub const OUTPUT: usize = INPUT + MAX_INPUT;
    pub const MAX_OUTPUT: usize = 97;
    pub const LEN: usize = OUTPUT + MAX_OUTPUT;

    /// `path`: at most [`MAX_DEPTH`] indexes; `input`: at most [`MAX_INPUT`] bytes.
    pub fn request(page: &mut [u8], curve: u8, op: u8, path: &[u32], input: &[u8]) {
        page[..LEN].fill(0);
        page[0..4].copy_from_slice(&super::KEY_NO_ANSWER.to_le_bytes());
        page[4] = curve;
        page[5] = path.len().min(MAX_DEPTH) as u8;
        page[6] = op;
        let n = input.len().min(MAX_INPUT);
        page[7] = n as u8;
        for (i, ix) in path.iter().take(MAX_DEPTH).enumerate() {
            page[8 + 4 * i..12 + 4 * i].copy_from_slice(&ix.to_le_bytes());
        }
        page[INPUT..INPUT + n].copy_from_slice(&input[..n]);
    }

    pub fn result(page: &[u8]) -> (u32, [u8; MAX_OUTPUT]) {
        (super::u32_at(page, 0), page[OUTPUT..LEN].try_into().unwrap())
    }
}

/// `OP_DATA` page (`docs/app-abi.md`): result u32 at 0, op u8 at 4, record id u16 at 6,
/// length u16 at 8, data at 16. `LIST` answers ids (u16 each); `ROOM` answers the records the
/// app can still add (u16) and [`data::MAX_RECORD`] (u16).
pub mod data {
    /// Largest record.
    pub const MAX_RECORD: usize = 432;
    pub const DATA: usize = 16;
    pub const LEN: usize = DATA + MAX_RECORD;

    pub const READ: u8 = 1;
    pub const WRITE: u8 = 2;
    pub const DELETE: u8 = 3;
    pub const LIST: u8 = 4;
    pub const ROOM: u8 = 5;

    pub const OK: u32 = 0;
    pub const NO_IDENTITY: u32 = 1;
    pub const NO_PERMISSION: u32 = 2;
    pub const BAD_INPUT: u32 = 3;
    pub const NOT_READY: u32 = 4;
    pub const NOT_FOUND: u32 = 5;
    pub const FULL: u32 = 6;
    pub const WRITE_FAILED: u32 = 7;

    pub fn request(page: &mut [u8], op: u8, id: u16, data: &[u8]) {
        page[..LEN].fill(0);
        page[0..4].copy_from_slice(&super::KEY_NO_ANSWER.to_le_bytes());
        page[4] = op;
        page[6..8].copy_from_slice(&id.to_le_bytes());
        let n = data.len().min(MAX_RECORD);
        page[8..10].copy_from_slice(&(n as u16).to_le_bytes());
        page[DATA..DATA + n].copy_from_slice(&data[..n]);
    }

    pub fn result(page: &[u8]) -> (u32, &[u8]) {
        let n = (u16::from_le_bytes([page[8], page[9]]) as usize).min(MAX_RECORD);
        (super::u32_at(page, 0), &page[DATA..DATA + n])
    }
}

/// Presence page (`OP_PRESENCE_WAIT`): code u32, arg u32,
/// report[64]. `arg` is a timeout in ms (0 answers at once, `u32::MAX` waits
/// for ever; `OP_PRESENCE_WAIT`: at most 30 s).
pub mod hid {
    pub const REPORT: usize = 64;
    pub const DATA: usize = 8;
    pub const LEN: usize = DATA + REPORT;
    /// The client's initial value; still set if the service refused the request.
    pub const WAIT: u32 = 0;
    pub const OK: u32 = 1;
    pub const TIMEOUT: u32 = 2;
    /// No `user-presence`, not an interface this app was given at boot, or the app is being
    /// unloaded.
    pub const DENIED: u32 = 3;
    /// USB is not connected (for example, PROG is held down).
    pub const HANGUP: u32 = 4;
    /// Another app is waiting for a press.
    pub const BUSY: u32 = 5;
    /// The owner refused on the device: a touch of the refuse pad, PC1 on a Dabao (`wait_for_press`).
    pub const REFUSED: u32 = 6;
    /// `OP_PRESENCE_WAIT` flag, report[0]: a touch window may cover this wait
    /// (`App::wait_for_touch_or_window`).
    pub const WAIT_WINDOW: u8 = 1;
    /// How an `OK` presence answer came (report[0]); report[4..8]: ms left in the window.
    pub const HOW_TOUCH: u8 = 0;
    pub const HOW_OPENED: u8 = 1;
    pub const HOW_WINDOW: u8 = 2;

    pub fn write(p: &mut [u8], code: u32, arg: u32, report: Option<&[u8; REPORT]>) {
        p[..LEN].fill(0);
        p[0..4].copy_from_slice(&code.to_le_bytes());
        p[4..8].copy_from_slice(&arg.to_le_bytes());
        if let Some(r) = report {
            p[DATA..LEN].copy_from_slice(r);
        }
    }

    pub fn read(p: &[u8]) -> (u32, [u8; REPORT]) { (super::u32_at(p, 0), p[DATA..LEN].try_into().unwrap()) }
}

/// Port page (`OP_USB_*`, `OP_APDU_*`): code u32 (as [`hid`], and [`port::TOO_LONG`], [`port::NEEDS_TOUCH`]), arg u32
/// (a receive's timeout in ms: 0 answers at once, `u32::MAX` waits for ever), index u16 (the
/// declaration: which `[[package.metadata.tiffin.usb]]` table, counted from 0), len u16, data.
/// A received APDU comes with the index of the applet the computer selected.
pub mod port {
    pub const INDEX: usize = 8;
    pub const DATA: usize = 12;
    /// Most bytes of a report or an APDU, either way: a short APDU's 261 command bytes or 258
    /// response bytes fit.
    pub const MAX_DATA: usize = 512;
    pub const LEN: usize = DATA + MAX_DATA;
    /// A report longer than the interface's, or an APDU longer than `MAX_DATA`.
    pub const TOO_LONG: u32 = 7;
    /// A keyboard or mouse report that acts on the computer, with no touch for it.
    pub const NEEDS_TOUCH: u32 = 8;

    pub fn write(p: &mut [u8], code: u32, arg: u32, index: u16, data: &[u8]) {
        let n = data.len().min(MAX_DATA);
        p[..LEN].fill(0);
        p[0..4].copy_from_slice(&code.to_le_bytes());
        p[4..8].copy_from_slice(&arg.to_le_bytes());
        p[INDEX..INDEX + 2].copy_from_slice(&index.to_le_bytes());
        p[INDEX + 2..DATA].copy_from_slice(&(n as u16).to_le_bytes());
        p[DATA..DATA + n].copy_from_slice(&data[..n]);
    }

    /// Code, arg, index and data (its length capped at `MAX_DATA`).
    pub fn read(p: &[u8]) -> (u32, u32, u16, &[u8]) {
        let n = (u16::from_le_bytes([p[INDEX + 2], p[INDEX + 3]]) as usize).min(MAX_DATA);
        (super::u32_at(p, 0), super::u32_at(p, 4), u16::from_le_bytes([p[INDEX], p[INDEX + 1]]), &p[DATA..DATA + n])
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
    fn port_layout() {
        let mut p = [0xAAu8; 600];
        port::write(&mut p, hid::WAIT, 2000, 3, &[1, 2, 3]);
        assert_eq!(&p[..16], &[0, 0, 0, 0, 0xD0, 7, 0, 0, 3, 0, 3, 0, 1, 2, 3, 0]);
        assert_eq!(port::read(&p), (hid::WAIT, 2000, 3, &[1u8, 2, 3][..]));
        assert_eq!(p[port::LEN], 0xAA);
        // a length past the page is capped
        p[10..12].copy_from_slice(&9999u16.to_le_bytes());
        assert_eq!(port::read(&p).3.len(), port::MAX_DATA);
    }

    #[test]
    fn hid_and_p256_layouts() {
        let mut p = [0xAAu8; 200];
        hid::write(&mut p, hid::WAIT, 1500, Some(&[7; 64]));
        assert_eq!(&p[0..8], &[0, 0, 0, 0, 0xDC, 0x05, 0, 0]);
        assert_eq!(hid::read(&p), (hid::WAIT, [7; 64]));
        assert_eq!(p[hid::LEN], 0xAA);

        p256_op::request(&mut p, b"fido", &[1; 32], &[2; 32]);
        assert_eq!(&p[4..8], &4u32.to_le_bytes());
        assert_eq!(&p[8..12], b"fido");
        assert_eq!(&p[40..72], &[1; 32]);
        assert_eq!(&p[72..104], &[2; 32]);
        assert_eq!(p256_op::result(&p), (KEY_NO_ANSWER, [0; 64]));

        random_op::request(&mut p);
        assert_eq!(random_op::result(&p), (KEY_NO_ANSWER, [0; 32]));
    }

    #[test]
    fn data_layout() {
        let mut p = [0xaau8; PAGE];
        data::request(&mut p, data::WRITE, 0x0102, b"rec");
        assert_eq!(&p[0..4], &[0xff; 4]);
        assert_eq!(p[4], 2);
        assert_eq!(&p[6..8], &[2, 1]);
        assert_eq!(&p[8..10], &[3, 0]);
        assert_eq!(&p[16..19], b"rec");
        assert_eq!(p[data::LEN], 0xaa);
        assert_eq!(data::result(&p), (KEY_NO_ANSWER, &b"rec"[..]));
        // the device's slots hold 432 bytes (keystore-api tiffin_data)
        assert_eq!(data::MAX_RECORD, 512 - 80);
    }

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
