//! Write Tiffin apps for the Dabao.
//!
//! A Tiffin app is a Xous program with a developer-signed manifest (app id, version, permissions,
//! code hash). The device verifies the manifest before the app runs and gives the app:
//!
//! - **an identity**, `SHA-512(developer key, app id)`: [`App::identity`];
//! - **its own keys**, derived from the identity, so no other app (and no other developer's app
//!   with the same id) can use them: [`App::x25519_public`], [`App::x25519_agree`];
//! - **sealed storage**: [`App::seal`] encrypts a secret so that only this app on this device
//!   can decrypt it with [`App::unseal`];
//! - **USB frames** from host programs, routed by app id: [`App::serve`], or
//!   [`App::listen`] and [`App::reply`];
//! - **USB interfaces of its own**, declared in `Cargo.toml` (a security key, a keyboard, a
//!   smart card applet): [`App::usb_recv`], [`App::usb_send`], [`App::apdu_recv`].
//!
//! ```ignore (runs on the device only)
//! fn main() -> ! {
//!     let app = tiffin_app::init();
//!     app.serve(|_app, request| match request.first() {
//!         Some(1) => b"hello".to_vec(),
//!         _ => vec![0xff],
//!     })
//! }
//! ```
//!
//! Build, sign and package with `cargo tiffin build` (the `cargo-tiffin` tool of this SDK); the
//! permissions come from `[package.metadata.tiffin]` in `Cargo.toml`. The device side of every call
//! is specified in `docs/app-abi.md`.

pub mod wire;

#[cfg(target_os = "xous")]
mod client;
#[cfg(target_os = "xous")]
pub use client::{App, Keccak, Request, WalletPublic, init};

/// The app's heap: gives free memory back to the kernel (feature `heap`, on by default), so
/// other apps can use it after this one's busiest moment. [`HEAP`]`.trim(0)` gives back what it
/// can right away. The device holds each app to the RAM its manifest declares
/// (`[package.metadata.tiffin] ram`).
#[cfg(all(target_os = "xous", feature = "heap"))]
#[global_allocator]
pub static HEAP: tiffin_dlmalloc::Heap = tiffin_dlmalloc::Heap::new();

/// Permission bits (`Identity::permissions`, `[package.metadata.tiffin] permissions`).
pub use tiffin_manifest::perm;
/// The curve of a wallet path ([`App::wallet_public`]).
pub use tiffin_manifest::Curve;

/// The hardened bit of a BIP32 / SLIP-10 index.
pub const HARDENED: u32 = 0x8000_0000;

/// Index `i` hardened (`i'`): `[h(44), h(60)]` is `m/44'/60'`.
pub const fn h(i: u32) -> u32 { i | HARDENED }

/// An app's identity, as the device verified it at start.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Identity {
    /// `wire::whoami::STATUS_*`; only a verified app has keys.
    pub status: u8,
    pub app_id: String,
    pub app_version: u32,
    pub permissions: u32,
    /// Names the app's key namespace: the same for every version of the app from this developer.
    pub identity: [u8; 32],
    pub code_hash: [u8; 64],
    /// The developer key that signed the manifest.
    pub developer: [u8; 32],
    /// How the device's keys were made (`wire::whoami::ORIGIN_*`; 0 on firmware that doesn't say).
    pub device_origin: u8,
}

impl Identity {
    pub fn verified(&self) -> bool { self.status == wire::whoami::STATUS_VERIFIED }

    /// The device's keys come from recovery words: another device set up with the same words has
    /// the same keys (Tiffin docs/recovery.md). FIDO calls such credentials "backed up".
    pub fn device_has_recovery_words(&self) -> bool {
        matches!(self.device_origin, wire::whoami::ORIGIN_GENERATED | wire::whoami::ORIGIN_IMPORTED)
    }

    /// True if the manifest grants all bits of `perm` (see [`perm`]).
    pub fn has(&self, perm: u32) -> bool { self.permissions & perm == perm }

    /// Parses the key service's `whoami` page.
    pub fn read(b: &[u8]) -> Option<Self> {
        if b.len() < wire::whoami::LEN || b[1] as usize > wire::MAX_APP_ID {
            return None;
        }
        let n = b[1] as usize;
        Some(Identity {
            status: b[0],
            app_version: u32::from_le_bytes(b[4..8].try_into().unwrap()),
            permissions: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            identity: b[12..44].try_into().unwrap(),
            code_hash: b[44..108].try_into().unwrap(),
            app_id: String::from_utf8_lossy(&b[108..108 + n]).into_owned(),
            developer: b[172..204].try_into().unwrap(),
            device_origin: b[wire::whoami::ORIGIN],
        })
    }
}

/// Why an app data request failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataError {
    /// The app has no verified identity.
    NoIdentity,
    /// The manifest lacks the `storage` permission.
    NoPermission,
    /// A record longer than [`wire::data::MAX_RECORD`].
    BadInput,
    /// The device has no master secret yet, or no data region.
    NotReady,
    /// No such record (delete).
    NotFound,
    /// The device's data region is full, or the app has its share.
    Full,
    /// Writing to the device failed; the old version of the record is still there.
    WriteFailed,
    /// The key service did not answer.
    NoAnswer,
}

impl DataError {
    /// `None` for `OK`.
    pub fn from_word(w: u32) -> Option<Self> {
        use wire::data::*;
        match w {
            OK => None,
            NO_IDENTITY => Some(Self::NoIdentity),
            NO_PERMISSION => Some(Self::NoPermission),
            BAD_INPUT => Some(Self::BadInput),
            NOT_READY => Some(Self::NotReady),
            NOT_FOUND => Some(Self::NotFound),
            FULL => Some(Self::Full),
            WRITE_FAILED => Some(Self::WriteFailed),
            _ => Some(Self::NoAnswer),
        }
    }
}

/// Why the key service refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// The app has no verified identity.
    NoIdentity,
    /// The manifest lacks the permission: `keys`, or the wallet path asked for.
    NoPermission,
    /// A bad purpose, a low-order peer key, a blob that isn't this app's (or was changed), or a
    /// secret longer than [`wire::MAX_SEAL_PLAINTEXT`].
    BadInput,
    /// The device has no master secret yet.
    NotReady,
    /// The key service did not answer.
    NoAnswer,
}

impl KeyError {
    /// `None` for `KEY_OK`.
    pub fn from_word(w: u32) -> Option<Self> {
        match w {
            wire::KEY_OK => None,
            wire::KEY_NO_IDENTITY => Some(Self::NoIdentity),
            wire::KEY_NO_PERMISSION => Some(Self::NoPermission),
            wire::KEY_BAD_INPUT => Some(Self::BadInput),
            wire::KEY_NOT_READY => Some(Self::NotReady),
            _ => Some(Self::NoAnswer),
        }
    }
}

/// Why a USB interface, smart card or user-presence call failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HidError {
    /// Nothing arrived in time (receive), or no press in time (presence).
    Timeout,
    /// No `user-presence` permission, an interface the device didn't give this app at boot
    /// (another app declares it too, no endpoints were left, or the app runs from RAM), or the
    /// app is being unloaded.
    Denied,
    /// A report longer than the interface's, or an APDU that doesn't fit.
    TooLong,
    /// USB is not connected: the report was not sent. On a Dabao a PROG press disconnects USB
    /// until it is released; the host sends its request again afterwards.
    Hangup,
    /// Another app is waiting for a press.
    Busy,
    /// The owner refused on the device (a touch of PC1 on a Dabao): don't go ahead, and say so.
    Refused,
    /// A keyboard or mouse report that presses a key or button or moves, and no touch for it:
    /// such reports go only within 10 seconds of the app's last approved touch or of its last
    /// such report, or while its touch window is open. Wait for a press, then send it again.
    NeedsTouch,
    /// The service did not answer.
    NoAnswer,
}

impl HidError {
    /// `None` for `hid::OK`.
    pub fn from_word(w: u32) -> Option<Self> {
        match w {
            wire::hid::OK => None,
            wire::hid::TIMEOUT => Some(Self::Timeout),
            wire::hid::DENIED | wire::hid::WAIT => Some(Self::Denied),
            wire::hid::HANGUP => Some(Self::Hangup),
            wire::hid::BUSY => Some(Self::Busy),
            wire::hid::REFUSED => Some(Self::Refused),
            wire::port::TOO_LONG => Some(Self::TooLong),
            wire::port::NEEDS_TOUCH => Some(Self::NeedsTouch),
            _ => Some(Self::NoAnswer),
        }
    }
}

/// A report or an APDU from the computer ([`App::usb_recv`], [`App::apdu_recv`]).
#[derive(Clone)]
pub struct Received {
    /// The USB declaration it came on: for an APDU, the applet the computer selected.
    pub index: usize,
    len: usize,
    bytes: [u8; wire::port::MAX_DATA],
}

impl Received {
    #[cfg_attr(not(target_os = "xous"), allow(dead_code))]
    pub(crate) fn new(index: usize, data: &[u8]) -> Self {
        let mut r = Received { index, len: data.len(), bytes: [0; wire::port::MAX_DATA] };
        r.bytes[..data.len()].copy_from_slice(data);
        r
    }

    /// Its bytes.
    pub fn data(&self) -> &[u8] { &self.bytes[..self.len] }
}

impl core::fmt::Debug for Received {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // contents can be secret (an APDU with a PIN)
        f.debug_struct("Received").field("index", &self.index).field("len", &self.len).finish_non_exhaustive()
    }
}

impl Drop for Received {
    fn drop(&mut self) { self.bytes.fill(0) }
}

/// How the owner approved a wait that a touch window may cover
/// ([`App::wait_for_touch_or_window`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Approval {
    /// A tap (or PROG press): this use only.
    Touch,
    /// A hold: this use, and the app's window is open for `ms_left` more.
    Opened { ms_left: u32 },
    /// The app's open window, with no touch; `ms_left` remain.
    Window { ms_left: u32 },
}

/// Why the router gave no frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The manifest lacks `usb-frames`, or the router is not there.
    Refused,
    /// Another thread of this app is already listening.
    Busy,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_layout() {
        let mut b = [0u8; wire::whoami::LEN];
        b[0] = wire::whoami::STATUS_VERIFIED;
        b[1] = 28;
        b[4..8].copy_from_slice(&3u32.to_le_bytes());
        b[8..12].copy_from_slice(&(perm::KEYS | perm::USB_FRAMES).to_le_bytes());
        b[12..44].fill(1);
        b[44..108].fill(2);
        b[108..136].copy_from_slice(b"io.github.0xakuti.tiffin.age");
        b[172..204].fill(4);
        let id = Identity::read(&b).unwrap();
        assert!(id.verified());
        assert_eq!(id.app_id, "io.github.0xakuti.tiffin.age");
        assert_eq!(id.app_version, 3);
        assert!(id.has(perm::USB_FRAMES) && !id.has(perm::USER_PRESENCE));
        assert_eq!((id.identity, id.code_hash[0], id.developer), ([1; 32], 2, [4; 32]));
        assert!(!id.device_has_recovery_words()); // not set up
        b[wire::whoami::ORIGIN] = wire::whoami::ORIGIN_IMPORTED;
        assert!(Identity::read(&b).unwrap().device_has_recovery_words());
        b[wire::whoami::ORIGIN] = wire::whoami::ORIGIN_NO_WORDS;
        assert!(!Identity::read(&b).unwrap().device_has_recovery_words());
        assert_eq!(Identity::read(&b[..wire::whoami::LEN - 1]), None);
        b[1] = 65;
        assert_eq!(Identity::read(&b), None);
    }

    #[test]
    fn key_errors() {
        assert_eq!(KeyError::from_word(0), None);
        assert_eq!(KeyError::from_word(3), Some(KeyError::BadInput));
        assert_eq!(KeyError::from_word(wire::KEY_NO_ANSWER), Some(KeyError::NoAnswer));
    }
}
