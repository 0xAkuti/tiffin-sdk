//! The calls, on the device (`target_os = "xous"`).

use zeroize::{Zeroize, Zeroizing};

use crate::wire::{self, frame, hid, key_op, p256_op, random_op, seal_op};
use crate::{Approval, DataError, FrameError, HidError, Identity, KeyError, Received};

/// One page lent to a service. Zeroed and unmapped on drop: pages carry keys and secrets.
struct Page(xous::MemoryRange);

impl Page {
    fn new() -> Result<Self, xous::Error> {
        Ok(Page(xous::map_memory(None, None, wire::PAGE, xous::MemoryFlags::R | xous::MemoryFlags::W)?))
    }

    fn bytes(&mut self) -> &mut [u8] { unsafe { self.0.as_slice_mut::<u8>() } }

    fn lend_mut(&mut self, cid: xous::CID, op: usize) -> Result<(), xous::Error> {
        let m = xous::Message::new_lend_mut(op, self.0, None, xous::MemorySize::new(wire::PAGE));
        xous::send_message(cid, m).map(|_| ())
    }

    fn lend(&mut self, cid: xous::CID, op: usize) -> Result<(), xous::Error> {
        let m = xous::Message::new_lend(op, self.0, None, xous::MemorySize::new(wire::PAGE));
        xous::send_message(cid, m).map(|_| ())
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        self.bytes().fill(0);
        xous::unmap_memory(self.0).ok();
    }
}

/// A frame from a host program. Answer it with [`App::reply`] before listening again.
pub struct Request {
    pub seq: u32,
    /// Zeroed when dropped: hosts send secrets.
    pub payload: Zeroizing<Vec<u8>>,
}

/// A wallet key's public half ([`App::wallet_public`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WalletPublic {
    /// SEC1 uncompressed: 4, x, y.
    pub key: [u8; 65],
    /// With the key, what wallets call the extended public key (xpub).
    pub chain_code: [u8; 32],
}

/// Connections to the key service and the USB router. Keep one for the life of the program:
/// a process shares one connection per service, so dropping it doesn't disconnect.
pub struct App {
    keys: xous::CID,
    usb: xous::CID,
}

/// Starts logging, connects to the services and logs the app's identity. Panics if a service
/// is missing (a firmware without Tiffin).
pub fn init() -> App {
    xous_api_log::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    let app = App::connect().expect("tiffin-app: the key service or the USB router is missing");
    match app.identity() {
        Ok(id) if id.verified() => {
            log::info!("{} v{} ready (PID {})", id.app_id, id.app_version, xous::process::id())
        }
        _ => log::warn!("no verified identity (PID {}): no keys, no frames", xous::process::id()),
    }
    app
}

impl App {
    /// Connects to the services (blocks until they are registered).
    pub fn connect() -> Result<App, xous::Error> {
        let xns = xous_api_names::XousNames::new()?;
        let keys = xns.request_connection_blocking(wire::KEYS_SERVER)?;
        let usb = xns.request_connection_blocking(wire::USB_SERVER)?;
        Ok(App { keys, usb })
    }

    /// This app's identity as the device verified it.
    pub fn identity(&self) -> Result<Identity, xous::Error> {
        let mut p = Page::new()?;
        p.lend_mut(self.keys, wire::OP_WHOAMI)?;
        Identity::read(p.bytes()).ok_or(xous::Error::InternalError)
    }

    fn key_op(&self, op: usize, purpose: &str, input: &[u8; 32]) -> Result<[u8; 32], KeyError> {
        if !wire::valid_purpose(purpose) {
            return Err(KeyError::BadInput);
        }
        let mut p = Page::new().map_err(|_| KeyError::NoAnswer)?;
        key_op::request(p.bytes(), purpose.as_bytes(), input);
        p.lend_mut(self.keys, op).map_err(|_| KeyError::NoAnswer)?;
        let (r, out) = key_op::result(p.bytes());
        match KeyError::from_word(r) {
            None => Ok(out),
            Some(e) => Err(e),
        }
    }

    /// Public half of this app's X25519 key for `purpose` (1-32 bytes of `[a-z0-9._-]`).
    pub fn x25519_public(&self, purpose: &str) -> Result<[u8; 32], KeyError> {
        self.key_op(wire::OP_X25519_PUBLIC, purpose, &[0; 32])
    }

    /// X25519 shared secret of this app's key for `purpose` and `peer`. The private key never
    /// leaves the key service.
    pub fn x25519_agree(&self, purpose: &str, peer: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, KeyError> {
        self.key_op(wire::OP_X25519_AGREE, purpose, peer).map(Zeroizing::new)
    }

    fn seal_op(&self, op: usize, purpose: &str, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        if !wire::valid_purpose(purpose) || data.len() > seal_op::LEN - seal_op::DATA {
            return Err(KeyError::BadInput);
        }
        let mut p = Page::new().map_err(|_| KeyError::NoAnswer)?;
        seal_op::request(p.bytes(), purpose.as_bytes(), data);
        p.lend_mut(self.keys, op).map_err(|_| KeyError::NoAnswer)?;
        let (r, out) = seal_op::result(p.bytes());
        match KeyError::from_word(r) {
            None => Ok(Zeroizing::new(out.to_vec())),
            Some(e) => Err(e),
        }
    }

    /// Encrypts up to 256 bytes so that only this app (same developer and app id), on this
    /// device, can decrypt them with the same `purpose`. Store the blob anywhere, e.g. on the host.
    pub fn seal(&self, purpose: &str, secret: &[u8]) -> Result<Vec<u8>, KeyError> {
        if secret.len() > wire::MAX_SEAL_PLAINTEXT {
            return Err(KeyError::BadInput);
        }
        self.seal_op(wire::OP_SEAL, purpose, secret).map(|mut b| core::mem::take(&mut *b))
    }

    /// Decrypts a blob from [`Self::seal`]; `BadInput` if it is another app's, another
    /// purpose's or was changed.
    pub fn unseal(&self, purpose: &str, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        self.seal_op(wire::OP_UNSEAL, purpose, blob)
    }

    fn p256_op(&self, op: usize, purpose: &str, input: &[u8; 32], digest: &[u8; 32]) -> Result<[u8; 64], KeyError> {
        if !wire::valid_purpose(purpose) {
            return Err(KeyError::BadInput);
        }
        let mut p = Page::new().map_err(|_| KeyError::NoAnswer)?;
        p256_op::request(p.bytes(), purpose.as_bytes(), input, digest);
        p.lend_mut(self.keys, op).map_err(|_| KeyError::NoAnswer)?;
        let (r, out) = p256_op::result(p.bytes());
        match KeyError::from_word(r) {
            None => Ok(out),
            Some(e) => Err(e),
        }
    }

    /// Public key (x || y) of this app's P-256 key for `purpose` and `input`. Each `input`
    /// names another key, so one purpose holds as many keys as the app needs (for example one
    /// per FIDO credential). Needs `keys`.
    pub fn p256_public(&self, purpose: &str, input: &[u8; 32]) -> Result<[u8; 64], KeyError> {
        self.p256_op(wire::OP_P256_PUBLIC, purpose, input, &[0; 32])
    }

    /// ECDSA P-256 signature (r || s) of a SHA-256 `digest` with that key. The private key
    /// never leaves the key service. Needs `keys`.
    pub fn p256_sign(&self, purpose: &str, input: &[u8; 32], digest: &[u8; 32]) -> Result<[u8; 64], KeyError> {
        self.p256_op(wire::OP_P256_SIGN, purpose, input, digest)
    }

    /// 32 bytes from the device's true random number generator.
    pub fn random(&self) -> Result<[u8; 32], KeyError> {
        let mut p = Page::new().map_err(|_| KeyError::NoAnswer)?;
        random_op::request(p.bytes());
        p.lend_mut(self.keys, wire::OP_RANDOM).map_err(|_| KeyError::NoAnswer)?;
        let (r, out) = random_op::result(p.bytes());
        match KeyError::from_word(r) {
            None => Ok(out),
            Some(e) => Err(e),
        }
    }

    fn wallet_op(&self, curve: crate::Curve, op: u8, path: &[u32], input: &[u8]) -> Result<[u8; wire::wallet_op::MAX_OUTPUT], KeyError> {
        if path.len() > wire::wallet_op::MAX_DEPTH {
            return Err(KeyError::BadInput);
        }
        let mut p = Page::new().map_err(|_| KeyError::NoAnswer)?;
        wire::wallet_op::request(p.bytes(), curve as u8, op, path, input);
        p.lend_mut(self.keys, wire::OP_WALLET).map_err(|_| KeyError::NoAnswer)?;
        let (r, out) = wire::wallet_op::result(p.bytes());
        p.bytes()[..wire::wallet_op::LEN].fill(0);
        match KeyError::from_word(r) {
            None => Ok(out),
            Some(e) => Err(e),
        }
    }

    /// The public key at `path` of the device's BIP39 seed on `curve`: the account other wallets
    /// make from the same recovery phrase. Steps hardened where written with [`crate::h`]:
    /// `&[h(44), h(60), h(0), 0, 0]` is `m/44'/60'/0'/0/0`. The app's manifest must name the path
    /// or one above it on that curve (`wallets` in `[package.metadata.tiffin]`, every step
    /// hardened): `NoPermission` otherwise. Only [`crate::Curve::Secp256k1`] (BIP32) so far.
    /// Wallet keys never leave the key service: it signs for the app
    /// ([`Self::wallet_sign`], [`Self::wallet_sign_schnorr`], [`Self::wallet_ecdh`]).
    pub fn wallet_public(&self, curve: crate::Curve, path: &[u32]) -> Result<WalletPublic, KeyError> {
        let out = self.wallet_op(curve, wire::wallet_op::PUBLIC, path, &[])?;
        Ok(WalletPublic { key: out[..65].try_into().unwrap(), chain_code: out[65..97].try_into().unwrap() })
    }

    /// ECDSA signature of a 32-byte `hash` with the key at `path` (RFC 6979 nonce, low s): r || s
    /// and the recovery id (Ethereum's `v` is 27 + it). Ask for the owner's touch first
    /// ([`Self::wait_for_press`]): the key service signs whatever the app asks.
    pub fn wallet_sign(&self, curve: crate::Curve, path: &[u32], hash: &[u8; 32]) -> Result<([u8; 64], u8), KeyError> {
        let out = self.wallet_op(curve, wire::wallet_op::SIGN_ECDSA, path, hash)?;
        Ok((out[..64].try_into().unwrap(), out[64]))
    }

    /// BIP340 Schnorr signature of a 32-byte `msg` with the key at `path` (`aux`: 32 fresh random
    /// bytes, [`Self::random`]).
    pub fn wallet_sign_schnorr(&self, curve: crate::Curve, path: &[u32], msg: &[u8; 32], aux: &[u8; 32]) -> Result<[u8; 64], KeyError> {
        let out = self.wallet_op(curve, wire::wallet_op::SIGN_SCHNORR, path, &[&msg[..], &aux[..]].concat())?;
        Ok(out[..64].try_into().unwrap())
    }

    /// The x coordinate of the point the key at `path` shares with `peer` (32 bytes x-only, the
    /// even point, as Nostr writes keys; or 33 or 65 bytes SEC1): what ECDH schemes such as
    /// NIP-44 hash into a key.
    pub fn wallet_ecdh(&self, curve: crate::Curve, path: &[u32], peer: &[u8]) -> Result<Zeroizing<[u8; 32]>, KeyError> {
        if !matches!(peer.len(), 32 | 33 | 65) {
            return Err(KeyError::BadInput);
        }
        let out = Zeroizing::new(self.wallet_op(curve, wire::wallet_op::ECDH, path, peer)?);
        Ok(Zeroizing::new(out[..32].try_into().unwrap()))
    }

    fn data_op(&self, op: u8, id: u16, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, DataError> {
        if data.len() > wire::data::MAX_RECORD {
            return Err(DataError::BadInput);
        }
        let mut p = Page::new().map_err(|_| DataError::NoAnswer)?;
        wire::data::request(p.bytes(), op, id, data);
        p.lend_mut(self.keys, wire::OP_DATA).map_err(|_| DataError::NoAnswer)?;
        let (r, out) = wire::data::result(p.bytes());
        match DataError::from_word(r) {
            None => Ok(Zeroizing::new(out.to_vec())),
            Some(e) => Err(e),
        }
    }

    /// Record `id` of this app's data on the device (`docs/app-data.md`), or `None`. Needs
    /// `storage`. Records are sealed for this app: no other app, and nothing that reads the
    /// chip's memory without the device's key, can read or change them.
    pub fn data_read(&self, id: u16) -> Result<Option<Zeroizing<Vec<u8>>>, DataError> {
        match self.data_op(wire::data::READ, id, &[]) {
            Ok(d) => Ok(Some(d)),
            Err(DataError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Writes record `id` (at most [`wire::data::MAX_RECORD`] bytes). All or nothing: if
    /// power goes, the record is the old version or the new one.
    pub fn data_write(&self, id: u16, data: &[u8]) -> Result<(), DataError> {
        self.data_op(wire::data::WRITE, id, data).map(|_| ())
    }

    /// Deletes record `id`; `NotFound` if there was none.
    pub fn data_delete(&self, id: u16) -> Result<(), DataError> { self.data_op(wire::data::DELETE, id, &[]).map(|_| ()) }

    /// The ids of this app's records, ascending.
    pub fn data_list(&self) -> Result<Vec<u16>, DataError> {
        let out = self.data_op(wire::data::LIST, 0, &[])?;
        Ok(out.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect())
    }

    /// How many more records this app can add now.
    pub fn data_room(&self) -> Result<usize, DataError> {
        let out = self.data_op(wire::data::ROOM, 0, &[])?;
        Ok(out.get(..2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]) as usize))
    }

    fn hid_op(&self, op: usize, arg: u32, report: Option<&[u8; 64]>) -> Result<[u8; 64], HidError> {
        let mut p = Page::new().map_err(|_| HidError::NoAnswer)?;
        hid::write(p.bytes(), hid::WAIT, arg, report);
        p.lend_mut(self.usb, op).map_err(|_| HidError::NoAnswer)?;
        let (code, out) = hid::read(p.bytes());
        match HidError::from_word(code) {
            None => Ok(out),
            Some(e) => Err(e),
        }
    }

    fn port_op(&self, op: usize, timeout_ms: u32, index: u16, data: &[u8]) -> Result<Received, HidError> {
        if data.len() > wire::port::MAX_DATA {
            return Err(HidError::TooLong);
        }
        let mut p = Page::new().map_err(|_| HidError::NoAnswer)?;
        wire::port::write(p.bytes(), hid::WAIT, timeout_ms, index, data);
        p.lend_mut(self.usb, op).map_err(|_| HidError::NoAnswer)?;
        let (code, _, index, out) = wire::port::read(p.bytes());
        if let Some(e) = HidError::from_word(code) {
            return Err(e);
        }
        Ok(Received::new(index as usize, out))
    }

    /// The next report the computer sent on USB declaration `index` (a HID interface's output
    /// report, or 64 bytes of the Ledger channel), waiting up to `timeout_ms` (0: don't wait;
    /// `u32::MAX`: for ever). `index` counts the app's `[[package.metadata.tiffin.usb]]` tables
    /// from 0. Only an installed app gets its interfaces, as the device set them up at boot.
    pub fn usb_recv(&self, index: usize, timeout_ms: u32) -> Result<Received, HidError> {
        self.port_op(wire::OP_USB_RECV, timeout_ms, index as u16, &[])
    }

    /// Sends one report to the computer on USB declaration `index`: an input report of the HID
    /// interface (its report ID first, if it has them; at most 64 bytes), or 64 bytes of the
    /// Ledger channel. A keyboard or mouse report that presses or moves anything needs the person:
    /// it fails with [`HidError::NeedsTouch`] unless the app's last approved touch
    /// ([`wait_for_press`](Self::wait_for_press) and the like) or its last such report was within
    /// 10 seconds, or its touch window is open. An all-zero report (everything released) always
    /// goes.
    pub fn usb_send(&self, index: usize, report: &[u8]) -> Result<(), HidError> {
        self.port_op(wire::OP_USB_SEND, 0, index as u16, report).map(|_| ())
    }

    /// The next command APDU for one of the app's smart card applets, waiting up to
    /// `timeout_ms`. `Received::index` is the applet's declaration the computer selected; its
    /// `SELECT` comes first, so the app can answer it. Answer every APDU with
    /// [`apdu_reply`](Self::apdu_reply), the status word last.
    pub fn apdu_recv(&self, timeout_ms: u32) -> Result<Received, HidError> {
        self.port_op(wire::OP_APDU_RECV, timeout_ms, 0, &[])
    }

    /// The response APDU to the last command: data, then the status word (at most 258 bytes).
    pub fn apdu_reply(&self, response: &[u8]) -> Result<(), HidError> {
        self.port_op(wire::OP_APDU_REPLY, 0, 0, response).map(|_| ())
    }

    /// Waits up to `timeout_ms` (at most 30 s) for the user to touch the device's touch pad
    /// (PB1 on a Dabao) or press PROG. Needs `user-presence`. A touch keeps USB up: reply right
    /// away. A PROG press on a Dabao disconnects USB until it is released, so a reply sent
    /// right after `Ok` is usually lost; the host repeats its request once the device is back,
    /// and the next wait within 10 s returns `Ok` at once (one press, one repeat). A touch or
    /// press while nothing waits counts for nothing (but one that is still held when the next
    /// wait begins does, once). A touch of the refuse pad (PC1 on a Dabao) refuses:
    /// `Err(HidError::Refused)`, at once; tell the computer it was refused, not that nobody touched.
    pub fn wait_for_press(&self, timeout_ms: u32) -> Result<(), HidError> {
        self.hid_op(wire::OP_PRESENCE_WAIT, timeout_ms, None).map(|_| ())
    }

    /// Like [`wait_for_press`](Self::wait_for_press), but a touch window may cover this wait.
    /// A tap approves this use only (when let go, so it can't be the start of a hold). A hold
    /// of the touch pad (2 s) approves it and opens a window: for the next 5 minutes this
    /// app's waits through this call are answered at once, without a touch, until the owner
    /// locks the device (`tiffin lock`, or a touch of PC1 while nothing waits) or the app ends.
    /// The window belongs to this running app (its PID and identity) on the device; any
    /// program on the computer that can reach the app uses it, so only ask this for uses
    /// where that is acceptable: decrypting a batch of files, signing a run of commits. Never
    /// for a security-key sign-in. Say in the reply how it was approved
    /// ([`Approval`]) so the computer can tell the owner a window is open.
    pub fn wait_for_touch_or_window(&self, timeout_ms: u32) -> Result<Approval, HidError> {
        let mut flag = [0u8; 64];
        flag[0] = hid::WAIT_WINDOW;
        let out = self.hid_op(wire::OP_PRESENCE_WAIT, timeout_ms, Some(&flag))?;
        let ms_left = u32::from_le_bytes([out[4], out[5], out[6], out[7]]);
        Ok(match out[0] {
            hid::HOW_OPENED => Approval::Opened { ms_left },
            hid::HOW_WINDOW => Approval::Window { ms_left },
            _ => Approval::Touch,
        })
    }

    /// Waits for the next frame a host program sends to this app. Needs `usb-frames`.
    pub fn listen(&self) -> Result<Request, FrameError> {
        let mut p = Page::new().map_err(|_| FrameError::Refused)?;
        frame::write(p.bytes(), frame::REFUSED, 0, &[]);
        p.lend_mut(self.usb, wire::OP_FRAME_LISTEN).map_err(|_| FrameError::Refused)?;
        match frame::read(p.bytes()) {
            Some((frame::FRAME, seq, payload)) => Ok(Request { seq, payload: Zeroizing::new(payload.to_vec()) }),
            Some((frame::BUSY, _, _)) => Err(FrameError::Busy),
            _ => Err(FrameError::Refused),
        }
    }

    fn send_reply(&self, req: Request, status: u32, payload: &[u8]) -> Result<(), xous::Error> {
        if payload.len() > wire::MAX_PAYLOAD {
            return Err(xous::Error::OutOfMemory);
        }
        let mut p = Page::new()?;
        frame::write(p.bytes(), status, req.seq, payload);
        p.lend(self.usb, wire::OP_FRAME_REPLY)
    }

    /// Answers `req` with up to 2048 bytes.
    pub fn reply(&self, req: Request, payload: &[u8]) -> Result<(), xous::Error> {
        self.send_reply(req, frame::REPLY_OK, payload)
    }

    /// Answers `req` with a failure: the host gets `err app` and the payload is dropped.
    pub fn reply_err(&self, req: Request) -> Result<(), xous::Error> { self.send_reply(req, frame::REPLY_ERR, &[]) }

    /// Answers every frame with `handler(app, payload)`, forever. Payloads and answers are
    /// zeroed after use. If the router refuses (no `usb-frames`), logs it and stops here.
    pub fn serve<F: FnMut(&App, &[u8]) -> Vec<u8>>(&self, mut handler: F) -> ! {
        loop {
            let req = match self.listen() {
                Ok(r) => r,
                Err(e) => {
                    log::error!("the USB router refused frames ({:?}); stopping", e);
                    loop {
                        xous::wait_event();
                    }
                }
            };
            let mut out = handler(self, &req.payload);
            if out.len() > wire::MAX_PAYLOAD {
                log::error!("answer of {} bytes is longer than {}; sending err", out.len(), wire::MAX_PAYLOAD);
                self.reply_err(req).ok();
            } else {
                self.reply(req, &out).ok();
            }
            out.zeroize();
        }
    }
}

/// Keccak-f\[1600\] on many states, or many chains of hashes, at once: the device's hash engine, BIO cores
/// and CPU share the work, faster than an app alone. For apps that hash a lot: a call costs about as
/// much as five hashes, however many it is for.
pub struct Keccak {
    cid: Option<xous::CID>,
    mem: xous::MemoryRange,
    states: usize,
}

impl Keccak {
    /// Room for `states` states (3 to [`wire::MAX_KECCAK`]), in whole pages.
    pub fn new(states: usize) -> Result<Self, xous::Error> {
        let states = states.clamp(3, wire::MAX_KECCAK);
        let len = (states * size_of::<[u64; 25]>()).next_multiple_of(wire::PAGE);
        let mem = xous::map_memory(None, None, len, xous::MemoryFlags::R | xous::MemoryFlags::W)?;
        Ok(Keccak { cid: None, mem, states })
    }

    pub fn states(&mut self) -> &mut [[u64; 25]] {
        // safety: mapped for this many, and any bytes are lanes
        unsafe { core::slice::from_raw_parts_mut(self.mem.as_mut_ptr() as *mut [u64; 25], self.states) }
    }

    /// Permutes the first `n` states; of each, the first `lanes` lanes are set to the result's and
    /// the others are undefined. `false`: the firmware doesn't do this, and the states are as
    /// they were.
    pub fn permute(&mut self, n: usize, lanes: usize) -> bool {
        let Some(cid) = self.connect() else { return false };
        let n = n.min(self.states);
        let len = (n * size_of::<[u64; 25]>()).next_multiple_of(wire::PAGE);
        // safety: the first pages of the mapping
        let Ok(part) = (unsafe { xous::MemoryRange::new(self.mem.as_ptr() as usize, len) }) else { return n == 0 };
        let m = xous::Message::new_lend_mut(
            wire::OP_KECCAK,
            part,
            xous::MemoryAddress::new(lanes.clamp(1, 25)),
            xous::MemorySize::new(n),
        );
        matches!(xous::send_message(cid, m), Ok(xous::Result::MemoryReturned(_, Some(v))) if v.get() == n)
    }

    /// Room for chains of hashes ([`run`](Self::run)), in the memory of [`states`](Self::states): what they have in
    /// common, and what each has of its own.
    ///
    /// The first hash of a chain is of the head's first 25 lanes, its job XORed into lanes 4 to 9. A later one
    /// is of the same, but lanes 4 to 10 are the next 7 of the head, the job is XORed into lanes 4
    /// and 5, and the first two lanes of the last result into 6 and 7.
    pub fn chains(&mut self) -> (&mut [u64; wire::KECCAK_HEAD], &mut [[u64; wire::KECCAK_JOB]]) {
        let (head, jobs) = self.states().as_flattened_mut().split_at_mut(wire::KECCAK_HEAD);
        (head.try_into().unwrap(), jobs.as_chunks_mut().0)
    }

    /// The first `n` chains, of `steps` hashes (1-4): the first two lanes of the last one's result are put into
    /// the first two of the job. `false`: the firmware doesn't do this, and all is as it was.
    pub fn run(&mut self, n: usize, steps: usize) -> bool { self.chained(wire::OP_KECCAK_CHAINS, n, steps) }

    /// As [`run`](Self::run), for hashes of a 20-byte node from byte 42 on (after a 20-byte key and a 22-byte
    /// address, as SPHINCS+'s with compressed addresses). A later hash has lanes 3 to 7 from the head, from its
    /// lane 25 on (5 for each). The job's first five lanes are XORed into lanes 3 to 7 of the first hash's
    /// state; in a later hash, its first two into lanes 3 and 4, and the result before's first 20 bytes into
    /// bytes 42 to 61. The last result's 20 bytes replace the job's lanes 2 to 4 as they would be XORed into
    /// lanes 5 to 7 (from byte 2 of lane 2 on). `false`: the firmware doesn't do this, and all is as it was.
    pub fn run20(&mut self, n: usize, steps: usize) -> bool { self.chained(wire::OP_KECCAK_CHAINS_20, n, steps) }

    fn chained(&mut self, op: usize, n: usize, steps: usize) -> bool {
        let Some(cid) = self.connect() else { return false };
        let n = n.min(self.chains().1.len()).min(wire::MAX_KECCAK_JOBS);
        let len = ((wire::KECCAK_HEAD + n * wire::KECCAK_JOB) * size_of::<u64>()).next_multiple_of(wire::PAGE);
        // safety: the first pages of the mapping
        let Ok(part) = (unsafe { xous::MemoryRange::new(self.mem.as_ptr() as usize, len) }) else { return false };
        let m = xous::Message::new_lend_mut(
            op,
            part,
            xous::MemoryAddress::new(steps.clamp(1, wire::MAX_KECCAK_STEPS)),
            xous::MemorySize::new(n),
        );
        matches!(xous::send_message(cid, m), Ok(xous::Result::MemoryReturned(_, Some(v))) if v.get() == n)
    }

    fn connect(&mut self) -> Option<xous::CID> {
        if self.cid.is_none() {
            let xns = xous_api_names::XousNames::new().ok()?;
            self.cid = xns.request_connection(wire::KECCAK_SERVER).ok();
        }
        self.cid
    }
}

impl Drop for Keccak {
    fn drop(&mut self) {
        // they may be secret
        unsafe { self.mem.as_slice_mut::<u8>() }.fill(0);
        xous::unmap_memory(self.mem).ok();
    }
}
