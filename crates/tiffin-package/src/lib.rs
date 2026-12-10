//! Tiffin app packages (`docs/package-format.md`).
//!
//! A `.tfn` is a zip:
//!
//! | File | What |
//! | --- | --- |
//! | `tiffin-package.json` | [`Meta`]: name, app id, version, description, RAM |
//! | `manifest.bin` | the developer-signed manifest (app id, version, permissions, RAM, code hash; 240 bytes, or 288 with wallet paths) |
//! | `app.img` | the runtime image the device loads (`"TFNI"`, entry, sections, data) |
//! | `app.elf` | the ELF |
//! | `host.json` | the computer side ([`cli::validate_host`]): the app's name for people, its commands and screen |
//! | `host.sig` | the developer's signature over `host.json` for this app and version ([`host_message`]) |
//! | `package.sig` | the developer's ed25519 signature over all six ([`package_message`]) |
//!
//! The device trusts only the manifest. The package signature makes the rest the developer's
//! word too. The device keeps `host.sig` and `host.json` with an installed app, so any computer
//! can set itself up from the device and check them against the manifest's developer key.

pub mod cli;
pub mod elf;

use std::io::{Read, Write};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

pub use tiffin_manifest::{perm, wallet, Manifest, WalletPath, RAM_PAGE};

/// Magic of a runtime image.
pub const IMAGE_MAGIC: &[u8; 4] = b"TFNI";
/// `tiffin-package.json` format written by this crate.
pub const FORMAT: u32 = 3;
/// Largest runtime image the device's app manager accepts.
pub const MAX_IMAGE: usize = 256 * 1024;
const PACKAGE_DOMAIN: &[u8] = b"tiffin.package.v3\0";
const HOST_DOMAIN: &[u8] = b"tiffin.host.v1\0";
/// Largest host part the device keeps with an app (`host.sig` and `host.json`).
pub const MAX_HOST_PART: usize = 8192;
/// Permissions only a firmware bundle grants; `cargo tiffin build` refuses them.
pub const SYSTEM_PERMS: u32 = 0xff00;

pub fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

/// The section table entries `(virt, size_and_flags)` of an ELF.
fn table(e: &elf::MiniElf) -> Result<Vec<(u32, u32)>, String> {
    let mut sections = Vec::new();
    for s in &e.sections {
        if s.size >= 1 << 24 {
            return Err(format!("section {} too large for the image encoding", s.name));
        }
        sections.push((s.virt, s.size | (s.flags as u32) << 24));
    }
    if (elf::FLAG_NOCOPY as u32) << 24 != tiffin_manifest::SECTION_NOCOPY {
        return Err("NOCOPY flag mismatch".into());
    }
    let n = tiffin_manifest::data_len(sections.iter().copied());
    if n > e.program.len() {
        return Err(format!("sections claim {n} bytes but the program has {}", e.program.len()));
    }
    Ok(sections)
}

/// The runtime image of an app ELF: `"TFNI" || u32le(entry) || u32le(n) || n * (u32le(virt),
/// u32le(size_and_flags)) || data`. The code hash is `SHA-512("tiffin.code.v1\0" || image[4..])`.
pub fn runtime_image(elf_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let e = elf::parse(elf_bytes)?;
    let sections = table(&e)?;
    let n = tiffin_manifest::data_len(sections.iter().copied());
    let mut out = Vec::with_capacity(12 + 8 * sections.len() + n);
    out.extend_from_slice(IMAGE_MAGIC);
    out.extend_from_slice(&e.entry_point.to_le_bytes());
    out.extend_from_slice(&(sections.len() as u32).to_le_bytes());
    for (virt, sf) in &sections {
        out.extend_from_slice(&virt.to_le_bytes());
        out.extend_from_slice(&sf.to_le_bytes());
    }
    out.extend_from_slice(&e.program[..n]);
    Ok(out)
}

/// Code hash of a runtime image (what the manifest signs).
pub fn image_code_hash(image: &[u8]) -> Result<[u8; 64], String> {
    if image.len() < 12 || &image[..4] != IMAGE_MAGIC {
        return Err("not a runtime image".into());
    }
    let mut h = Sha512::new();
    h.update(tiffin_manifest::CODE_DOMAIN);
    h.update(&image[4..]);
    Ok(h.finalize().into())
}

/// RAM an app's code and data take on the device: one block from the first section's page to
/// the last section's end, and a page for the start code (as the app manager maps it).
pub fn image_span(image: &[u8]) -> Result<usize, String> {
    let word = |i: usize| image.get(i..i + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize);
    let bad = || "not a runtime image".to_string();
    if image.get(..4) != Some(&IMAGE_MAGIC[..]) {
        return Err(bad());
    }
    let n = word(8).ok_or_else(bad)?;
    if n == 0 {
        return Err(bad());
    }
    let first = word(12).ok_or_else(bad)?;
    let (last, last_sf) = (word(12 + 8 * (n - 1)).ok_or_else(bad)?, word(16 + 8 * (n - 1)).ok_or_else(bad)?);
    let lo = first & !(RAM_PAGE - 1);
    let hi = (last + (last_sf & 0x00ff_ffff) + RAM_PAGE - 1) & !(RAM_PAGE - 1);
    Ok(hi.saturating_sub(lo) + RAM_PAGE)
}

/// A RAM size: `320K`, `320KiB`, `1M` or `1MiB` (bytes; whole pages).
pub fn parse_ram(s: &str) -> Result<usize, String> {
    let t = s.trim();
    let bad = || format!("ram {s:?}: want a size such as \"320K\" or \"1M\"");
    let (num, unit) = t.split_at(t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len()));
    let n: usize = num.parse().map_err(|_| bad())?;
    let mult = match unit.trim() {
        "K" | "KiB" | "k" => 1024,
        "M" | "MiB" => 1024 * 1024,
        _ => return Err(bad()),
    };
    let bytes = n.checked_mul(mult).filter(|&b| b > 0 && b % RAM_PAGE == 0).ok_or_else(bad)?;
    if bytes / RAM_PAGE > u16::MAX as usize {
        return Err(bad());
    }
    Ok(bytes)
}

/// Manifest `app_version` for a semantic version: `major * 1_000_000 + minor * 1_000 + patch`,
/// so a newer release always has a larger number (the device refuses downgrades by number).
pub fn app_version(semver: &str) -> Result<u32, String> {
    let bad = || format!("version {semver:?}: want MAJOR.MINOR.PATCH with MINOR, PATCH < 1000 (or set app-version)");
    let parts: Vec<&str> = semver.split('.').collect();
    if parts.len() != 3 {
        return Err(bad());
    }
    let n: Vec<u64> = parts.iter().map(|p| p.parse::<u64>().map_err(|_| bad())).collect::<Result<_, _>>()?;
    if n[1] >= 1000 || n[2] >= 1000 {
        return Err(bad());
    }
    let v = n[0] * 1_000_000 + n[1] * 1_000 + n[2];
    if v == 0 || v > u32::MAX as u64 {
        return Err(bad());
    }
    Ok(v as u32)
}

/// Comma list of permission names.
pub fn perm_names(bits: u32) -> Vec<&'static str> {
    perm::NAMES.iter().filter(|(_, b)| bits & b != 0).map(|(n, _)| *n).collect()
}

pub fn parse_perms<S: AsRef<str>>(names: &[S]) -> Result<u32, String> {
    let mut p = 0;
    for name in names {
        let name = name.as_ref();
        let (_, bit) =
            perm::NAMES.iter().find(|(n, _)| *n == name).ok_or_else(|| format!("unknown permission {name:?}"))?;
        p |= bit;
    }
    Ok(p)
}

/// What a permission lets an app do, for people deciding whether to install it.
pub fn perm_help(name: &str) -> &'static str {
    match name {
        "keys" => "its own keys and sealed storage (no other app can use them)",
        "usb-frames" => "talk to programs on the computer it is plugged into, through the USB router",
        "user-presence" => "ask you to touch the device (or press its button)",
        "storage" => "keep its own data on the device (sealed: only it can read it)",
        "fido" => "be your FIDO security key: browsers use it to register and sign in to websites",
        "ledger-hid" => "answer wallets as a Ledger-compatible device (firmware built with ledger-compat)",
        "wallet-eth" => "the Ethereum accounts of your recovery phrase (the same as in other wallets)",
        "wallet-nostr" => "the Nostr identity of your recovery phrase (the same as in other Nostr apps, NIP-06)",
        "host-console" => "SYSTEM: the USB console and keystrokes to the computer",
        "reset" => "SYSTEM: reset the device",
        "keystore-admin" => "SYSTEM: raw key store operations",
        "io" => "SYSTEM: the BIO cores and the I/O pins",
        _ => "unknown permission",
    }
}

/// A wallet path as people write it: `m/84'/0'` or `m/44'/60'/0'` (`h` for `'` too), every step
/// hardened (`tiffin_manifest::wallet`).
pub fn parse_wallet_path(text: &str) -> Result<WalletPath, String> {
    let bad = || {
        format!(
            "wallet path {text:?}: want m/purpose'/coin' or m/purpose'/coin'/account', every step hardened, purpose one of {:?}",
            wallet::PURPOSES
        )
    };
    let rest = text.trim().strip_prefix("m/").ok_or_else(bad)?;
    let mut ix = Vec::new();
    for part in rest.split('/') {
        let n = part.strip_suffix('\'').or_else(|| part.strip_suffix('h')).ok_or_else(bad)?;
        if n.is_empty() || !n.bytes().all(|c| c.is_ascii_digit()) || (n.len() > 1 && n.starts_with('0')) {
            return Err(bad());
        }
        ix.push(n.parse::<u32>().map_err(|_| bad())?);
    }
    match ix[..] {
        [p, c] => WalletPath::new(p, c, None),
        [p, c, a] => WalletPath::new(p, c, Some(a)),
        _ => return Err(bad()),
    }
    .map_err(|_| bad())
}

/// `m/84'/0'`.
pub fn wallet_path_string(w: &WalletPath) -> String {
    let (ix, n) = w.indexes();
    let parts: Vec<String> = ix[..n].iter().map(|i| format!("{i}'")).collect();
    format!("m/{}", parts.join("/"))
}

/// SLIP-44 coin types whose wallets derive keys with BIP32 on secp256k1, as a wallet path does:
/// (coin, name, what an app gets: accounts or an identity). Other coins' wallets (Solana,
/// Cardano, Polkadot, ...) use other schemes, so a path for them doesn't give their keys; they
/// show as unknown. The CLI (`tiffinlib.py`) and the web app (`manifest.ts`) have the same list.
pub const COINS: &[(u32, &str, &str)] = &[
    (0, "Bitcoin", "accounts"),
    (1, "Test network", "accounts"),
    (2, "Litecoin", "accounts"),
    (3, "Dogecoin", "accounts"),
    (5, "Dash", "accounts"),
    (60, "Ethereum", "accounts"),
    (61, "Ethereum Classic", "accounts"),
    (118, "Cosmos", "accounts"),
    (133, "Zcash", "accounts"),
    (144, "XRP", "accounts"),
    (145, "Bitcoin Cash", "accounts"),
    (195, "Tron", "accounts"),
    (1237, "Nostr", "identity"),
];

/// What a wallet path gives an app, for people deciding whether to install it: a title such as
/// "Bitcoin accounts" and a line under it.
pub fn wallet_help(w: &WalletPath) -> (String, String) {
    let known = COINS.iter().find(|(c, ..)| *c == w.coin);
    let (name, noun) = known.map(|(_, n, k)| (n.to_string(), *k)).unwrap_or((format!("Coin {}", w.coin), "keys"));
    let kind = match w.purpose {
        48 => " (multisig)",
        49 => " (nested SegWit)",
        84 => " (SegWit)",
        86 => " (Taproot)",
        _ => "",
    };
    let whole = match (w.coin, known) {
        (60, _) => ", on every EVM chain",
        (1, _) => ", on every coin's test network",
        (_, None) => ", a coin type Tiffin doesn't know",
        _ => "",
    };
    match w.account {
        None => (format!("{name} {noun}"), format!("Uses the {name} {noun}{kind} of your recovery phrase{whole}")),
        Some(a) => (
            format!("{name} account {a}"),
            format!("Uses {name} account {a}{kind} of your recovery phrase{whole}"),
        ),
    }
}

/// The manifest's permissions and wallet paths for an app that asks for `permissions` and
/// declares `declared` paths. Without declared paths the wallet permissions stay format 2's bits
/// (`wallet-eth`, `wallet-nostr`: any firmware takes them); with some, those permissions become
/// paths too (`m/44'/60'`, `m/44'/1237'`) and the manifest is format 3.
pub fn resolve_wallets(permissions: u32, declared: &[WalletPath]) -> Result<(u32, Vec<WalletPath>), String> {
    if declared.is_empty() {
        return Ok((permissions, Vec::new()));
    }
    let mut paths: Vec<WalletPath> = perm::WALLETS
        .iter()
        .filter(|(bit, _)| permissions & bit != 0)
        .map(|&(_, coin)| WalletPath::new(44, coin, None).expect("a valid path"))
        .collect();
    paths.extend_from_slice(declared);
    if paths.len() > wallet::SLOTS {
        return Err(format!("{} wallet paths (wallet permissions included); at most {}", paths.len(), wallet::SLOTS));
    }
    for (i, a) in paths.iter().enumerate() {
        for b in &paths[i + 1..] {
            let (bi, bn) = b.indexes();
            let (ai, an) = a.indexes();
            if a.covers(&bi[..bn]) || b.covers(&ai[..an]) {
                return Err(format!(
                    "wallet paths {} and {} overlap: name the one above only",
                    wallet_path_string(a),
                    wallet_path_string(b)
                ));
            }
        }
    }
    let legacy = perm::WALLETS.iter().fold(0, |m, (bit, _)| m | bit);
    Ok((permissions & !legacy, paths))
}

/// `tiffin-package.json`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Meta {
    pub format: u32,
    /// Program name: the ELF's name, `[A-Za-z0-9_-]`.
    pub name: String,
    #[serde(default)]
    pub app_id: String,
    /// The developer's version string (`app_version` derives from it).
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub app_version: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub homepage: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub repository: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub license: String,
    /// The most RAM the app holds on the device, in bytes (`[package.metadata.tiffin] ram`).
    pub ram: usize,
    /// The tool that built it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub built_with: String,
}

pub fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// The message `package.sig` signs.
pub fn package_message(meta_json: &[u8], manifest: &[u8], image: &[u8], elf: &[u8], host_json: &[u8], host_sig: &[u8]) -> Vec<u8> {
    let mut m = PACKAGE_DOMAIN.to_vec();
    for part in [meta_json, manifest, image, elf, host_json, host_sig] {
        m.extend_from_slice(&Sha512::digest(part));
    }
    m
}

/// The message `host.sig` signs: the host part belongs to this app (identity) and version.
pub fn host_message(identity: &[u8; 32], app_version: u32, host_json: &[u8]) -> Vec<u8> {
    let mut m = HOST_DOMAIN.to_vec();
    m.extend_from_slice(identity);
    m.extend_from_slice(&app_version.to_le_bytes());
    m.extend_from_slice(&Sha512::digest(host_json));
    m
}

/// Ed25519 verification of a manifest's own signature.
pub fn manifest_signature_ok(m: &Manifest) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(&m.dev_pubkey) else { return false };
    let (msg, n) = m.signed_message();
    key.verify_strict(&msg[..n], &Signature::from_bytes(&m.signature)).is_ok()
}

/// Signs a manifest for this code with `key`; `ram`: the most RAM the app holds, in bytes;
/// `wallets`: its wallet paths (format 3), none for format 2.
pub fn sign_manifest(
    key: &SigningKey,
    app_id: &str,
    app_version: u32,
    permissions: u32,
    wallets: &[WalletPath],
    ram: usize,
    code_hash: [u8; 64],
) -> Result<Manifest, String> {
    if !tiffin_manifest::valid_app_id(app_id.as_bytes()) {
        return Err(format!("app id {app_id:?}: want 1-64 characters of a-z 0-9 . - (e.g. com.example.hello)"));
    }
    let mut m = Manifest::new(app_id.as_bytes(), app_version, permissions, ram, key.verifying_key().to_bytes(), code_hash)
        .map_err(|e| format!("manifest: {e:?}"))?;
    if !wallets.is_empty() {
        m = m.with_wallets(wallets).map_err(|e| format!("manifest: wallet paths: {e:?}"))?;
    }
    let (msg, n) = m.signed_message();
    m.signature = key.sign(&msg[..n]).to_bytes();
    Ok(m)
}

/// A package in memory.
pub struct Package {
    pub meta: Meta,
    pub meta_json: Vec<u8>,
    pub manifest: Manifest,
    pub manifest_bytes: Vec<u8>,
    pub image: Vec<u8>,
    pub elf: Vec<u8>,
    pub host: serde_json::Value,
    pub host_json: Vec<u8>,
    pub host_sig: [u8; 64],
    pub signature: [u8; 64],
}

impl Package {
    /// Builds and signs a package from an app ELF and its computer side (`host`, `host.json`).
    /// `wallets`: the wallet paths it declares ([`resolve_wallets`] adds its wallet permissions).
    pub fn build(
        key: &SigningKey,
        mut meta: Meta,
        permissions: u32,
        wallets: &[WalletPath],
        elf: Vec<u8>,
        host: serde_json::Value,
    ) -> Result<Self, String> {
        if !valid_name(&meta.name) {
            return Err(format!("program name {:?}: want [A-Za-z0-9_-]", meta.name));
        }
        cli::validate_host(&host).map_err(|e| format!("[package.metadata.tiffin] {e}"))?;
        let host_json = serde_json::to_vec(&host).map_err(|e| e.to_string())?;
        if host_json.len() + 64 > MAX_HOST_PART {
            return Err(format!("the computer side (title, commands, screen) is {} bytes; at most {}", host_json.len(), MAX_HOST_PART - 64));
        }
        if permissions & SYSTEM_PERMS != 0 {
            return Err("system permissions (host-console, reset, keystore-admin, io) are only granted to the firmware's own apps".into());
        }
        let image = runtime_image(&elf)?;
        if image.len() > MAX_IMAGE {
            return Err(format!("the runtime image is {} bytes; the device takes up to {MAX_IMAGE}", image.len()));
        }
        if meta.ram < tiffin_manifest::MIN_BEYOND {
            return Err(format!("ram = {} KiB: an app needs at least {} KiB for its stack and heap", meta.ram / 1024, tiffin_manifest::MIN_BEYOND / 1024));
        }
        let (permissions, wallets) = resolve_wallets(permissions, wallets)?;
        let manifest = sign_manifest(key, &meta.app_id, meta.app_version, permissions, &wallets, meta.ram, image_code_hash(&image)?)?;
        meta.format = FORMAT;
        let meta_json = serde_json::to_vec_pretty(&meta).map_err(|e| e.to_string())?;
        let manifest_bytes = manifest.to_bytes().to_vec();
        let host_sig = key.sign(&host_message(&manifest.identity::<Sha512>(), manifest.app_version, &host_json)).to_bytes();
        let sig = key.sign(&package_message(&meta_json, &manifest_bytes, &image, &elf, &host_json, &host_sig)).to_bytes();
        Ok(Package { meta, meta_json, manifest, manifest_bytes, image, elf, host, host_json, host_sig, signature: sig })
    }

    /// What the device keeps with the installed app: `host.sig` then `host.json`.
    pub fn host_part(&self) -> Vec<u8> { [&self.host_sig[..], &self.host_json].concat() }

    /// The app's name for people (`host.json` `title`).
    pub fn title(&self) -> &str { self.host["title"].as_str().unwrap_or("?") }

    /// The zip. Fixed timestamps and order, so the same inputs give the same bytes.
    pub fn to_zip(&self) -> Result<Vec<u8>, String> {
        let mut out = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut out);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .last_modified_time(zip::DateTime::default())
                .unix_permissions(0o644);
            let files: [(&str, &[u8]); 7] = [
                ("tiffin-package.json", &self.meta_json),
                ("manifest.bin", &self.manifest_bytes),
                ("app.img", &self.image),
                ("app.elf", &self.elf),
                ("host.json", &self.host_json),
                ("host.sig", &self.host_sig),
                ("package.sig", &self.signature),
            ];
            for (name, data) in files {
                z.start_file(name, opts).map_err(|e| e.to_string())?;
                z.write_all(data).map_err(|e| e.to_string())?;
            }
            z.finish().map_err(|e| e.to_string())?;
        }
        Ok(out.into_inner())
    }

    /// Reads a package; [`Self::check`] says whether to trust it.
    pub fn from_zip(bytes: &[u8]) -> Result<Self, String> {
        let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(|e| format!("not a package: {e}"))?;
        let mut read = |name: &str| -> Result<Option<Vec<u8>>, String> {
            match z.by_name(name) {
                Ok(mut f) => {
                    let mut v = Vec::new();
                    f.read_to_end(&mut v).map_err(|e| e.to_string())?;
                    Ok(Some(v))
                }
                Err(zip::result::ZipError::FileNotFound) => Ok(None),
                Err(e) => Err(e.to_string()),
            }
        };
        let need = |v: Option<Vec<u8>>, n: &str| v.ok_or_else(|| format!("not a package: no {n}"));
        let meta_json = need(read("tiffin-package.json")?, "tiffin-package.json")?;
        let manifest_bytes = need(read("manifest.bin")?, "manifest.bin")?;
        let elf = need(read("app.elf")?, "app.elf")?;
        let image = need(read("app.img")?, "app.img")?;
        let host_json = need(read("host.json")?, "host.json")?;
        let sig64 = |v: Vec<u8>, n: &str| -> Result<[u8; 64], String> { v.try_into().map_err(|_| format!("{n} is not 64 bytes")) };
        let host_sig = sig64(need(read("host.sig")?, "host.sig")?, "host.sig")?;
        let signature = sig64(need(read("package.sig")?, "package.sig")?, "package.sig")?;
        let meta: Meta = serde_json::from_slice(&meta_json).map_err(|e| format!("tiffin-package.json: {e}"))?;
        let host = serde_json::from_slice(&host_json).map_err(|e| format!("host.json: {e}"))?;
        let manifest = Manifest::parse(&manifest_bytes).map_err(|e| format!("manifest.bin: {e:?}"))?;
        Ok(Package { meta, meta_json, manifest, manifest_bytes, image, elf, host, host_json, host_sig, signature })
    }

    pub fn app_id(&self) -> &str { core::str::from_utf8(self.manifest.app_id()).unwrap_or("?") }

    pub fn identity(&self) -> [u8; 32] { self.manifest.identity::<Sha512>() }

    /// Every check a host can do. `Ok` lists warnings; `Err` means don't install it.
    pub fn check(&self) -> Result<Vec<String>, String> {
        if !manifest_signature_ok(&self.manifest) {
            return Err("the developer signature on the manifest is invalid".into());
        }
        if image_code_hash(&self.image)? != self.manifest.code_hash {
            return Err("app.img is not the code the manifest signs".into());
        }
        if runtime_image(&self.elf)? != self.image {
            return Err("app.elf and app.img are different programs".into());
        }
        let key = VerifyingKey::from_bytes(&self.manifest.dev_pubkey).map_err(|e| e.to_string())?;
        let msg = package_message(&self.meta_json, &self.manifest_bytes, &self.image, &self.elf, &self.host_json, &self.host_sig);
        key.verify_strict(&msg, &Signature::from_bytes(&self.signature))
            .map_err(|_| "the package signature is invalid (contents changed after signing)".to_string())?;
        let hmsg = host_message(&self.identity(), self.manifest.app_version, &self.host_json);
        key.verify_strict(&hmsg, &Signature::from_bytes(&self.host_sig))
            .map_err(|_| "host.sig is not the developer's signature over host.json".to_string())?;
        if self.meta.format != FORMAT
            || self.meta.app_id != self.app_id()
            || self.meta.app_version != self.manifest.app_version
            || self.meta.ram != self.manifest.ram_bytes()
        {
            return Err("tiffin-package.json does not match the manifest".into());
        }
        if !valid_name(&self.meta.name) {
            return Err(format!("bad program name {:?}", self.meta.name));
        }
        cli::validate_host(&self.host).map_err(|e| format!("its computer side (host.json) is malformed ({e})"))?;
        if self.host_json.len() + 64 > MAX_HOST_PART {
            return Err("host.json is too large".into());
        }
        if self.manifest.permissions & SYSTEM_PERMS != 0 {
            return Err("asks for system permissions, which only the firmware's own apps have".into());
        }
        if self.manifest.ram_bytes() < tiffin_manifest::MIN_BEYOND {
            return Err("declares less RAM than a page of stack and a page of heap".into());
        }
        Ok(Vec::new())
    }
}

/// Developer key file: 64 hex digits (the ed25519 seed), as `tiffin-sign-app` writes it.
pub fn read_key_hex(text: &str) -> Result<SigningKey, String> {
    let t = text.trim();
    if t.len() != 64 {
        return Err("a developer key is 64 hex digits".into());
    }
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = u8::from_str_radix(&t[2 * i..2 * i + 2], 16).map_err(|_| "a developer key is 64 hex digits".to_string())?;
    }
    Ok(SigningKey::from_bytes(&seed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(app_version("0.1.0"), Ok(1_000));
        assert_eq!(app_version("1.2.3"), Ok(1_002_003));
        assert!(app_version("0.0.0").is_err());
        assert!(app_version("1.1000.0").is_err());
        assert!(app_version("1.0").is_err());
        assert!(app_version("1.0.0-rc1").is_err());
        assert!(app_version("5000.0.0").is_err());
        assert!(app_version("1.2.3") > app_version("1.2.2"));
        assert!(app_version("2.0.0") > app_version("1.999.999"));
    }

    #[test]
    fn wallet_paths() {
        let p = parse_wallet_path("m/84'/0'").unwrap();
        assert_eq!(p, WalletPath::new(84, 0, None).unwrap());
        assert_eq!(parse_wallet_path("m/44h/60h/3h").unwrap(), WalletPath::new(44, 60, Some(3)).unwrap());
        assert_eq!(wallet_path_string(&WalletPath::new(44, 60, Some(3)).unwrap()), "m/44'/60'/3'");
        for bad in ["m/84'", "m/84'/0", "84'/0'", "m/45'/0'", "m/84'/0'/0'/0'", "m/84'/01'", "m/84'/2147483648'", "m/84'/-1'", "m/'/0'", "m"] {
            assert!(parse_wallet_path(bad).is_err(), "{bad}");
        }
        assert_eq!(wallet_help(&p), ("Bitcoin accounts".into(), "Uses the Bitcoin accounts (SegWit) of your recovery phrase".into()));
        let eth = wallet_help(&WalletPath::new(44, 60, Some(2)).unwrap());
        assert_eq!(eth.0, "Ethereum account 2");
        assert!(eth.1.contains("every EVM chain"));
        assert_eq!(wallet_help(&WalletPath::new(44, 1237, None).unwrap()).0, "Nostr identity");
        assert_eq!(wallet_help(&WalletPath::new(44, 501, None).unwrap()).0, "Coin 501 keys");
    }

    #[test]
    fn wallet_permissions_and_paths() {
        let btc = WalletPath::new(84, 0, None).unwrap();
        let eth = WalletPath::new(44, 60, None).unwrap();
        // no paths: format 2's bits stay
        assert_eq!(resolve_wallets(perm::KEYS | perm::WALLET_ETH, &[]).unwrap(), (perm::KEYS | perm::WALLET_ETH, vec![]));
        // with paths, the bits become paths
        assert_eq!(resolve_wallets(perm::KEYS | perm::WALLET_ETH, &[btc]).unwrap(), (perm::KEYS, vec![eth, btc]));
        assert!(resolve_wallets(perm::WALLET_ETH, &[WalletPath::new(44, 60, Some(0)).unwrap()]).is_err());
        assert!(resolve_wallets(perm::WALLET_ETH | perm::WALLET_NOSTR, &[btc, WalletPath::new(86, 0, None).unwrap()]).is_err());
        let key = SigningKey::from_bytes(&[7; 32]);
        let (perms, paths) = resolve_wallets(perm::WALLET_NOSTR, &[btc]).unwrap();
        let m = sign_manifest(&key, "com.example.btc", 1, perms, &paths, 4096, [1; 64]).unwrap();
        assert!(manifest_signature_ok(&m));
        let back = Manifest::parse(&m.to_bytes()).unwrap();
        assert_eq!(back.wallets().collect::<Vec<_>>(), vec![WalletPath::new(44, 1237, None).unwrap(), btc]);
        assert_eq!(m.to_bytes().len(), tiffin_manifest::LEN_WALLETS);
    }

    #[test]
    fn perms() {
        assert_eq!(parse_perms(&["keys", "usb-frames"]), Ok(3));
        assert!(parse_perms(&["root"]).is_err());
        assert_eq!(perm_names(3), vec!["keys", "usb-frames"]);
    }

    #[test]
    fn ram_sizes() {
        assert_eq!(parse_ram("320K"), Ok(320 * 1024));
        assert_eq!(parse_ram("1MiB"), Ok(1 << 20));
        assert!(parse_ram("320").is_err());
        assert!(parse_ram("1K").is_err()); // not whole pages
        assert!(parse_ram("0K").is_err());
        assert!(parse_ram("lots").is_err());
        let key = SigningKey::from_bytes(&[7; 32]);
        let m = sign_manifest(&key, "com.example.hello", 1000, 3, &[], 320 * 1024, [1; 64]).unwrap();
        assert!(manifest_signature_ok(&m));
        assert_eq!(m.ram_bytes(), 320 * 1024);
        let mut img = IMAGE_MAGIC.to_vec();
        for w in [0x2000_0000u32, 2, 0x2000_0000, 0x1800, 0x2001_0000, 0x0100_0010] {
            img.extend_from_slice(&w.to_le_bytes());
        }
        // 0x2000_0000 .. 0x2001_1000 (17 pages) and the start page
        assert_eq!(image_span(&img), Ok(18 * RAM_PAGE));
        assert_eq!(m.format, tiffin_manifest::FORMAT);
    }

    #[test]
    fn manifest_sign_verify() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let mut m = sign_manifest(&key, "com.example.hello", 1000, 3, &[], 4096, [1; 64]).unwrap();
        assert!(manifest_signature_ok(&m));
        m.permissions |= perm::USER_PRESENCE;
        assert!(!manifest_signature_ok(&m));
        assert!(sign_manifest(&key, "Com.Example", 1, 0, &[], 4096, [0; 64]).is_err());
        assert!(sign_manifest(&key, "com.example", 1, 0, &[], 0, [0; 64]).is_err());
    }
}
