//! Tiffin app packages (`docs/package-format.md`).
//!
//! A `.tfn` is a zip:
//!
//! | File | What |
//! | --- | --- |
//! | `tiffin-package.json` | [`Meta`]: name, app id, version, description, host tool |
//! | `manifest.bin` | the 240-byte developer-signed manifest (app id, version, permissions, code hash) |
//! | `app.img` | the runtime image the device loads (`"TFNI"`, entry, sections, data) |
//! | `app.elf` | the ELF, for a firmware bundle |
//! | `package.sig` | the developer's ed25519 signature over all four ([`package_message`]) |
//!
//! The device trusts only the manifest. The package signature makes the rest (description,
//! host tool, the ELF) the developer's word too, so a host tool can show them.

pub mod cli;
pub mod elf;

use std::io::{Read, Write};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

pub use tiffin_manifest::{perm, Manifest, RAM_PAGE};

/// Magic of a runtime image.
pub const IMAGE_MAGIC: &[u8; 4] = b"TFNI";
/// `tiffin-package.json` format written by this crate.
pub const FORMAT: u32 = 2;
/// Largest runtime image the device's app manager accepts.
pub const MAX_IMAGE: usize = 256 * 1024;
const PACKAGE_DOMAIN: &[u8] = b"tiffin.package.v2\0";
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

/// Least RAM an app may declare: its code and data, a page of stack and a page of heap.
pub fn min_ram(image: &[u8]) -> Result<usize, String> { Ok(image_span(image)? + 2 * RAM_PAGE) }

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
        "host-console" => "SYSTEM: the USB console and keystrokes to the computer",
        "reset" => "SYSTEM: reset the device",
        "keystore-admin" => "SYSTEM: raw key store operations",
        _ => "unknown permission",
    }
}

/// A host program that goes with the app.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostTool {
    pub name: String,
    /// How to get it, shown to the user (never run by tools).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub install: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_tool: Option<HostTool>,
    /// The most RAM the app holds on the device, in bytes (`[package.metadata.tiffin] ram`);
    /// 0: not declared (manifest format 1).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ram: usize,
    /// The app's commands for the computer (`[package.metadata.tiffin.cli]`, [`cli`]): the
    /// tiffin CLI runs them as `tiffin NAME COMMAND`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli: Option<serde_json::Value>,
    /// A standard host integration the tiffin CLI sets up ([`cli::ADAPTERS`]).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub adapter: String,
    /// The tool that built it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub built_with: String,
}

fn is_zero(n: &usize) -> bool { *n == 0 }

pub fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// The message `package.sig` signs.
pub fn package_message(meta_json: &[u8], manifest: &[u8], image: &[u8], elf: &[u8]) -> Vec<u8> {
    let mut m = PACKAGE_DOMAIN.to_vec();
    for part in [meta_json, manifest, image, elf] {
        m.extend_from_slice(&Sha512::digest(part));
    }
    m
}

/// Ed25519 verification of a manifest's own signature.
pub fn manifest_signature_ok(m: &Manifest) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(&m.dev_pubkey) else { return false };
    let (msg, n) = m.signed_message();
    key.verify_strict(&msg[..n], &Signature::from_bytes(&m.signature)).is_ok()
}

/// Signs a manifest for this code with `key`.
pub fn sign_manifest(key: &SigningKey, app_id: &str, app_version: u32, permissions: u32, code_hash: [u8; 64]) -> Result<Manifest, String> {
    sign_manifest_ram(key, app_id, app_version, permissions, 0, code_hash)
}

/// As [`sign_manifest`], declaring the app's RAM (`ram` bytes; 0: not declared, format 1).
pub fn sign_manifest_ram(
    key: &SigningKey,
    app_id: &str,
    app_version: u32,
    permissions: u32,
    ram: usize,
    code_hash: [u8; 64],
) -> Result<Manifest, String> {
    if !tiffin_manifest::valid_app_id(app_id.as_bytes()) {
        return Err(format!("app id {app_id:?}: want 1-64 characters of a-z 0-9 . - (e.g. com.example.hello)"));
    }
    let mut m = Manifest::new(app_id.as_bytes(), app_version, permissions, key.verifying_key().to_bytes(), code_hash)
        .map_err(|e| format!("manifest: {e:?}"))?;
    if ram != 0 {
        m = m.with_ram(ram).map_err(|e| format!("manifest: ram {e:?}"))?;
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
    pub signature: Option<[u8; 64]>,
}

impl Package {
    /// Builds and signs a package from an app ELF.
    pub fn build(key: &SigningKey, mut meta: Meta, permissions: u32, elf: Vec<u8>) -> Result<Self, String> {
        if !valid_name(&meta.name) {
            return Err(format!("program name {:?}: want [A-Za-z0-9_-]", meta.name));
        }
        if let Some(c) = &meta.cli {
            cli::validate(c).map_err(|e| format!("[package.metadata.tiffin.cli] {e}"))?;
        }
        if !meta.adapter.is_empty() && !cli::ADAPTERS.contains(&meta.adapter.as_str()) {
            return Err(format!("adapter {:?}: one of {}", meta.adapter, cli::ADAPTERS.join(", ")));
        }
        if permissions & SYSTEM_PERMS != 0 {
            return Err("system permissions (host-console, reset, keystore-admin) are only granted to the firmware's own apps".into());
        }
        let image = runtime_image(&elf)?;
        if image.len() > MAX_IMAGE {
            return Err(format!("the runtime image is {} bytes; the device takes up to {MAX_IMAGE}", image.len()));
        }
        if meta.ram != 0 && meta.ram < min_ram(&image)? {
            return Err(format!(
                "ram = {} KiB is less than the app's code and data need ({} KiB)",
                meta.ram / 1024,
                min_ram(&image)? / 1024
            ));
        }
        let manifest =
            sign_manifest_ram(key, &meta.app_id, meta.app_version, permissions, meta.ram, image_code_hash(&image)?)?;
        meta.format = FORMAT;
        let meta_json = serde_json::to_vec_pretty(&meta).map_err(|e| e.to_string())?;
        let manifest_bytes = manifest.to_bytes().to_vec();
        let sig = key.sign(&package_message(&meta_json, &manifest_bytes, &image, &elf)).to_bytes();
        Ok(Package { meta, meta_json, manifest, manifest_bytes, image, elf, signature: Some(sig) })
    }

    /// The zip. Fixed timestamps and order, so the same inputs give the same bytes.
    pub fn to_zip(&self) -> Result<Vec<u8>, String> {
        let mut out = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut out);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .last_modified_time(zip::DateTime::default())
                .unix_permissions(0o644);
            let mut files: Vec<(&str, &[u8])> = vec![
                ("tiffin-package.json", &self.meta_json),
                ("manifest.bin", &self.manifest_bytes),
                ("app.img", &self.image),
                ("app.elf", &self.elf),
            ];
            if let Some(sig) = &self.signature {
                files.push(("package.sig", sig));
            }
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
        let image = match read("app.img")? {
            Some(i) => i,
            None => runtime_image(&elf)?,
        };
        let signature = match read("package.sig")? {
            Some(s) => Some(s.try_into().map_err(|_| "package.sig is not 64 bytes".to_string())?),
            None => None,
        };
        let meta: Meta = serde_json::from_slice(&meta_json).map_err(|e| format!("tiffin-package.json: {e}"))?;
        let manifest = Manifest::parse(&manifest_bytes).map_err(|e| format!("manifest.bin: {e:?}"))?;
        Ok(Package { meta, meta_json, manifest, manifest_bytes, image, elf, signature })
    }

    pub fn app_id(&self) -> &str { core::str::from_utf8(self.manifest.app_id()).unwrap_or("?") }

    pub fn identity(&self) -> [u8; 32] { self.manifest.identity::<Sha512>() }

    /// Every check a host can do. `Ok` lists warnings (e.g. an old package without a package
    /// signature); `Err` means don't install it.
    pub fn check(&self) -> Result<Vec<String>, String> {
        let mut warn = Vec::new();
        if !manifest_signature_ok(&self.manifest) {
            return Err("the developer signature on the manifest is invalid".into());
        }
        if image_code_hash(&self.image)? != self.manifest.code_hash {
            return Err("app.img is not the code the manifest signs".into());
        }
        if runtime_image(&self.elf)? != self.image {
            return Err("app.elf and app.img are different programs".into());
        }
        match (&self.signature, self.meta.format) {
            (Some(sig), _) => {
                let key = VerifyingKey::from_bytes(&self.manifest.dev_pubkey).map_err(|e| e.to_string())?;
                let msg = package_message(&self.meta_json, &self.manifest_bytes, &self.image, &self.elf);
                key.verify_strict(&msg, &Signature::from_bytes(sig))
                    .map_err(|_| "the package signature is invalid (contents changed after signing)".to_string())?;
                if self.meta.app_id != self.app_id()
                    || self.meta.app_version != self.manifest.app_version
                    || self.meta.ram != self.manifest.ram_bytes().unwrap_or(0)
                {
                    return Err("tiffin-package.json does not match the manifest".into());
                }
            }
            (None, 1) => warn.push("format 1 package: only the manifest is signed (description and host tool are not)".into()),
            (None, _) => return Err("no package signature".into()),
        }
        if !valid_name(&self.meta.name) {
            return Err(format!("bad program name {:?}", self.meta.name));
        }
        if let Some(c) = &self.meta.cli {
            cli::validate(c).map_err(|e| format!("its commands for the computer are malformed ({e})"))?;
        }
        if !self.meta.adapter.is_empty() && !cli::ADAPTERS.contains(&self.meta.adapter.as_str()) {
            warn.push(format!("works through {:?}, which this tool doesn't know", self.meta.adapter));
        }
        if self.manifest.permissions & SYSTEM_PERMS != 0 {
            warn.push("asks for SYSTEM permissions: only a firmware bundle can grant them".into());
        }
        match self.manifest.ram_bytes() {
            None => warn.push("declares no RAM: the device can't promise it room, or keep it from taking others' (ram in [package.metadata.tiffin])".into()),
            Some(r) if r < min_ram(&self.image)? => return Err("declares less RAM than its own code and data".into()),
            Some(_) => {}
        }
        Ok(warn)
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
        let m = sign_manifest_ram(&key, "com.example.hello", 1000, 3, 320 * 1024, [1; 64]).unwrap();
        assert!(manifest_signature_ok(&m));
        assert_eq!(m.ram_bytes(), Some(320 * 1024));
        let mut img = IMAGE_MAGIC.to_vec();
        for w in [0x2000_0000u32, 2, 0x2000_0000, 0x1800, 0x2001_0000, 0x0100_0010] {
            img.extend_from_slice(&w.to_le_bytes());
        }
        // 0x2000_0000 .. 0x2001_1000 (17 pages) and the start page
        assert_eq!(image_span(&img), Ok(18 * RAM_PAGE));
        assert_eq!(min_ram(&img), Ok(20 * RAM_PAGE));
    }

    #[test]
    fn manifest_sign_verify() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let mut m = sign_manifest(&key, "com.example.hello", 1000, 3, [1; 64]).unwrap();
        assert!(manifest_signature_ok(&m));
        m.permissions |= perm::USER_PRESENCE;
        assert!(!manifest_signature_ok(&m));
        assert!(sign_manifest(&key, "Com.Example", 1, 0, [0; 64]).is_err());
    }
}
