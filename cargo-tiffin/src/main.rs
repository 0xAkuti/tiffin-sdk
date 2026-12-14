//! cargo-tiffin: create, build, sign and package Tiffin apps (https://tiffin.akuti.xyz/docs/develop/overview/).

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

mod package;

use package::{hex, Meta, Package};

use ed25519_dalek::SigningKey;
use serde_json::Value;
use sha2::{Digest, Sha256};

const USAGE: &str = "\
cargo tiffin: make Tiffin apps

    cargo tiffin new PATH [--id APP_ID]    a new app project (with a release workflow)
    cargo tiffin setup                     install the Rust toolchain and the Xous target
    cargo tiffin keygen [--out FILE]       your developer key (signs every release; back it up)
    cargo tiffin build [-p PACKAGE]... [--locked] [--tag TAG] [--ref REF]
                                        build, sign and package: target/tiffin/NAME-VERSION.tfn
                                        (--ref, else --tag: the git ref a page-url's {ref} names)
    cargo tiffin verify PKG [-p PACKAGE]   rebuild here and compare the code with a package
    cargo tiffin info PKG                  show and check a package
    cargo tiffin index --source SOURCE PKG...
                                        index entries for packages (an app list people can search)

Developer key: $TIFFIN_DEVELOPER_KEY (64 hex digits, e.g. a CI secret), else the file
$TIFFIN_DEVELOPER_KEY_FILE, else ~/.config/tiffin/developer.key.";

/// Rust release the Xous std sysroot is built for, its download and its SHA-256.
const RUST_VERSION: &str = "1.98.1";
const SYSROOT_URL: &str =
    "https://github.com/betrusted-io/rust/releases/download/1.98.1.2/riscv32imac-unknown-xous_1.98.1.zip";
const SYSROOT_SHA256: &str = "e33e056f8d2d8d7d7d86fdb960f82efa29208556f13f387138567824eca8055a";
const TARGET: &str = "riscv32imac-unknown-xous-elf";
/// The SDK release a new app depends on (tiffin-app) and its workflow installs (cargo-tiffin):
/// this cargo-tiffin's MAJOR.MINOR, from crates.io.
fn sdk_version() -> String {
    format!("{}.{}", env!("CARGO_PKG_VERSION_MAJOR"), env!("CARGO_PKG_VERSION_MINOR"))
}

/// `cargo install` arguments for this release line (`--version` wants a range, not a bare `0.1`).
fn install_args() -> String {
    format!("cargo-tiffin --version ^{}", sdk_version())
}

type Res<T> = Result<T, String>;

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(|s| s.as_str()) == Some("tiffin") {
        args.remove(0); // run as `cargo tiffin`
    }
    let r = match args.first().map(|s| s.as_str()) {
        Some("new") => cmd_new(&args[1..]),
        Some("setup") => cmd_setup(),
        Some("keygen") => cmd_keygen(&args[1..]),
        Some("build") => cmd_build(&args[1..]),
        Some("verify") => cmd_verify(&args[1..]),
        Some("info") => cmd_info(&args[1..]),
        Some("index") => cmd_index(&args[1..]),
        Some("-V" | "--version") => {
            println!("cargo-tiffin {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => {
            println!("{USAGE}");
            Ok(())
        }
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cargo tiffin: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `--flag VALUE` options, repeated ones in order, and positional arguments.
struct Args {
    opts: Vec<(String, Option<String>)>,
    pos: Vec<String>,
}

fn parse_args(a: &[String], with_value: &[&str], flags: &[&str]) -> Res<Args> {
    let mut opts = Vec::new();
    let mut pos = Vec::new();
    let mut i = 0;
    while i < a.len() {
        let s = &a[i];
        if with_value.contains(&s.as_str()) {
            let v = a.get(i + 1).ok_or_else(|| format!("{s} needs a value"))?;
            opts.push((s.clone(), Some(v.clone())));
            i += 2;
        } else if flags.contains(&s.as_str()) {
            opts.push((s.clone(), None));
            i += 1;
        } else if s.starts_with('-') {
            return Err(format!("unknown option {s}\n\n{USAGE}"));
        } else {
            pos.push(s.clone());
            i += 1;
        }
    }
    Ok(Args { opts, pos })
}

impl Args {
    fn get(&self, k: &str) -> Option<&str> {
        self.opts.iter().find(|(n, _)| n == k).and_then(|(_, v)| v.as_deref())
    }
    fn all(&self, k: &str) -> Vec<String> {
        self.opts.iter().filter(|(n, _)| n == k).filter_map(|(_, v)| v.clone()).collect()
    }
    fn has(&self, k: &str) -> bool { self.opts.iter().any(|(n, _)| n == k) }
}

fn run(cmd: &mut Command) -> Res<()> {
    let st = cmd.status().map_err(|e| format!("{:?}: {e}", cmd.get_program()))?;
    if st.success() { Ok(()) } else { Err(format!("{:?} failed ({st})", cmd.get_program())) }
}

fn output(cmd: &mut Command) -> Res<String> {
    let o = cmd.output().map_err(|e| format!("{:?}: {e}", cmd.get_program()))?;
    if !o.status.success() {
        return Err(format!("{:?} failed: {}", cmd.get_program(), String::from_utf8_lossy(&o.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

fn cargo() -> Command { Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into())) }

fn home() -> PathBuf { PathBuf::from(std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).unwrap_or_default()) }

fn fingerprint(pubkey: &[u8; 32]) -> String { hex(&pubkey[..8]) }

// --- new ---

const TEMPLATE: &[(&str, &str)] = &[
    ("Cargo.toml", include_str!("../template/Cargo.toml.tmpl")),
    ("rust-toolchain.toml", include_str!("../template/rust-toolchain.toml")),
    (".gitignore", include_str!("../template/.gitignore")),
    ("README.md", include_str!("../template/README.md")),
    ("src/main.rs", include_str!("../template/src/main.rs")),
    (".github/workflows/release.yml", include_str!("../template/.github/workflows/release.yml")),
];

fn cmd_new(a: &[String]) -> Res<()> {
    let a = parse_args(a, &["--id", "--sdk-path"], &[])?;
    let [path] = a.pos.as_slice() else { return Err("usage: cargo tiffin new PATH [--id APP_ID]".into()) };
    let dir = Path::new(path);
    let name = dir.file_name().and_then(|n| n.to_str()).ok_or("bad path")?.to_string();
    if !package::valid_name(&name) {
        return Err(format!("{name:?}: an app name is letters, digits, - and _"));
    }
    let id = a.get("--id").map(str::to_string).unwrap_or_else(|| format!("com.example.{}", name.to_lowercase().replace('_', "-")));
    if !tiffin_manifest::valid_app_id(id.as_bytes()) {
        return Err(format!("app id {id:?}: want 1-64 characters of a-z 0-9 . - (e.g. com.example.hello)"));
    }
    if dir.exists() {
        return Err(format!("{path} exists"));
    }
    let dep = match a.get("--sdk-path") {
        Some(p) => {
            let p = std::fs::canonicalize(p).map_err(|e| format!("{p}: {e}"))?.join("crates/tiffin-app");
            format!("{{ path = {:?} }}", p.display().to_string())
        }
        None => format!("\"{}\"", sdk_version()),
    };
    let install = install_args();
    let fill = |s: &str| {
        s.replace("@@name@@", &name)
            .replace("@@id@@", &id)
            .replace("@@tiffin_app_dep@@", &dep)
            .replace("@@cargo_tiffin_install@@", &install)
    };
    for (rel, text) in TEMPLATE {
        let f = dir.join(fill(rel));
        std::fs::create_dir_all(f.parent().unwrap()).map_err(|e| e.to_string())?;
        std::fs::write(&f, fill(text)).map_err(|e| format!("{}: {e}", f.display()))?;
    }
    if Command::new("git").arg("init").arg("-q").arg(dir).status().is_err() {
        println!("(git not found; not a repository yet)");
    }
    println!("Created {path}: app {id}");
    if id.starts_with("com.example.") {
        println!("  set your own app id in Cargo.toml [package.metadata.tiffin] before the first release");
    }
    println!("Next:\n  cd {path}\n  cargo tiffin setup     # once per computer\n  cargo tiffin keygen    # once per developer\n  cargo tiffin build\n  tiffin install target/tiffin/{name}-0.1.0.tfn");
    Ok(())
}

// --- setup ---

/// `rustc` for the pinned release: the one on PATH (or chosen by rust-toolchain.toml) if it
/// is that release, else `rustc +RELEASE` through rustup.
fn rustc() -> Command {
    let mut c = Command::new("rustc");
    if !plain_rustc_pinned() && which("rustup") {
        c.arg(format!("+{RUST_VERSION}"));
    }
    c
}

fn plain_rustc_pinned() -> bool {
    let o = Command::new("rustc").arg("--version").output().ok().filter(|o| o.status.success());
    o.is_some_and(|o| String::from_utf8_lossy(&o.stdout).starts_with(&format!("rustc {RUST_VERSION} ")))
}

fn sysroot() -> Res<PathBuf> { Ok(PathBuf::from(output(rustc().arg("--print").arg("sysroot"))?)) }

fn which(prog: &str) -> bool { Command::new(prog).arg("--version").output().map(|o| o.status.success()).unwrap_or(false) }

fn target_installed(root: &Path) -> bool { root.join("lib/rustlib").join(TARGET).join("lib").is_dir() }

fn cmd_setup() -> Res<()> {
    if plain_rustc_pinned() {
    } else if which("rustup") {
        run(Command::new("rustup").args(["toolchain", "install", RUST_VERSION, "--profile", "minimal"]))?;
    } else {
        println!("no rustup: using the rustc on PATH, which must be {RUST_VERSION}");
    }
    let v = output(rustc().arg("--version"))?;
    if !v.starts_with(&format!("rustc {RUST_VERSION} ")) {
        return Err(format!("{v}: the Xous target needs rustc {RUST_VERSION}"));
    }
    let root = sysroot()?;
    if target_installed(&root) {
        println!("{TARGET} is installed in {}", root.display());
        return Ok(());
    }
    println!("downloading the Xous std library for rustc {RUST_VERSION}");
    let tmp = std::env::temp_dir().join(format!("tiffin-xous-sysroot-{}.zip", std::process::id()));
    run(Command::new("curl").args(["-fL", "--retry", "3", "-o"]).arg(&tmp).arg(SYSROOT_URL))?;
    let zip_bytes = std::fs::read(&tmp).map_err(|e| e.to_string())?;
    std::fs::remove_file(&tmp).ok();
    let got = hex(&Sha256::digest(&zip_bytes));
    if got != SYSROOT_SHA256 {
        return Err(format!("the download has SHA-256 {got}, expected {SYSROOT_SHA256}; not installing it"));
    }
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes)).map_err(|e| e.to_string())?;
    z.extract(&root).map_err(|e| format!("unpacking into {}: {e}", root.display()))?;
    if !target_installed(&root) {
        return Err(format!("unpacked, but {} has no {TARGET}", root.display()));
    }
    println!("{TARGET} installed in {}", root.display());
    Ok(())
}

// --- keys ---

fn default_key_file() -> PathBuf {
    if let Some(f) = std::env::var_os("TIFFIN_DEVELOPER_KEY_FILE") {
        return PathBuf::from(f);
    }
    let base = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| home().join(".config"));
    base.join("tiffin").join("developer.key")
}

fn developer_key() -> Res<(SigningKey, String)> {
    if let Ok(k) = std::env::var("TIFFIN_DEVELOPER_KEY") {
        return Ok((package::read_key_hex(&k).map_err(|e| format!("$TIFFIN_DEVELOPER_KEY: {e}"))?, "$TIFFIN_DEVELOPER_KEY".into()));
    }
    let f = default_key_file();
    let text = std::fs::read_to_string(&f)
        .map_err(|_| format!("no developer key ({}); create one with `cargo tiffin keygen`", f.display()))?;
    Ok((package::read_key_hex(&text).map_err(|e| format!("{}: {e}", f.display()))?, f.display().to_string()))
}

fn cmd_keygen(a: &[String]) -> Res<()> {
    let a = parse_args(a, &["--out"], &[])?;
    let f = a.get("--out").map(PathBuf::from).unwrap_or_else(default_key_file);
    if f.exists() {
        return Err(format!("{} exists; not replacing a key (a new key makes your apps new apps)", f.display()));
    }
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| e.to_string())?;
    let key = SigningKey::from_bytes(&seed);
    if let Some(d) = f.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut fh = o.open(&f).map_err(|e| format!("{}: {e}", f.display()))?;
    std::io::Write::write_all(&mut fh, format!("{}\n", hex(&seed)).as_bytes()).map_err(|e| e.to_string())?;
    seed.fill(0);
    let pk = key.verifying_key().to_bytes();
    println!("developer key {} in {}", fingerprint(&pk), f.display());
    println!("  public key {}", hex(&pk));
    println!("Back this file up and keep it secret. Every release of your apps must be signed with it:");
    println!("an app's keys and sealed data belong to (developer key, app id), so an app signed with");
    println!("another key is another app, and anyone with this key can publish updates as you.");
    Ok(())
}

// --- build ---

struct AppPkg {
    package: String,
    bin: String,
    meta: Meta,
    permissions: u32,
    /// `usb`: the USB interfaces it declares
    usb: package::Usb,
    /// `wallets`: the wallet paths it may use (`m/84'/0'`, `ed25519:m/44'/501'`, ...)
    wallets: Vec<package::WalletPath>,
    /// `host.json`: the app's name for people, its commands and screen.
    host: Value,
    /// `page`: the file of its page in the web app, from the app's directory
    page: Option<PathBuf>,
    /// `page-url`: where browsers download the page; `{version}` and `{ref}` (`--ref`) filled in
    page_url: Option<String>,
}

struct Workspace {
    root: PathBuf,
    target_dir: PathBuf,
    apps: Vec<AppPkg>,
}

fn s(v: &Value, k: &str) -> String { v.get(k).and_then(Value::as_str).unwrap_or_default().to_string() }

fn workspace() -> Res<Workspace> {
    let out = output(cargo().args(["metadata", "--format-version", "1", "--no-deps"]))?;
    let m: Value = serde_json::from_str(&out).map_err(|e| e.to_string())?;
    let mut apps = Vec::new();
    for p in m["packages"].as_array().cloned().unwrap_or_default() {
        let Some(b) = p.get("metadata").and_then(|m| m.get("tiffin")) else { continue };
        let package = s(&p, "name");
        let err = |e: String| format!("{package}: [package.metadata.tiffin] {e}");
        let bins: Vec<String> = p["targets"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|t| t["kind"].as_array().is_some_and(|k| k.iter().any(|k| k == "bin")))
            .map(|t| s(t, "name"))
            .collect();
        let [bin] = bins.as_slice() else { return Err(err(format!("want exactly one binary, found {}", bins.len()))) };
        let version = s(&p, "version");
        let app_version = match b.get("app-version") {
            Some(v) => v.as_u64().filter(|&v| v > 0 && v <= u32::MAX as u64).ok_or_else(|| err("app-version: want 1..2^32".into()))? as u32,
            None => package::app_version(&version).map_err(err)?,
        };
        let permissions = permissions(b).map_err(err)?;
        let dir = Path::new(&s(&p, "manifest_path")).with_file_name("");
        let usb = usb_declarations(b, &dir).map_err(err)?;
        let wallets = match b.get("wallets") {
            Some(Value::Array(a)) => a
                .iter()
                .map(|v| package::parse_wallet_path(v.as_str().unwrap_or("?")))
                .collect::<Result<Vec<_>, _>>()
                .map_err(err)?,
            None => Vec::new(),
            _ => return Err(err("wallets: want a list of paths such as \"m/84'/0'\" or \"ed25519:m/44'/501'\"".into())),
        };
        package::check_wallets(&wallets).map_err(err)?;
        let ram = match b.get("ram") {
            Some(Value::String(r)) => package::parse_ram(r).map_err(err)?,
            _ => return Err(err("needs ram = \"128K\": the RAM the app holds beyond its code and data (heap, stacks; tiffin list shows it)".into())),
        };
        let meta = Meta {
            format: package::FORMAT,
            name: bin.clone(),
            app_id: s(b, "id"),
            version,
            app_version,
            description: if b.get("description").is_some() { s(b, "description") } else { s(&p, "description") },
            homepage: s(&p, "homepage"),
            repository: s(&p, "repository"),
            license: s(&p, "license"),
            ram,
            built_with: format!("cargo-tiffin {}", env!("CARGO_PKG_VERSION")),
        };
        if meta.app_id.is_empty() {
            return Err(err("needs id = \"com.example.app\"".into()));
        }
        // the computer side (host.json): what people see, and how the computer uses the app
        let title = b.get("title").and_then(Value::as_str).ok_or_else(|| err("needs title = \"…\": the app's name for people".into()))?;
        let mut host = serde_json::json!({ "title": title });
        let about = if b.get("about").is_some() { s(b, "about") } else { meta.description.clone() };
        if !about.is_empty() {
            host["about"] = about.into();
        }
        for (key, from) in [("developer", "developer"), ("adapter", "adapter"), ("host_tool", "host-tool"), ("cli", "cli"), ("screen", "screen")] {
            if let Some(v) = b.get(from) {
                host[key] = v.clone();
            }
        }
        match b.get("icon") {
            None => {}
            Some(Value::String(f)) => {
                let path = Path::new(&s(&p, "manifest_path")).with_file_name("").join(f);
                let svg = std::fs::read_to_string(&path).map_err(|e| err(format!("icon: {}: {e}", path.display())))?;
                host["icon"] = svg.trim().into();
            }
            _ => return Err(err("icon: want the file of the app's icon, such as \"icon.svg\"".into())),
        }
        if let Some(c) = b.get("color") {
            host["color"] = c.clone();
        }
        package::cli::validate_host(&host).map_err(err)?;
        let page = match b.get("page") {
            None => None,
            Some(Value::String(f)) => Some(Path::new(&s(&p, "manifest_path")).with_file_name("").join(f)),
            _ => return Err(err("page: want the file of the app's page, such as \"page.html\"".into())),
        };
        let page_url = match b.get("page-url") {
            None => None,
            Some(Value::String(u)) if page.is_some() => Some(u.clone()),
            Some(Value::String(_)) => return Err(err("page-url needs page = \"page.html\"".into())),
            _ => return Err(err("page-url: want a link such as \"https://raw.githubusercontent.com/you/app/{ref}/page.html\"".into())),
        };
        apps.push(AppPkg { package, bin: bin.clone(), meta, permissions, usb, wallets, host, page, page_url });
    }
    Ok(Workspace { root: PathBuf::from(s(&m, "workspace_root")), target_dir: PathBuf::from(s(&m, "target_directory")), apps })
}

fn select<'a>(ws: &'a Workspace, names: &[String]) -> Res<Vec<&'a AppPkg>> {
    if ws.apps.is_empty() {
        return Err("no package here has [package.metadata.tiffin] (cargo tiffin new makes one)".into());
    }
    if names.is_empty() {
        return Ok(ws.apps.iter().collect());
    }
    names
        .iter()
        .map(|n| ws.apps.iter().find(|a| &a.package == n).ok_or_else(|| format!("no Tiffin app package {n}")))
        .collect()
}

/// Builds the app's ELF. Paths are remapped so a build doesn't depend on where the source or
/// the cargo home is: the same source, lockfile and toolchain give the same code hash.
fn compile(ws: &Workspace, app: &AppPkg, locked: bool) -> Res<Vec<u8>> {
    let root = sysroot()?;
    if !target_installed(&root) {
        return Err(format!("the {TARGET} target is not installed; run `cargo tiffin setup`"));
    }
    let cargo_home = std::env::var_os("CARGO_HOME").map(PathBuf::from).unwrap_or_else(|| home().join(".cargo"));
    let remap = |from: &Path, to: &str| format!("\"--remap-path-prefix={}={to}\"", from.display());
    let flags = format!(
        "target.{TARGET}.rustflags=[{}, {}]",
        remap(&ws.root, "/app"),
        remap(&cargo_home, "/cargo")
    );
    let mut c = cargo();
    c.args(["build", "--release", "--target", TARGET, "-p", &app.package, "--config", &flags]);
    if locked {
        c.arg("--locked");
    }
    run(&mut c)?;
    let elf = ws.target_dir.join(TARGET).join("release").join(&app.bin);
    std::fs::read(&elf).map_err(|e| format!("{}: {e}", elf.display()))
}

fn describe(p: &Package) {
    let m = &p.manifest;
    println!("  app         {} {} ({}, app version {})", p.title(), p.meta.version, p.app_id(), m.app_version);
    if let Some(a) = p.host["about"].as_str() {
        println!("  about       {a}");
    }
    println!("  developer   {}  (key {})", fingerprint(&m.dev_pubkey), hex(&m.dev_pubkey));
    println!("  identity    {}", hex(&p.identity()[..8]));
    println!("  code hash   {}", hex(&m.code_hash[..8]));
    println!("  image       {} bytes", p.image.len());
    let names = package::perm_names(m.permissions);
    println!("  permissions {}", if names.is_empty() { "none".to_string() } else { names.join(", ") });
    println!(
        "  ram         {} KiB for heap and stacks, besides {} KiB of code and data (read-only parts run from the store when kept)",
        m.ram_bytes() / 1024,
        package::image_span(&p.image).unwrap_or(0) / 1024
    );
    if let Some(c) = p.host.get("cli") {
        let names: Vec<&str> = c["commands"].as_array().into_iter().flatten().filter_map(|c| c["name"].as_str()).collect();
        println!("  commands    tiffin {} {}", c["name"].as_str().unwrap_or("?"), names.join("|"));
    }
    if p.host.get("screen").is_some() {
        println!("  screen      yes (tiffin tui)");
    }
    if let Some(i) = p.host["icon"].as_str() {
        println!("  icon        {} bytes{}", i.len(), p.host["color"].as_str().map(|c| format!(", on {c}")).unwrap_or_default());
    }
    if let Some(a) = p.host["adapter"].as_str() {
        println!("  adapter     {a}");
    }
    if let Some(page) = &p.page {
        println!("  page        {} KiB (the web app shows it)", page.len().div_ceil(1024));
        if let Some(u) = p.host["page"]["url"].as_str() {
            println!("  page link   {u}");
        }
    }
    for n in &names {
        println!("    {n}: {}", package::perm_help(n));
    }
    for (i, e) in m.usb().entries().enumerate() {
        println!("  usb {i}       {}", package::usb_label(&e));
    }
    for w in m.wallets() {
        let (title, line) = package::wallet_help(&w);
        println!("  wallet      {} {title}: {line}", package::wallet_path_string(&w));
    }
    if let Some(h) = p.host.get("host_tool") {
        println!("  host tool   {} {}", h["name"].as_str().unwrap_or("?"), h["install"].as_str().unwrap_or(""));
    }
}

fn cmd_build(a: &[String]) -> Res<()> {
    let a = parse_args(a, &["-p", "--package", "--tag", "--out-dir", "--ref"], &["--locked"])?;
    let ws = workspace()?;
    let mut names = a.all("-p");
    names.extend(a.all("--package"));
    let apps = select(&ws, &names)?;
    // a release tag names the version: vX.Y.Z, or PACKAGE-vX.Y.Z in a repository of several apps
    if let Some(tag) = a.get("--tag") {
        for app in &apps {
            let v = &app.meta.version;
            if tag != format!("v{v}") && tag != format!("{}-v{v}", app.package) {
                return Err(format!("tag {tag}, but {} is version {v} (want v{v} or {}-v{v})", app.package, app.package));
            }
        }
    }
    let (key, key_src) = developer_key()?;
    let out_dir = a.get("--out-dir").map(PathBuf::from).unwrap_or_else(|| ws.target_dir.join("tiffin"));
    std::fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
    for app in apps {
        let page = match &app.page {
            Some(f) => Some(std::fs::read(f).map_err(|e| format!("{}: page {}: {e}", app.package, f.display()))?),
            None => None,
        };
        // the page's link: {ref} is the git ref the page is published at (a release tag)
        let page_url = match (&app.page_url, a.get("--ref").or(a.get("--tag"))) {
            (Some(u), _) if !u.contains("{ref}") => Some(u.replace("{version}", &app.meta.version)),
            (Some(u), Some(r)) => Some(u.replace("{version}", &app.meta.version).replace("{ref}", r)),
            (Some(_), None) => {
                println!("{}: page-url names {{ref}}: without --ref or --tag, the package has no page link", app.package);
                None
            }
            (None, _) => None,
        };
        let elf = compile(&ws, app, a.has("--locked"))?;
        let p = Package::build(&key, app.meta.clone(), app.permissions, &app.usb, &app.wallets, elf, app.host.clone(), page, page_url.as_deref())
            .map_err(|e| format!("{}: {e}", app.package))?;
        p.check().map_err(|e| format!("{}: self-check failed: {e}", app.package))?;
        let out = out_dir.join(format!("{}-{}.tfn", app.bin, app.meta.version));
        std::fs::write(&out, p.to_zip()?).map_err(|e| format!("{}: {e}", out.display()))?;
        println!("{}: signed with {key_src}", out.display());
        describe(&p);
    }
    Ok(())
}

fn read_package(path: &str) -> Res<Package> {
    let b = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    Package::from_zip(&b).map_err(|e| format!("{path}: {e}"))
}

fn cmd_verify(a: &[String]) -> Res<()> {
    let a = parse_args(a, &["-p", "--package"], &["--locked"])?;
    let [path] = a.pos.as_slice() else { return Err("usage: cargo tiffin verify PKG [-p PACKAGE]".into()) };
    let pkg = read_package(path)?;
    let ws = workspace()?;
    let mut names = a.all("-p");
    names.extend(a.all("--package"));
    let app = match select(&ws, &names)?.as_slice() {
        [one] => *one,
        many => many
            .iter()
            .find(|a| a.meta.app_id == pkg.app_id())
            .copied()
            .ok_or_else(|| format!("no package here builds {}; pass -p", pkg.app_id()))?,
    };
    let image = package::runtime_image(&compile(&ws, app, a.has("--locked"))?)?;
    let built = package::image_code_hash(&image)?;
    println!("package   {}  {}", hex(&pkg.manifest.code_hash[..8]), path);
    println!("built     {}  {} ({})", hex(&built[..8]), app.package, ws.root.display());
    if built == pkg.manifest.code_hash {
        println!("same code: this source builds exactly the code the developer signed");
        Ok(())
    } else {
        Err("different code (other source, lockfile, toolchain or build settings)".into())
    }
}

fn cmd_info(a: &[String]) -> Res<()> {
    let [path] = a else { return Err("usage: cargo tiffin info PKG".into()) };
    let p = read_package(path)?;
    println!("{path}:");
    describe(&p);
    match p.check() {
        Ok(w) => {
            println!("  checks      ok (manifest, host part and package signatures, code hash, image matches the ELF)");
            for w in w {
                println!("  warning     {w}");
            }
            Ok(())
        }
        Err(e) => Err(format!("{path}: {e}")),
    }
}

fn cmd_index(a: &[String]) -> Res<()> {
    let a = parse_args(a, &["--source", "--name", "--developer-name", "--developer-url"], &[])?;
    let source = a
        .get("--source")
        .ok_or("usage: cargo tiffin index --source github:OWNER/REPO [--developer-name NAME] [--developer-url URL] PKG...")?;
    let url = a.get("--developer-url");
    if url.is_some_and(|u| !u.starts_with("https://") || u.len() > 200 || u.chars().any(|c| c.is_whitespace())) {
        return Err("--developer-url: an https:// address (200 characters at most)".into());
    }
    let mut apps = Vec::new();
    for path in &a.pos {
        let p = read_package(path)?;
        p.check().map_err(|e| format!("{path}: {e}"))?;
        let mut e = serde_json::json!({
            "name": p.meta.name.trim_start_matches("tiffin-"),
            "title": p.title(),
            "app_id": p.app_id(),
            "developer": hex(&p.manifest.dev_pubkey),
            "description": p.meta.description,
            "source": source,
            "package": p.meta.name,
        });
        if !p.meta.homepage.is_empty() {
            e["homepage"] = p.meta.homepage.clone().into();
        }
        // the store shows the icon before anyone downloads the package
        for k in ["icon", "color"] {
            if let Some(v) = p.host.get(k) {
                e[k] = v.clone();
            }
        }
        // the name people see for the developer key: the index vouches for it
        let named = a.get("--developer-name").or_else(|| p.host["developer"].as_str());
        if let Some(n) = named.filter(|n| !n.trim().is_empty()) {
            if n.chars().count() > 48 {
                return Err("--developer-name: at most 48 characters".into());
            }
            e["developer_name"] = n.into();
        }
        // where people learn more about the developer: vouched for by the index, like the name
        if let Some(u) = url {
            e["developer_url"] = u.into();
        }
        apps.push(e);
    }
    let index = serde_json::json!({ "format": 1, "name": a.get("--name").unwrap_or("apps"), "apps": apps });
    println!("{}", serde_json::to_string_pretty(&index).unwrap());
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn new_apps_install_this_release_line() {
        let v = format!("^{}.{}", env!("CARGO_PKG_VERSION_MAJOR"), env!("CARGO_PKG_VERSION_MINOR"));
        assert_eq!(super::install_args(), format!("cargo-tiffin --version {v}"));
        assert_eq!(super::sdk_version(), v[1..]);
    }
}

fn permissions(meta: &Value) -> Result<u32, String> {
    let names: Vec<_> = match meta.get("permissions") {
        Some(Value::Array(a)) => a.iter().map(|v| v.as_str().unwrap_or("?")).collect(),
        None => Vec::new(),
        _ => return Err("permissions: want a list of names".into()),
    };
    if names.contains(&"usb") {
        return Err("permissions: usb comes from [[package.metadata.tiffin.usb]] tables".into());
    }
    package::parse_perms(&names)
}

/// The `[[package.metadata.tiffin.usb]]` tables, in order (an app's calls name them by index).
/// `dir`: the package's directory, where report descriptor files are.
fn usb_declarations(meta: &Value, dir: &Path) -> Result<package::Usb, String> {
    let mut usb = package::Usb::default();
    let Some(tables) = meta.get("usb") else { return Ok(usb) };
    let tables = tables.as_array().ok_or("usb: want [[package.metadata.tiffin.usb]] tables")?;
    for (i, t) in tables.iter().enumerate() {
        let err = |e: String| format!("usb table {}: {e}", i + 1);
        let fields = t.as_object().ok_or_else(|| err("want a table".into()))?;
        let [(key, value)] = fields.iter().collect::<Vec<_>>()[..] else {
            return Err(err("want exactly one of hid, smart-card, ledger".into()));
        };
        match (key.as_str(), value) {
            ("hid", Value::String(name)) => {
                let d = package::usb_preset(name).ok_or_else(|| err(format!("hid = {name:?}: presets are security-key, keyboard, mouse and media-keys")))?;
                usb.push_hid(d).map_err(|e| err(package::usb_error(e)))?;
            }
            ("hid", Value::Object(o)) => {
                let file = match (o.len(), o.get("report-descriptor")) {
                    (1, Some(Value::String(f))) => f,
                    _ => return Err(err("hid: want a preset name or { report-descriptor = \"file\" }".into())),
                };
                let path = dir.join(file);
                let d = std::fs::read(&path).map_err(|e| err(format!("{}: {e}", path.display())))?;
                usb.push_hid(&d).map_err(|e| err(format!("{file}: {}", package::usb_error(e))))?;
            }
            ("smart-card", Value::Object(o)) => {
                let aid = match (o.len(), o.get("aid")) {
                    (1, Some(Value::String(a))) => package::parse_hex(a).ok_or_else(|| err(format!("aid {a:?}: want hex digits")))?,
                    _ => return Err(err("smart-card: want { aid = \"A000000308\" }".into())),
                };
                usb.push_smart_card(&aid).map_err(|e| err(package::usb_error(e)))?;
            }
            ("ledger", Value::Bool(true)) => usb.push_ledger().map_err(|e| err(package::usb_error(e)))?,
            _ => return Err(err(format!("{key}: want hid = \"keyboard\", hid = {{ report-descriptor = \"file\" }}, smart-card = {{ aid = \"…\" }} or ledger = true"))),
        }
    }
    Ok(usb)
}

#[test]
fn usb_tables() {
    use package::{Class, Kind};
    use serde_json::json;
    let dir = std::env::temp_dir().join(format!("cargo-tiffin-usb-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("vendor.bin"), [
        0x06, 0x00, 0xFF, 0x09, 0x01, 0xA1, 0x01, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x40, 0x81, 0x02,
        0x95, 0x40, 0x91, 0x02, 0xC0,
    ])
    .unwrap();
    let all = json!({"usb":[{"hid":"fido"},{"hid":{"report-descriptor":"vendor.bin"}},{"smart-card":{"aid":"a0 00 00 03 08"}},{"ledger":true}]});
    let u = usb_declarations(&all, &dir).unwrap();
    let got: Vec<_> = u.entries().map(|e| (e.kind, e.class, e.body.len())).collect();
    assert_eq!(
        got,
        [(Kind::Hid, Some(Class::SecurityKey), 34), (Kind::Hid, Some(Class::Vendor), 23), (Kind::SmartCard, None, 5), (Kind::Ledger, None, 0)]
    );
    assert!(usb_declarations(&json!({}), &dir).unwrap().is_empty());
    for bad in [
        json!({"usb":{}}),
        json!({"usb":["keyboard"]}),
        json!({"usb":[{"hid":"gamepad"}]}),
        json!({"usb":[{"hid":"keyboard","ledger":true}]}),
        json!({"usb":[{"type":"fido-hid"}]}),
        json!({"usb":[{"hid":{"report-descriptor":"missing.bin"}}]}),
        json!({"usb":[{"smart-card":{"aid":"A0000003"}}]}),
        json!({"usb":[{"smart-card":{"aid":"zz00000308"}}]}),
        json!({"usb":[{"ledger":true},{"ledger":true}]}),
        json!({"usb":[{"ledger":false}]}),
        json!({"usb":[{"hid":"fido"},{"hid":"fido"}]}),
        json!({"usb":[{"hid":"mouse"},{"hid":"mouse"},{"hid":"mouse"},{"hid":"mouse"},{"hid":"mouse"}]}),
    ] {
        assert!(usb_declarations(&bad, &dir).is_err(), "{bad}");
    }
    assert!(permissions(&json!({"permissions":["usb"]})).is_err());
    assert!(permissions(&json!({"permissions":["fido"]})).is_err());
    std::fs::remove_dir_all(&dir).ok();
}
