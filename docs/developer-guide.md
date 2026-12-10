# Developer guide

A Tiffin app is a small Rust program that runs on the device, next to other apps it doesn't
trust and that don't trust it. The device gives it four things, and nothing else:

- **Its identity**, computed from your developer key and the app id. Every version of your app
  has the same identity; another developer's app with the same id has a different one.
- **Its own keys** (X25519), derived from the identity and a *purpose* label. The private keys
  never leave the device's key service; your app asks it to compute a shared secret.
- **Sealed storage**: the key service encrypts up to 256 bytes so that only your app, on this
  device, can decrypt them. Keep the blob anywhere (usually on the computer).
- **Frames from programs on the computer**, through the device's USB router, addressed by app
  id. Up to 2048 bytes each way per request.

Apps can't see each other's memory, keys or frames, and can't get system permissions
(console, reset, raw key store): only the device's own firmware has those.

## Setup

You need Rust (rustup) and, to install on a device, the `tiffin` CLI.

```sh
cargo install --git https://github.com/0xAkuti/tiffin-sdk cargo-tiffin
cargo tiffin setup        # installs rustc 1.98.1 and the Xous std library (checked by SHA-256)
cargo tiffin keygen       # ~/.config/tiffin/developer.key
pipx install git+https://github.com/0xAkuti/tiffin        # the tiffin CLI, for the device
```

No Rust on the machine? The builder image has it all:
`docker build -t tiffin-sdk docker/` in this repository, then
`docker run --rm -v "$PWD:/app" -v ~/.config/tiffin:/keys:ro -e TIFFIN_DEVELOPER_KEY_FILE=/keys/developer.key tiffin-sdk cargo tiffin build`.

**Your developer key is your apps.** Every release must be signed with the same key: a
release signed by another key is another app, with no access to your users' existing keys
and sealed data. Back it up, and keep it secret: whoever has it can publish updates as you.

## A new app

```sh
cargo tiffin new notes --id com.example.notes
```

```
notes/
  Cargo.toml                    [package.metadata.tiffin]: id, permissions, ram, its commands
  rust-toolchain.toml           rustc 1.98.1 (the Xous std library is built for it)
  src/main.rs                   the app
  .github/workflows/release.yml signed releases on tags
```

`Cargo.toml`:

```toml
[package]
name = "notes"
version = "0.1.0"
description = "Notes only this device can read"   # shown to people installing it

[dependencies]
tiffin-app = { git = "https://github.com/0xAkuti/tiffin-sdk" }

[package.metadata.tiffin]
id = "com.example.notes"              # unique; reverse-DNS of a name you control
title = "Notes"                       # the name people see (32 characters at most)
# about = "Notes only this device can read"   # a line about it (default: description)
# developer = "Jane Doe"              # your name for people (48 characters); install screens mark
#                                     # it as yours until an app index names your key too
permissions = ["keys", "usb-frames"]  # keys, usb-frames, user-presence, fido, storage, ledger-hid
# wallets = ["m/84'/0'", "ed25519:m/44'/501'"]  # wallet paths of the recovery phrase (see below), up to 8
ram = "128K"                          # RAM beyond its code and data: heap and stacks
# app-version = 7                     # default: MAJOR*1000000 + MINOR*1000 + PATCH
# page = "page.html"                  # its own page in Tiffin's web app (see below)
# page-url = "https://raw.githubusercontent.com/you/notes/{ref}/page.html"  # where browsers get it

[package.metadata.tiffin.cli]            # optional: `tiffin notes add NAME TEXT`, see below
name = "notes"

[[package.metadata.tiffin.cli.commands]]
name = "add"
args = [{ name = "name", type = "text", max = 16 }, { name = "text", type = "text" }]
request = [{ u8 = 1 }, { str8 = "name" }, { bytes = "text" }]
done = "added {name}"
```

| Permission | Lets the app |
| --- | --- |
| `keys` | use its keys and sealed storage |
| `usb-frames` | receive frames from programs on the computer |
| `user-presence` | wait for the user to touch the device (the PB1 pin on a Dabao) or press its button (PROG) |
| `fido` | be the device's FIDO security key: the FIDO HID interface browsers use (one app at a time) |
| `storage` | keep small records on the device, sealed for the app |
| `ledger-hid` | be the device's Ledger-compatible HID interface, so wallets use it as a Ledger (firmware built with `ledger-compat`; one app at a time) |

**Wallet paths.** `wallets` names branches of the device's recovery phrase the app may use: a
curve, then `m/a'/b'[/...]`, 2 to 6 steps, every one hardened, up to 8 paths, none below
another. The curve is how the keys are made:

| Prefix | Keys | Chains |
| --- | --- | --- |
| none or `secp256k1:` | BIP32 on secp256k1 | Bitcoin, Ethereum and every EVM chain, Cosmos, Tron, XRP, Nostr, ... |
| `ed25519:` | SLIP-10 on ed25519 | Solana, Aptos, Sui, Stellar, NEAR, TON, Tezos (tz1), Hedera, ... |
| `nist256p1:` | SLIP-10 on NIST P-256 | NEO, Flow, Tezos (tz3), ... |

Any purpose and coin: `m/84'/0'` (Bitcoin SegWit accounts), `m/44'/60'/0'` (one Ethereum
account), `ed25519:m/44'/501'` (Solana), `m/83696968'/39'` (BIP-85 child phrases), and so on.
The firmware checks only the form; install screens show each path as the coin it is
(`Bitcoin accounts (SegWit)`, `Solana accounts`) from a list of
[SLIP-44](https://github.com/satoshilabs/slips/blob/master/slip-0044.md) coins and purposes
(`crates/tiffin-package/src/wallet-paths.json`), and warn about paths they don't know. Ask for
the narrowest path you need: one account (`m/84'/0'/0'`) rather than all of them.

`app.wallet_node(Curve::Ed25519, &[h(44), h(501), h(0), h(0)])` gets the node at a path the
manifest names or below it: private key and chain code, the keys other wallets make from the
same words, so the app can sign for those accounts everywhere they're used. The device derives
hardened steps only; derive non-hardened ones (`.../0/0` on secp256k1) yourself. Cardano and
Polkadot use other derivations (BIP32-Ed25519, sr25519), which the device doesn't make yet.

Ask only for what the app needs: people see the list before they install.

**The computer side.** Most apps need something on the computer too. Declare it in the package,
and `tiffin install` sets up both halves:

- **Commands** (`[package.metadata.tiffin.cli]`): for each command, its arguments, how they
  become the request frame, and how the reply is shown. The tiffin CLI runs them as
  `tiffin NAME COMMAND`, so you write no host program and users install none. Fields are
  `u8`/`u16`/`u32`/`u64`/`i64`, `str8`/`bytes8` (a length byte first) and `bytes` (the rest), and
  `"@now"` sends the computer's time. Replies are a status byte (0 ok, others mapped by `errors`),
  then records (`each`) or one record (`one`), shown with a template such as
  `"{name:24} {code:0digits}"`. `touch = true` tells the user to touch the device. The complete
  rules are in Tiffin `docs/app-commands.md`, and TOTP (`tiffin-apps/apps/totp/Cargo.toml`) is
  a full example. `cargo tiffin build` checks the declaration.
- **A screen** (`[package.metadata.tiffin.screen]`): for an app that keeps a list of things,
  how the Tiffin TUI shows it: the command that lists rows, the key field, the columns (with
  labels, zero padding and a countdown), a main action, an add form and actions on a row.
  Give commands and arguments a `label` (and arguments a `placeholder`) so forms read well.
  TOTP has one; the rules are in Tiffin `docs/app-commands.md`.
- **An adapter** (`adapter = "age-plugin"` or `"browser"`): an integration the tiffin CLI already
  has, such as age's plugin protocol.
- **A host tool** (`[package.metadata.tiffin.host-tool]`, `name`, `install`, `url`): your own
  program, which users install themselves (tools show where to get it and never run it). Use
  this only when commands and adapters aren't enough.

`ram` is how much RAM the app may hold on the device beyond its own code and data: its heap,
its threads' stacks, and anything it maps. The device adds the pages of the image that need RAM
(data and bss; all of it for an app loaded with `--ram`; a kept app's read-only code runs from
the store), starts the app only if that much is free, and holds the app to it: an app that needs
more ends with "ran out of RAM" (`tiffin list`), and a kept app is started again. Code growing
doesn't eat into it. To choose it, run the app through its heaviest work and read the number in
brackets in `tiffin list` (the most it held, code and data included), then add a margin. The
main thread's stack is up to 128 KiB, but only the pages it touches count. Apps give unused heap back to the device on their own (`tiffin_app::HEAP`, feature `heap`,
on by default); `tiffin_app::HEAP.trim(0)` does it right away, after a big piece of work. Tiffin
`docs/ram.md` has the details.

## The API

```rust
use tiffin_app::{App, KeyError};

fn handle(app: &App, request: &[u8]) -> Vec<u8> {
    match request.first() {
        Some(1) => match app.seal("notes", &request[1..]) {   // 1-32 of [a-z0-9._-]
            Ok(blob) => [&[0][..], &blob].concat(),
            Err(_) => vec![2],
        },
        Some(2) => match app.unseal("notes", &request[1..]) {
            Ok(note) => [&[0][..], &note[..]].concat(),
            Err(KeyError::BadInput) => vec![3],               // not ours, or changed
            Err(_) => vec![2],
        },
        _ => vec![1],
    }
}

fn main() -> ! {
    let app = tiffin_app::init();   // logging, connections; logs the verified identity
    app.serve(handle)            // answers every frame, zeroes payloads and answers after use
}
```

| Call | Returns |
| --- | --- |
| `app.identity()` | `Identity`: app id, version, permissions, identity, code hash, developer key, and whether the device has recovery words (`device_has_recovery_words()`) |
| `app.x25519_public(purpose)` | your public key for `purpose` (send it to peers) |
| `app.x25519_agree(purpose, peer)` | the X25519 shared secret with `peer` (zeroed on drop) |
| `app.seal(purpose, secret)` | a blob of `secret.len() + 29` bytes |
| `app.unseal(purpose, blob)` | the secret (zeroed on drop), or `BadInput` |
| `app.p256_public(purpose, input)` | public key (x \|\| y) of your P-256 key for `purpose` and a 32-byte `input` (each input is another key) |
| `app.p256_sign(purpose, input, digest)` | ECDSA signature (r \|\| s) of a SHA-256 digest; the private key stays in the key service |
| `app.random()` | 32 bytes from the true random number generator |
| `app.data_read(id)` / `data_write(id, bytes)` | a record (`storage`): up to 432 bytes under a `u16` id; a write is all or nothing |
| `app.data_delete(id)` / `data_list()` / `data_room()` | remove one; your ids; how many more you can add |
| `app.wait_for_press(ms)` | `Ok` when the user taps the touch pad or presses the button; `Err(HidError::Refused)` on a double tap (`user-presence`, at most 30 s per call) |
| `app.wait_for_touch_or_window(ms)` | the same, but a hold (2 s) also opens a 5-minute window in which this app's waits are answered at once: `Approval::Touch`, `Opened` or `Window` (with the time left). For batches the owner starts (files, commits), never for a sign-in |
| `app.fido_recv(ms)` / `app.fido_send(report)` | 64-byte reports on the FIDO HID interface (`fido`) |
| `app.ledger_recv(ms)` / `app.ledger_send(report)` | 64-byte reports on the Ledger-compatible HID interface (`ledger-hid`; firmware built with `ledger-compat`) |
| `app.wallet_node(curve, &[h(84), h(0), h(0)])` | the node at that path of the device's BIP39 seed on `Curve::Secp256k1`, `Ed25519` or `Nist256p1` (key \|\| chain code; BIP32 or SLIP-10), so accounts match other wallets with the same phrase; every step hardened (`h`), at most 10; the manifest must name the path or one above it |
| `app.serve(f)` / `listen()` + `reply()` | frames from host programs |

Purposes keep uses apart: the key for `"age"` has nothing to do with the key for `"backup"`.
Changing a purpose (or the app id) loses access to what the old one sealed.

Design your frame protocol as an op byte and a status byte; answers up to 2048 bytes. A host
program can pin your app by identity (`com.example.notes@<identity hex prefix>`): then frames
never reach an impostor that took the same app id.

Anything else from Rust's std works as on any Xous program (threads, `std::time`,
collections); the crates.io ecosystem works if it builds for `riscv32imac-unknown-xous-elf`.
`tiffin-app` has no file system, network or randomness calls yet.

## Build, try, debug

```sh
cargo tiffin build                # release build, signed, packaged; checks itself
tiffin install target/tiffin/notes-0.1.0.tfn --ram    # until the next reboot, no owner needed
tiffin notes hello world          # its declared commands (or `tiffin tui`, Apps, Commands)
tiffin dev send com.example.notes 01   # one raw frame
tiffin install target/tiffin/notes-0.1.0.tfn          # keep it (asks to set up the owner once)
```

`cargo tiffin build` refuses system permissions and images over 256 KB (keep `lto` and
`opt-level = "s"`). `log::info!` output goes to the device's console.

## Host programs

Programs on the computer talk to your app with frames. In Python, `tiffinlib` comes with the
tiffin CLI and finds the device:

```python
import tiffinlib
dev = tiffinlib.Transport()
answer = dev.request("com.example.notes", b"\x01" + b"buy milk")
```

Other languages: the frame format and the USB interface are in Tiffin `docs/usb-router.md`
(64-byte HID reports on the interface with usage page 0xFF42).

## A page in the web app

An app can bring its own page for Tiffin's web app: one HTML file, named by `page` in
`[package.metadata.tiffin]`. The web app shows it in a sandboxed frame, and the page talks to
your app, and only your app, through `window.tiffin`:

```html
<button class="btn primary" id="hello">Say hello</button>
<p id="out" class="muted"></p>
<script>
  document.getElementById("hello").onclick = async () => {
    const r = await tiffin.request(Uint8Array.of(1));             // what your app's handler gets
    document.getElementById("out").textContent = new TextDecoder().decode(r);
  };
  // await tiffin.request(bytes, { touch: "Show GitHub" })   Tiffin shows "Touch PB1" meanwhile
  // await tiffin.copy(text)                                 to the clipboard
  // tiffin.app                                               {id, identity, title, version, unlocked}
</script>
```

Tiffin's styles come with it (`btn`, `card`, `group`/`row`, `badge`, `callout`, `field`, `seg`, and
the colour variables), so a page looks like the rest of the app, light and dark. The page loads
nothing from the network: put scripts, styles and images (as `data:` URLs) in the one file, up to
512 KiB. It has no storage; keep data on the device.

The device keeps your app's `host.json`, not the page, so a browser that didn't install the app
needs the page from somewhere: an app index that lists the package, or `page-url`. Give a link
that never changes: a release tag (`{ref}`, filled from `cargo tiffin build --ref REF`, else
`--tag`; without either the package has no link), `{version}`, or IPFS (`ipfs://CID`, served
through public gateways). Browsers check the download against the page's hash, so a link is only
transport; one that changes later just stops working. Everything a page can and can't do is in
Tiffin `docs/app-pages.md`; tiffin-apps `apps/dice/page.html` is a short, complete one.

## Release

1. Add the repository secret `TIFFIN_DEVELOPER_KEY` with the contents of your key file.
2. Bump `version` in `Cargo.toml`, commit, `git tag v0.2.0 && git push --tags`.

The workflow builds with `--locked` (commit `Cargo.lock`), checks that the tag matches the
version, signs, and attaches `notes-0.2.0.tfn` to a GitHub release. Users run
`tiffin install github:you/notes` the first time and `tiffin update` after that. The device keeps
the app's keys across versions and refuses to go back to an older version.

Several apps in one repository: give each its own package with `[package.metadata.tiffin]`;
`cargo tiffin build` builds them all (or `-p NAME`). Tag as you like and drop `--tag`, or use
`NAME-vX.Y.Z` tags with `-p NAME`; users pick one with `github:you/repo#NAME`.

**App indexes** make apps findable by name (`tiffin search`, `tiffin install notes`). An index is a
JSON file anyone can host; `cargo tiffin index --source github:you/notes target/tiffin/*.tfn`
(`--developer-name NAME` names your key in it, else the name your packages give;
`--developer-url https://…` links the name to your page, such as your GitHub profile)
writes the entries, including your developer key: an index vouches for who the developer of
each app is, and `tiffin` refuses a package signed by anyone else.

## Verifiable builds

Builds remap source paths, so the same source, `Cargo.lock` and toolchain give the same code.
Anyone can check that a release is built from the source it claims:

```sh
git clone https://github.com/you/notes && cd notes && git checkout v0.2.0
cargo tiffin verify ~/Downloads/notes-0.2.0.tfn
# same code: this source builds exactly the code the developer signed
```

## Limits

- Runtime image up to 256 KB; up to 16 apps kept on a device (1244 KiB of store), as many
  running as their RAM fits: a Dabao has about 850 KiB for all apps together.
- 2048-byte frames; 256-byte sealed secrets.
- Storage on the device: records of up to 432 bytes, sealed for the app (no other app, and
  nothing reading the chip's memory without the device's key, can read or change them). The
  device holds 128 for all apps together, an app at most 96. They stay when the app is
  removed (like its keys), so installing it again brings them back. Bigger data: seal it and
  let the host keep it.
- On a Dabao, `wait_for_press` is answered by a touch of the PB1 pin (USB stays up) or a PROG
  press. PROG disconnects USB until it is released: a reply sent right after a press is
  usually lost, and the host has to repeat its request (the next wait within 10 s returns at
  once). Tell users to touch PB1; a host program should still repeat a lost request.
- Apps installed at runtime are mapped read-write-execute (firmware apps get per-section
  permissions).
