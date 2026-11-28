# Developer guide

A Bao app is a small Rust program that runs on the device, next to other apps it doesn't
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

You need Rust (rustup) and, to install on a device, the `bao` CLI.

```sh
cargo install --git https://github.com/0xAkuti/bao-sdk cargo-bao
cargo bao setup        # installs rustc 1.98.1 and the Xous std library (checked by SHA-256)
cargo bao keygen       # ~/.config/bao/developer.key
pipx install git+https://github.com/0xAkuti/bao        # the bao CLI, for the device
```

No Rust on the machine? The builder image has it all:
`docker build -t bao-sdk docker/` in this repository, then
`docker run --rm -v "$PWD:/app" -v ~/.config/bao:/keys:ro -e BAO_DEVELOPER_KEY_FILE=/keys/developer.key bao-sdk cargo bao build`.

**Your developer key is your apps.** Every release must be signed with the same key: a
release signed by another key is another app, with no access to your users' existing keys
and sealed data. Back it up, and keep it secret: whoever has it can publish updates as you.

## A new app

```sh
cargo bao new notes --id com.example.notes
```

```
notes/
  Cargo.toml                    [package.metadata.bao]: id, permissions, host tool
  rust-toolchain.toml           rustc 1.98.1 (the Xous std library is built for it)
  src/main.rs                   the app
  host/notes.py                 a host program that talks to it
  .github/workflows/release.yml signed releases on tags
```

`Cargo.toml`:

```toml
[package]
name = "notes"
version = "0.1.0"
description = "Notes only this device can read"   # shown to people installing it

[dependencies]
bao-app = { git = "https://github.com/0xAkuti/bao-sdk" }

[package.metadata.bao]
id = "com.example.notes"              # unique; reverse-DNS of a name you control
permissions = ["keys", "usb-frames"]  # keys, usb-frames, user-presence
# app-version = 7                     # default: MAJOR*1000000 + MINOR*1000 + PATCH

[package.metadata.bao.host-tool]      # optional: what users need on the computer
name = "notes-cli"
install = "pipx install notes-cli"
url = "https://example.com/notes"
```

| Permission | Lets the app |
| --- | --- |
| `keys` | use its keys and sealed storage |
| `usb-frames` | receive frames from programs on the computer |
| `user-presence` | ask for a touch (reserved; no device support yet) |

Ask only for what the app needs: people see the list before they install.

## The API

```rust
use bao_app::{App, KeyError};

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
    let app = bao_app::init();   // logging, connections; logs the verified identity
    app.serve(handle)            // answers every frame, zeroes payloads and answers after use
}
```

| Call | Returns |
| --- | --- |
| `app.identity()` | `Identity`: app id, version, permissions, identity, code hash, developer key |
| `app.x25519_public(purpose)` | your public key for `purpose` (send it to peers) |
| `app.x25519_agree(purpose, peer)` | the X25519 shared secret with `peer` (zeroed on drop) |
| `app.seal(purpose, secret)` | a blob of `secret.len() + 29` bytes |
| `app.unseal(purpose, blob)` | the secret (zeroed on drop), or `BadInput` |
| `app.serve(f)` / `listen()` + `reply()` | frames from host programs |

Purposes keep uses apart: the key for `"age"` has nothing to do with the key for `"backup"`.
Changing a purpose (or the app id) loses access to what the old one sealed.

Design your frame protocol as an op byte and a status byte; answers up to 2048 bytes. A host
program can pin your app by identity (`com.example.notes@<identity hex prefix>`): then frames
never reach an impostor that took the same app id.

Anything else from Rust's std works as on any Xous program (threads, `std::time`,
collections); the crates.io ecosystem works if it builds for `riscv32imac-unknown-xous-elf`.
`bao-app` has no file system, network or randomness calls yet.

## Build, try, debug

```sh
cargo bao build                # release build, signed, packaged; checks itself
bao install target/bao/notes-0.1.0.baopkg --ram    # until the next reboot, no owner needed
bao send com.example.notes 01   # one raw frame
bao install target/bao/notes-0.1.0.baopkg          # keep it (asks to set up the owner once)
```

`cargo bao build` refuses system permissions and images over 256 KB (keep `lto` and
`opt-level = "s"`). `log::info!` output goes to the device's console.

## Host programs

Programs on the computer talk to your app with frames. In Python, `baolib` comes with the
bao CLI and finds the device:

```python
import baolib
dev = baolib.Transport()
answer = dev.request("com.example.notes", b"\x01" + b"buy milk")
```

Other languages: the frame format and the USB interface are in Bao `docs/usb-router.md`
(64-byte HID reports on the interface with usage page 0xFF42).

## Release

1. Add the repository secret `BAO_DEVELOPER_KEY` with the contents of your key file.
2. Bump `version` in `Cargo.toml`, commit, `git tag v0.2.0 && git push --tags`.

The workflow builds with `--locked` (commit `Cargo.lock`), checks that the tag matches the
version, signs, and attaches `notes-0.2.0.baopkg` to a GitHub release. Users run
`bao install github:you/notes` the first time and `bao update` after that. The device keeps
the app's keys across versions and refuses to go back to an older version.

Several apps in one repository: give each its own package with `[package.metadata.bao]`;
`cargo bao build` builds them all (or `-p NAME`). Tag as you like and drop `--tag`, or use
`NAME-vX.Y.Z` tags with `-p NAME`; users pick one with `github:you/repo#NAME`.

**App indexes** make apps findable by name (`bao search`, `bao install notes`). An index is a
JSON file anyone can host; `cargo bao index --source github:you/notes target/bao/*.baopkg`
writes the entries, including your developer key: an index vouches for who the developer of
each app is, and `bao` refuses a package signed by anyone else.

## Verifiable builds

Builds remap source paths, so the same source, `Cargo.lock` and toolchain give the same code.
Anyone can check that a release is built from the source it claims:

```sh
git clone https://github.com/you/notes && cd notes && git checkout v0.2.0
cargo bao verify ~/Downloads/notes-0.2.0.baopkg
# same code: this source builds exactly the code the developer signed
```

## Limits

- Runtime image up to 256 KB; three apps kept on a device at once (plus any number until reboot).
- 2048-byte frames; 256-byte sealed secrets.
- No touch confirmation yet (`user-presence` is reserved), no randomness call, no storage on
  the device besides sealed blobs the host keeps.
- Apps installed at runtime are mapped read-write-execute (firmware apps get per-section
  permissions).
