# Tiffin SDK

Build Tiffin apps for the Dabao (Baochip-1x) in your own repository, and publish them so people can install
them with one command.

```sh
cargo install --git https://github.com/0xAkuti/tiffin-sdk cargo-tiffin
cargo tiffin setup                  # once per computer: Rust 1.98.1 and the Xous target
cargo tiffin keygen                 # once per developer: your signing key (back it up)
cargo tiffin new hello --id com.example.hello
cd hello
cargo tiffin build                  # target/tiffin/hello-0.1.0.tfn, signed
tiffin install target/tiffin/hello-0.1.0.tfn      # on the device plugged into this computer
tiffin hello hello world            # its commands, declared in Cargo.toml
```

Push a tag and the generated GitHub workflow publishes a signed release; anyone then installs
it with `tiffin install github:you/hello` (the `tiffin` CLI is in the
[Tiffin repository](https://github.com/0xAkuti/tiffin): `pipx install git+https://github.com/0xAkuti/tiffin`).

| Part | What |
| --- | --- |
| [`tiffin-app`](crates/tiffin-app) | The device API: your app's identity, its own X25519 keys, sealed storage, frames from host programs |
| [`cargo-tiffin`](cargo-tiffin) | `new`, `setup`, `keygen`, `build`, `verify`, `info`, `index` |
| [`tiffin-package`](crates/tiffin-package) | The `.tfn` format: runtime image, code hash, signatures |
| [`tiffin-manifest`](crates/tiffin-manifest) | The signed app manifest the device verifies |
| [`docker/`](docker) | A builder image with everything installed |

Docs: [developer guide](docs/developer-guide.md), [app ABI](docs/app-abi.md) (what the device
offers, byte by byte), [package and index format](docs/package-format.md).

License: Apache-2.0.
