# Bao SDK

Build apps for Bao devices, in your own repository, and publish them so people can install
them with one command.

```sh
cargo install --git https://github.com/0xAkuti/bao-sdk cargo-bao
cargo bao setup                  # once per computer: Rust 1.98.1 and the Xous target
cargo bao keygen                 # once per developer: your signing key (back it up)
cargo bao new hello --id com.example.hello
cd hello
cargo bao build                  # target/bao/hello-0.1.0.baopkg, signed
bao install target/bao/hello-0.1.0.baopkg      # on the device plugged into this computer
python3 host/hello.py hello world
```

Push a tag and the generated GitHub workflow publishes a signed release; anyone then installs
it with `bao install github:you/hello` (the `bao` CLI is in the
[Bao repository](https://github.com/0xAkuti/bao): `pipx install git+https://github.com/0xAkuti/bao`).

| Part | What |
| --- | --- |
| [`bao-app`](crates/bao-app) | The device API: your app's identity, its own X25519 keys, sealed storage, frames from host programs |
| [`cargo-bao`](cargo-bao) | `new`, `setup`, `keygen`, `build`, `verify`, `info`, `index` |
| [`bao-package`](crates/bao-package) | The `.baopkg` format: runtime image, code hash, signatures |
| [`bao-manifest`](crates/bao-manifest) | The signed app manifest the device verifies |
| [`docker/`](docker) | A builder image with everything installed |

Docs: [developer guide](docs/developer-guide.md), [app ABI](docs/app-abi.md) (what the device
offers, byte by byte), [package and index format](docs/package-format.md).

License: Apache-2.0.
