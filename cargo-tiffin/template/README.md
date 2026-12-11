# @@name@@

A [Tiffin](https://tiffin.akuti.xyz) app, made with `cargo tiffin new`. See the
[developer docs](https://tiffin.akuti.xyz/docs/develop/overview/).

```sh
cargo tiffin build                  # target/tiffin/@@name@@-0.1.0.tfn, signed with your developer key
tiffin install target/tiffin/@@name@@-0.1.0.tfn
tiffin @@name@@ hello world             # its commands, declared in Cargo.toml
```

Release: push a tag (`git tag v0.1.0 && git push --tags`) with the repository secret
`TIFFIN_DEVELOPER_KEY` set; `.github/workflows/release.yml` publishes the package and people
install it with `tiffin install github:<owner>/<repo>`.
