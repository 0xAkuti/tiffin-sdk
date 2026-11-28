# @@name@@

A [Tiffin](https://github.com/0xAkuti/tiffin) app, made with `cargo tiffin new`.

```sh
cargo tiffin build                  # target/tiffin/@@name@@-0.1.0.tiffin, signed with your developer key
tiffin install target/tiffin/@@name@@-0.1.0.tiffin
python3 host/@@name@@.py hello world
```

Release: push a tag (`git tag v0.1.0 && git push --tags`) with the repository secret
`TIFFIN_DEVELOPER_KEY` set; `.github/workflows/release.yml` publishes the package and people
install it with `tiffin install github:<owner>/<repo>`.
