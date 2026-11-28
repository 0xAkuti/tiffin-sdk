# @@name@@

A [Bao](https://github.com/0xAkuti/bao) app, made with `cargo bao new`.

```sh
cargo bao build                  # target/bao/@@name@@-0.1.0.baopkg, signed with your developer key
bao install target/bao/@@name@@-0.1.0.baopkg
python3 host/@@name@@.py hello world
```

Release: push a tag (`git tag v0.1.0 && git push --tags`) with the repository secret
`BAO_DEVELOPER_KEY` set; `.github/workflows/release.yml` publishes the package and people
install it with `bao install github:<owner>/<repo>`.
