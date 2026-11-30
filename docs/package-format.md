# Packages, releases and indexes

## `.tfn` (format 2)

A zip with five files:

| File | Content |
| --- | --- |
| `tiffin-package.json` | metadata (below) |
| `manifest.bin` | the 240-byte developer-signed manifest (`docs/app-abi.md`) |
| `app.img` | the runtime image the device loads: `"TFNI"`, u32 entry, u32 n, n × (u32 virt, u32 size_and_flags), data |
| `app.elf` | the ELF (for firmware bundles) |
| `package.sig` | 64-byte ed25519 signature by the manifest's developer key |

```
package.sig signs  "tiffin.package.v2\0" || SHA-512(tiffin-package.json) || SHA-512(manifest.bin)
                   || SHA-512(app.img) || SHA-512(app.elf)
```

```json
{
  "format": 2,
  "name": "notes",
  "app_id": "com.example.notes",
  "version": "0.2.0",
  "app_version": 2000,
  "description": "Notes only this device can read",
  "homepage": "https://example.com/notes",
  "repository": "https://github.com/you/notes",
  "license": "Apache-2.0",
  "host_tool": {"name": "notes-cli", "install": "pipx install notes-cli", "url": "https://example.com/notes"},
  "ram": 262144,
  "built_with": "cargo-tiffin 0.1.0"
}
```

`cli` (optional) declares the app's commands for the computer, and `adapter` (optional) names a
built-in host integration (Tiffin `docs/app-commands.md`). Both are covered by the package
signature. Tools check `cli` before they run anything from it, and refuse a malformed one.

`ram` (bytes, optional) must equal the RAM the manifest declares (manifest format 2); without
it the manifest is format 1 and declares none.

`name` is the program name (`[A-Za-z0-9_-]`); `app_version` must equal the manifest's. With
`version = MAJOR.MINOR.PATCH`, `app_version = MAJOR × 1 000 000 + MINOR × 1000 + PATCH` unless
the developer sets it. Tools show `host_tool.install` and never run it.

An installer checks, in order: the manifest signature; that `app.img`'s code hash is the
manifest's; the package signature (so the metadata and ELF are the developer's too); that
the metadata's `app_id` and `app_version` match the manifest. The device checks the manifest
and the code hash again itself. Format 1 (no `package.sig`, metadata `{"format": 1, "name"}`)
is still read: only its manifest is signed.

The zip has fixed timestamps and file order, so the same build gives the same file.

## GitHub releases

A release of an app's repository carries one `.tfn` asset per app, named
`NAME-VERSION.tfn`. `tiffin install github:OWNER/REPO` takes the latest release;
`@TAG` a given one; `#NAME` picks an app when a release has several.

## App indexes (format 1)

A JSON file at any https URL; users add it with `tiffin index add URL`.

```json
{
  "format": 1,
  "name": "Example apps",
  "apps": [
    {
      "name": "notes",
      "app_id": "com.example.notes",
      "developer": "<64 hex digits: the developer's ed25519 key>",
      "description": "Notes only this device can read",
      "source": "github:you/notes",
      "package": "notes",
      "homepage": "https://example.com/notes"
    }
  ]
}
```

`tiffin install notes` looks the name (or app id) up, installs from `source` (with
`#package`), and refuses the package unless it is signed by `developer`. Two indexes that
disagree about who develops an app make the name ambiguous; the user then installs by
source. `cargo tiffin index` writes entries from built packages.
