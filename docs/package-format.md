# Packages, releases and indexes

## `.tfn`

A zip with seven files, and maybe an eighth:

| File | Content |
| --- | --- |
| `tiffin-package.json` | metadata (below) |
| `manifest.bin` | the developer-signed manifest: 464 bytes (`docs/app-abi.md`) |
| `app.img` | the runtime image the device loads: `"TFNI"`, u32 entry, u32 n, n × (u32 virt, u32 size_and_flags), data |
| `app.elf` | the ELF (for firmware bundles) |
| `host.json` | the app's computer side (below) |
| `host.sig` | 64-byte ed25519 signature by the developer key over `host.json` (below) |
| `package.sig` | 64-byte ed25519 signature by the manifest's developer key |
| `page.html` | optional: the app's own page in Tiffin's web app (below) |

```
package.sig signs  "tiffin.package.v3\0" || SHA-512(tiffin-package.json) || SHA-512(manifest.bin)
                   || SHA-512(app.img) || SHA-512(app.elf) || SHA-512(host.json) || SHA-512(host.sig)
host.sig signs     "tiffin.host.v1\0" || identity (32) || app_version (u32 LE) || SHA-512(host.json)
```

```json
{
  "format": 3,
  "name": "notes",
  "app_id": "com.example.notes",
  "version": "0.2.0",
  "app_version": 2000,
  "description": "Notes only this device can read",
  "homepage": "https://example.com/notes",
  "repository": "https://github.com/you/notes",
  "license": "Apache-2.0",
  "ram": 262144,
  "built_with": "cargo-tiffin 0.1.0"
}
```

`ram` (bytes) must equal the RAM the manifest declares beyond the app's code and data (manifest
format 3; Tiffin `docs/ram.md`). `format` is 3;
tools refuse any other, and a package without `package.sig`.

`name` is the program name (`[A-Za-z0-9_-]`); `app_version` must equal the manifest's. With
`version = MAJOR.MINOR.PATCH`, `app_version = MAJOR × 1 000 000 + MINOR × 1000 + PATCH` unless
the developer sets it.

### `host.json`: the computer side

```json
{
  "title": "Notes",
  "about": "Notes only this device can read",
  "cli": {"name": "notes", "commands": [...]},
  "screen": {"list": "list", "key": "name", "columns": [...], "add": "add", "actions": [...]},
  "adapter": "browser",
  "host_tool": {"name": "notes-cli", "install": "pipx install notes-cli", "url": "https://example.com/notes"},
  "page": {"sha512": "<128 hex digits>", "bytes": 10177, "url": "https://raw.githubusercontent.com/you/notes/v0.2.0/page.html"}
}
```

`title` (required, at most 32 characters) is the app's name for people; `about` (160) a line
about it; `developer` (optional, 48) the developer's name, which install screens show as the
developer's own until an index names the key. `cli` declares its commands, `screen` its screen in the Tiffin TUI, and `adapter`
names a built-in host integration (Tiffin `docs/app-commands.md`); all optional. Tools check
`cli` and `screen` before they use them, and refuse a malformed one. Tools show
`host_tool.install` and never run it.

`page` names `page.html` by its SHA-512 (lowercase hex) and length; `cargo tiffin build` writes
it. `url` (optional) is where a browser that hasn't seen the package downloads the page:
`https://…` on a site that lets browsers download (raw.githubusercontent.com, GitHub Pages; not
GitHub release assets), or `ipfs://CID[/path]`, up to 300 characters. The hash decides: a
download that doesn't match is not shown. `page.html` is UTF-8 HTML of at most 512 KiB, and is the developer's through this hash
(`package.sig` and `host.sig` both cover `host.json`). A package with `page.html` and no `page`,
or the other way round, or whose `page.html` doesn't match, is refused. Tools that don't know
pages ignore both. Tiffin `docs/app-pages.md` says what a page can do.

`host.sig` is separate from `package.sig` because the device keeps `host.sig ‖ host.json` with
an installed app (8 KiB at most, Tiffin `docs/app-store.md`), without the rest of the package:
a computer that reads it from the device checks it with the developer key and identity the
device's store holds, and the `app_version` running.

An installer checks, in order: the manifest signature; that `app.img`'s code hash is the
manifest's; the package signature (so the metadata and ELF are the developer's too); that
the metadata's `app_id`, `app_version` and `ram` match the manifest; `host.sig`; `host.json`
(title, commands, screen); and `page.html` against `page`. The
device checks the manifest and the code hash again itself.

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
      "developer_name": "Example Inc.",
      "developer_url": "https://github.com/example",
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
source. `developer_name` (optional, 48 characters) is the name the index gives that key: shown
as the one who signed the app; `developer_url` (optional, https, 200 characters) where that name
links to. A package can't give a link: only an index, which vouches for the key, can. `cargo
tiffin index` writes entries from built packages.
