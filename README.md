# Almanac Store

The app store for Almanac, the DIY handheld PDA: the tools that make **app sources** and,
next, the store's **server and website**. The plan and its formats are in the OS
repository's `docs/store.md` (here as the submodule `os/`).

A **source** is static files any web host can serve (or a GitHub repository's
`almanac/` folder): `index.json` signed by `index.sig` (Ed25519), each app's page
(`apps/<id>.json`), icon (`icons/<id>.pbm`) and one-file package
(`pkg/<id>.<version>.pda`). A device checks the index with the source's public key and
every file against the SHA-256 in the index.

## Making a source

```sh
cargo build --release
target/release/almanac-store keygen my-store.key       # my-store.key (secret) and .pub
target/release/almanac-store build apps/ site/ --key my-store.key --name "My apps"
target/release/almanac-store verify site/ --pub my-store.key.pub
```

`apps/` holds `.pda` files (from `cargo pda pack`, Almanac Studio's Make Package File, or
the OS's `tools/mkpda.py`); the newest version of each app is used. A file `<id>.md`
beside a package gives its summary (the first paragraph) and description (the rest).
Packages the device would refuse are left out, with the reason.

**Keep the `.key` file secret** (it is written readable by you only, and `.gitignore`
leaves `*.key` out). Whoever has it can publish apps that devices trust from your source.

## Layout

| Folder | What |
|---|---|
| `core/` | `store-core`: packages and the device's rules, the index, keys and signatures |
| `cli/` | `almanac-store`: keygen, build, verify |
| `os/` | the Almanac OS (submodule): `docs/store.md`, and the device's own checks |

## Licence

MIT. Third-party crates: `docs/third-party.md`.
