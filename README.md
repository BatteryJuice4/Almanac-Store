# Almanac Store

The app store for Almanac, the DIY handheld PDA: the tools that make **app sources**, and
the store's **server and website**. The plan and its formats are in the OS
repository's `docs/store.md` (here as the submodule `os/`).

A **source** is static files any web host can serve (or a GitHub repository's
`almanac/` folder): `index.json` signed by `index.sig` (Ed25519), each app's page
(`apps/<id>.json`), icon (`icons/<id>.pbm`) and one-file package
(`pkg/<id>.<version>.pda`). It can also carry **plugins for Almanac Studio**
(`pkg/<id>.<version>.zip`, `icons/<id>.png`), which devices skip. A device checks the index with the source's public key and
every file against the SHA-256 in the index.

## Making a source

```sh
cargo build --release
target/release/almanac-store keygen my-store.key       # my-store.key (secret) and .pub
target/release/almanac-store build apps/ site/ --key my-store.key --name "My apps"
target/release/almanac-store verify site/ --pub my-store.key.pub
```

`apps/` holds `.pda` files (from `cargo pda pack`, Almanac Studio's Make Package File, or
the OS's `tools/mkpda.py`). Each app's newest version is listed; up to 19 earlier ones
(named `<id>.<version>.pda`) are offered on its page, so a device can install any of them.
A file `<id>.md` beside the packages gives the app's summary (the first paragraph) and
description (the rest); `<id>.changes.md` what's new in the newest version, and
`<id>.<version>.changes.md` in any version (Markdown, up to 2,000 bytes).
Packages the device would refuse are left out, with the reason. A plugin for Almanac Studio
is a `.zip` of its folder, with any name: its id, version, summary and description are its own
(`plugin.json`, `README.md`) unless there is an `<id>.md`.

**Keep the `.key` file secret** (it is written readable by you only, and `.gitignore`
leaves `*.key` out). Whoever has it can publish apps that devices trust from your source.

## A store on this computer, for testing

Until the real store is online, run one locally:

```sh
tools/devstore.sh                         # or: tools/devstore.sh DATA_DIR --listen 0.0.0.0:8080
```

It builds `almanac-server`, packs the OS's Lua SDK examples (`os/sdk/examples/`) into
`.pda` files with short notes (and Almanac Studio's example plugins, when `../Almanac-Studio`
is there), and runs `almanac-server dev`, which:

- makes the store in `dev-store/` (left out of git) the first time, with its own key;
- makes a test account (`dev@almanac.test`) and an API token, kept in
  `dev-store/dev-account.txt`;
- publishes the examples (only versions newer than the store has);
- writes `dev-store/simulator.txt`: `pda-sim --script dev-store/simulator.txt` joins the
  simulator's Wi-Fi, adds this store as a source (its key pinned as if compared) and opens
  Store;
- serves it at `http://127.0.0.1:8080/` and prints the address, the key's fingerprint, the
  password, the token, and what to type in the simulator, Studio (Publish to Store) and
  Desktop (App Store).

Stop it with Ctrl+C; everything is kept for next time. Delete `dev-store/` to start
again (a new key: sources added before must be added again). With `--listen
0.0.0.0:8080` an Almanac on the same Wi-Fi reaches it at this computer's address (printed).
It is plain HTTP and for testing only.

## Running the store's server

```sh
cargo build --release
target/release/almanac-server init data/ --name "Almanac Store"   # data/store.db, data/store.key
target/release/almanac-server serve data/ --listen 127.0.0.1:8080 --url https://store.example/
```

`--url` is the address people type on their Almanacs (Store ▸ Sources ▸ Add...) and the
one the pages show; without it the server's own address is used. Put it behind a web
server that adds HTTPS (Caddy, nginx) when it is online. It serves:

- **The website:** the apps, search and categories, each app's page (its description as
  Markdown, made safe), its authors; accounts (email, author name, password); Publish
  (upload a `.pda` with its notes and what's new); API tokens. An app's page lists every
  version with what's new in it and a download link.
- **The source** a device reads, at the site's root: `index.json`, `index.sig`, `key.pub`,
  `apps/<id>.json`, `icons/<id>.pbm`, `pkg/<id>.<version>.pda`. It is rebuilt and signed
  after every change: the index names each app's newest version, and the app's page lists
  every version (the newest 20) with its size, SHA-256 and what's new.
- **The API** (for Almanac Studio's Publish): `POST /api/publish` with
  `Authorization: Bearer <token>` and a multipart body (`package`: the file; `notes`:
  optional, the first paragraph the summary and the rest the description; `changes`:
  optional, what's new in this version; `id`: optional, else from the file's name);
  `GET /api/whoami`.

```sh
curl -H "Authorization: Bearer alm_..." -F package=@tally.pda -F notes=@tally.md -F changes=@tally.changes.md \
     https://store.example/api/publish
```

A plugin goes the same way (`-F package=@wordcount.zip`, no notes needed).

Publishing rules: the package passes the device's checks (`store-core`), its manifest has
a `"version"` higher than the last one published, the first account to publish an id owns
it, a summary is at most 100 characters and a description 8,000 bytes. An app is live as
soon as it is published (no review step).

Looking after it: `almanac-server remove data/ ID` takes an app down for good,
`almanac-server disable data/ EMAIL` turns an account off and takes its apps out. Back up
`data/` (above all `store.key`: devices trust the store by it, and a new key means every
device has to add the store again).

`data/` holds `store.db` (SQLite: accounts, sessions and tokens by their SHA-256 only,
passwords as Argon2id hashes, apps and versions) and `packages/` (every version
published).

## Layout

| Folder | What |
|---|---|
| `core/` | `store-core`: packages and the device's rules, the index, keys and signatures |
| `cli/` | `almanac-store`: keygen, build, verify |
| `server/` | `almanac-server`: the server and website (axum, SQLite); `tests/flow.rs` runs it all through its router |
| `os/` | the Almanac OS (submodule): `docs/store.md`, and the device's own checks |

## Licence

GNU Affero GPL version 3 or later ([LICENSE](LICENSE)), copyright (c) 2026 Ray3: like the GPL, and
who runs a changed version as a service offers its source to the people using it (the website's
"Source code" link: point it at yours). Contributions come under the same terms. The apps and
plugins a store offers keep their own licences. Third-party crates: `docs/third-party.md`.
