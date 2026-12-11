# Third-party code

| Crate | Licence | Used for |
|---|---|---|
| `ed25519-dalek` (and `curve25519-dalek`, `signature`, `ed25519`) | BSD-3-Clause | signing and checking indexes |
| `sha2` | MIT OR Apache-2.0 | SHA-256 of packages, pages, icons |
| `serde_json` (and `serde`) | MIT OR Apache-2.0 | the index and manifests |
| `miniz_oxide` | MIT OR Zlib OR Apache-2.0 | unpacking packages to check them |
| `getrandom` | MIT OR Apache-2.0 | new keys, sessions, tokens |
| `axum`, `tokio`, `hyper` (and their own) | MIT | the server |
| `rusqlite` with SQLite built in (`libsqlite3-sys`) | MIT; SQLite is public domain | the server's database |
| `argon2` | MIT OR Apache-2.0 | password hashes |
| `pulldown-cmark` | MIT | descriptions as HTML on the website |

Their own dependencies are listed by `cargo tree`; all are MIT, Apache-2.0, BSD or
similar permissive licences (checked with `cargo metadata` 2026-12-10, server included;
check again before the store goes online).
