# Third-party code

| Crate | Licence | Used for |
|---|---|---|
| `ed25519-dalek` (and `curve25519-dalek`, `signature`, `ed25519`) | BSD-3-Clause | signing and checking indexes |
| `sha2` | MIT OR Apache-2.0 | SHA-256 of packages, pages, icons |
| `serde_json` (and `serde`) | MIT OR Apache-2.0 | the index and manifests |
| `miniz_oxide` | MIT OR Zlib OR Apache-2.0 | unpacking packages to check them |
| `getrandom` | MIT OR Apache-2.0 | new keys |

Their own dependencies are listed by `cargo tree`; all are MIT, Apache-2.0, BSD or
similar permissive licences (check again before shipping the server).
