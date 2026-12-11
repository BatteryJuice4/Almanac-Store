# CLAUDE.md — Almanac Store

The Almanac app store: source tools now, the server and website next (Rust; the user's
choices of 2026-12-10 are in `os/docs/store.md` and `os/docs/decisions.md`).

- The formats are the OS's: `os/docs/store.md` (index, package), `os/firmware/os/pkgzip.c`
  (the package rules), `os/firmware/os/store_idx.c` (what the device reads),
  `os/firmware/os/ed25519.c` (its signature check). Change them there first (ask the
  user: they are file formats), then here.
- `store-core` must agree with the device: keep the rules in `core/src/package.rs` in step
  with `pkgzip.c`, and the index's keys with `store_idx.c`.
- Never commit a secret key (`*.key`). Test keys are made by tests from fixed seeds.
- Build with `CARGO_INCREMENTAL=0`; the project drive is small (check `df -h` first).
- Commits end with the co-author line the session gives.
