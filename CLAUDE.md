# CLAUDE.md — Almanac Store

The Almanac app store: the source tools (`cli/`) and the server and website (`server/`) (Rust; the user's
choices of 2026-12-10 are in `os/docs/store.md` and `os/docs/decisions.md`).

- The formats are the OS's: `os/docs/store.md` (index, package), `os/firmware/os/pkgzip.c`
  (the package rules), `os/firmware/os/store_idx.c` (what the device reads),
  `os/firmware/os/ed25519.c` (its signature check). Change them there first (ask the
  user: they are file formats), then here.
- `store-core` must agree with the device: keep the rules in `core/src/package.rs` in step
  with `pkgzip.c`, and the index's keys with `store_idx.c`.
- Plugins for Almanac Studio (`core/src/plugin.rs`) follow Studio's rules: keep them in step
  with `PluginInfo::read` and `src/pluginpackage.cpp` there (permissions, ids, limits). They
  share the apps' table and ids (`apps.kind`).
- The server's pages are made in `server/src/web.rs` (no templates, no scripts): escape
  everything with `esc`, Markdown only through `markdown` (raw HTML shown as text, links
  only to http(s) and mailto). Every form that changes something carries the session's
  `csrf`. Run `cargo test` (the flow test signs up, publishes and checks the signed source).
- `tools/devstore.sh` (`almanac-server dev`, `server/src/dev.rs`) runs a store on this PC
  for testing until the real one is online; its data is in `dev-store/` (ignored).
- Never commit a secret key (`*.key`). Test keys are made by tests from fixed seeds.
- Build with `CARGO_INCREMENTAL=0`; the project drive is small (check `df -h` first).
- Commits end with the co-author line the session gives.
