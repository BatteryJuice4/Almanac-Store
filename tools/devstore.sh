#!/bin/sh
# devstore.sh — runs a store on this computer for testing (until the real one is online):
# builds almanac-server, packs the OS's SDK examples (os/sdk/examples/*.pda) as .pda files
# with short notes and Almanac Studio's example plugins
# (../Almanac-Studio, if it is there), then `almanac-server dev` publishes them and serves the store.
#
#   tools/devstore.sh [DATA_DIR] [--listen ADDR:PORT]
#
# DATA_DIR (default dev-store/, left out of git) keeps the store, its key, the test account
# and the simulator's script between runs; delete it to start again. --listen 0.0.0.0:8080
# lets an Almanac on your Wi-Fi reach it.
set -e
cd "$(dirname "$0")/.."
DATA=dev-store
case "$1" in --*|"") ;; *) DATA=$1; shift ;; esac
export CARGO_INCREMENTAL=0
CARGO=cargo
[ -x "$HOME/.cargo/bin/cargo" ] && CARGO=$HOME/.cargo/bin/cargo
"$CARGO" build -q -p store-server
mkdir -p "$DATA/seed"
for app in os/sdk/examples/*.pda; do
    [ -f "$app/manifest.json" ] && [ -f "$app/main.lua" ] || continue  # Lua examples (native ones need building)
    id=$(basename "$app" .pda)
    [ "$id" = crash ] && continue  # the SDK's crash test
    python3 os/tools/mkpda.py "$app" "$DATA/seed/$id.pda" >/dev/null 2>&1 || { echo "  $id: not packed"; continue; }
    [ -f "$DATA/seed/$id.md" ] || python3 - "$app/manifest.json" >"$DATA/seed/$id.md" <<'PY'
import json, sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
print("An example app from the Almanac SDK.\n")
print(f"**{m.get('name', 'This app')}** is one of the examples in the OS repository's sdk/examples folder.")
print("It was packed by tools/devstore.sh, for testing the store.")
PY
done
# Almanac Studio's example plugins, when that repository is beside this one
python3 - "$DATA/seed" ../Almanac-Studio/plugins/examples/*/ <<'PY'
import json, os, sys, zipfile
for d in sys.argv[2:]:
    if not os.path.isfile(d + "plugin.json"):
        continue
    m = json.load(open(d + "plugin.json", encoding="utf-8"))
    with zipfile.ZipFile(f"{sys.argv[1]}/{m['id']}.{m['version']}.zip", "w", zipfile.ZIP_DEFLATED) as z:
        for top, dirs, files in os.walk(d):
            rel = os.path.relpath(top, d)
            dirs[:] = [x for x in dirs if x[0] != "." and x != "__pycache__" and not (rel == "." and x == "tests")]
            for f in files:
                if f[0] != ".":
                    z.write(os.path.join(top, f), os.path.normpath(os.path.join(m["id"], rel, f)))
PY
exec target/debug/almanac-server dev "$DATA" --seed "$DATA/seed" "$@"
