//! `almanac-server dev`: a store for testing on this computer, until the real one is
//! online. Everything it makes is in its data folder; delete the folder to start again.

use std::fs;
use std::path::{Path, PathBuf};

use store_core::{fingerprint, hex, package, plugin, version_cmp};
use store_server::{auth::random_hex, Store};

use crate::option;

const EMAIL: &str = "dev@almanac.test";
const AUTHOR: &str = "Local Tester";

/// The address other machines on this network reach this one at (for --listen 0.0.0.0).
/// Connecting a UDP socket sends nothing; it only picks the outgoing interface.
fn lan_address() -> Option<String> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    Some(s.local_addr().ok()?.ip().to_string())
}

/// The test account's password and token, made once and kept in dev-account.txt.
fn account(st: &Store, dir: &Path) -> Result<(String, String), String> {
    let file = dir.join("dev-account.txt");
    if let Ok(text) = fs::read_to_string(&file) {
        let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)).map(|v| v.trim().to_string());
        if let (Some(p), Some(t)) = (get("password:"), get("token:")) {
            if st.token_user(&t).is_some() {
                return Ok((p, t));
            }
        }
    }
    let password = random_hex(8);
    let id = match st.sign_up(EMAIL, AUTHOR, &password) {
        Ok(id) => id,
        Err(_) => {
            // made before, its file lost: a new password for it
            let db = st.db.lock().unwrap();
            db.execute("UPDATE accounts SET pass = ?1 WHERE email = ?2", [store_server::auth::hash_password(&password), EMAIL.to_string()])
                .map_err(|e| e.to_string())?;
            db.query_row("SELECT id FROM accounts WHERE email = ?1", [EMAIL], |r| r.get(0)).map_err(|e| e.to_string())?
        }
    };
    let token = st.new_token(id, "almanac-server dev")?;
    let text = format!("A test account for this local store (almanac-server dev).\nemail: {EMAIL}\npassword: {password}\ntoken: {token}\n");
    fs::write(&file, text).map_err(|e| format!("{}: {e}", file.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&file, fs::Permissions::from_mode(0o600));
    }
    Ok((password, token))
}

/// Publishes each app's newest .pda (and each plugin's .zip) in `seed` that is newer than the store's, with
/// <id>.md (notes) and <id>.changes.md (what's new) beside it.
fn seed(st: &Store, account: i64, seed: &Path) -> Result<(), String> {
    let mut newest: std::collections::BTreeMap<String, (String, PathBuf)> = Default::default();
    let entries = fs::read_dir(seed).map_err(|e| format!("{}: {e}", seed.display()))?;
    for e in entries.filter_map(Result::ok) {
        let name = e.file_name().to_string_lossy().into_owned();
        let app_id = package::id_of_file(&name);
        if app_id.is_none() && !name.ends_with(".zip") {
            continue;
        }
        let Ok(data) = fs::read(e.path()) else { continue };
        let Ok(p) = (if app_id.is_some() { package::read(&data) } else { plugin::read(&data) }) else {
            eprintln!("  {name}: not a package the device or Studio takes; left out");
            continue;
        };
        let id = app_id.unwrap_or_else(|| plugin::id(&p));
        let v = p.version();
        if newest.get(&id).is_none_or(|(old, _)| version_cmp(&v, old).is_gt()) {
            newest.insert(id, (v, e.path()));
        }
    }
    let (mut added, mut kept) = (0, 0);
    for (id, (version, path)) in newest {
        if st.versions(&id).first().is_some_and(|v| version_cmp(&v.version, &version).is_ge()) {
            kept += 1;
            continue;
        }
        let data = fs::read(&path).map_err(|e| e.to_string())?;
        let notes = fs::read_to_string(path.with_file_name(format!("{id}.md"))).unwrap_or_default();
        let changes = fs::read_to_string(path.with_file_name(format!("{id}.changes.md"))).unwrap_or_default();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        match st.publish(account, Some(&id), &name, &data, Some(&notes), Some(&changes)) {
            Ok(_) => added += 1,
            Err(e) => eprintln!("  {name}: {e}"),
        }
    }
    println!("Seeded from {}: {added} published, {kept} already there.", seed.display());
    Ok(())
}

/// A simulator script: joins its Wi-Fi, adds this store as a source (as if its fingerprint
/// had been compared and trusted), opens the Store.
fn sim_script(dir: &Path, url: &str, key: &[u8; 32]) -> Result<PathBuf, String> {
    let file = dir.join("simulator.txt");
    let json = format!("{{\"sources\":\\s[{{\"name\":\\s\"Local\\sTest\\sStore\",\\s\"url\":\\s\"{url}\",\\s\"key\":\\s\"{}\"}}],\\s\"origins\":\\s{{}}}}", hex(key));
    let text = format!(
        "# almanac-server dev: the simulator with this local store as a source.\n\
# pda-sim --script {path}\n\
wifi join HomeNet secret123\n\
putfile /flash/store.json {json}\n\
wait 100\n\
app store\n",
        path = file.display()
    );
    fs::write(&file, text).map_err(|e| e.to_string())?;
    Ok(file)
}

pub fn run(dir: &str, args: &[String]) -> Result<(), String> {
    let d = Path::new(dir);
    let listen = option(args, "--listen").unwrap_or("127.0.0.1:8080");
    let (host, port) = listen.rsplit_once(':').ok_or("--listen needs ADDR:PORT")?;
    let shown = if host == "0.0.0.0" { lan_address().unwrap_or_else(|| "127.0.0.1".into()) } else { host.to_string() };
    let url = format!("http://{shown}:{port}/");
    if !d.join("store.key").exists() {
        Store::init(d, "Local Test Store")?;
        println!("Made a new test store in {dir}.");
    }
    let st = Store::open(d, &url)?;
    let (password, token) = account(&st, d)?;
    let account_id = st.token_user(&token).ok_or("the test account's token is gone")?;
    if let Some(s) = option(args, "--seed") {
        seed(&st, account_id, Path::new(s))?;
    }
    let script = sim_script(d, &url, &st.key.public())?;
    println!(
        "\n{name} (for testing only) at {url}\n\
key fingerprint: {fp}\n\n\
Website:    {url}  (sign in as {EMAIL}, password {password})\n\
Simulator:  pda-sim --script {script}  (joins Wi-Fi, adds this store, opens Store)\n\
{pad}or in Store > Sources > Add..., type {url}\n\
Studio:     Project > Publish to Store..., store {url}, token {token}\n\
{pad}Plugins > Manage Plugins... > Browse > Stores..., {url}\n\
Desktop:    File > App Store... > Sources... > Add..., {url}\n\
API:        curl -H 'Authorization: Bearer {token}' -F package=@APP.pda -F notes=@APP.md {url}api/publish\n\
{lan}\n\
Ctrl+C stops it; everything is kept in {dir}.",
        name = st.name(),
        pad = "            ",
        fp = fingerprint(&st.key.public()),
        script = script.display(),
        lan = if host == "127.0.0.1" || host == "localhost" {
            "Only this computer can reach it: --listen 0.0.0.0:PORT lets an Almanac on your Wi-Fi in too.\n"
        } else {
            ""
        },
    );
    crate::run_server(st, listen)
}
