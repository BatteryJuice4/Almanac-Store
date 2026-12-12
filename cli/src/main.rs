//! almanac-store: makes and checks Almanac app store sources (the OS's docs/store.md).
//!
//!   almanac-store keygen KEYFILE
//!       a new source key: KEYFILE (the secret: keep it safe, never publish it) and
//!       KEYFILE.pub (the public key, 64 hex digits, given to devices)
//!   almanac-store build SRC_DIR OUT_DIR --key KEYFILE [--name NAME] [--date YYYY-MM-DD]
//!       every .pda in SRC_DIR, checked as the device checks them, and every plugin for
//!       Almanac Studio (<id>.<version>.zip, its folder zipped), checked as Studio does: each app's newest
//!       version is listed, the ones before it (up to 19) offered on its page. Beside them:
//!       <id>.md, the summary (first paragraph) and the description; <id>.changes.md, what's
//!       new in the newest version, or <id>.<version>.changes.md for any version. OUT_DIR
//!       becomes a source any web host (or a GitHub repository's almanac/ folder) can serve
//!   almanac-store verify OUT_DIR --pub PUBFILE|HEX
//!       checks a source as a device would: the index's signature, then every package's,
//!       page's and icon's SHA-256

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use store_core::{build_source, date_of, fingerprint, hex, package, plugin, sha256, today, unhex, verify, version_cmp, Key, Kind, Listing, OldVersion, CHANGES_MAX, PAGE_VERSIONS};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("keygen") if args.len() == 2 => keygen(&args[1]),
        Some("build") if args.len() >= 3 => build(&args[1], &args[2], &args[3..]),
        Some("verify") if args.len() >= 2 => verify_cmd(&args[1], &args[2..]),
        _ => Err(USAGE.into()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("almanac-store: {e}");
            ExitCode::FAILURE
        }
    }
}

const USAGE: &str = "usage:
  almanac-store keygen KEYFILE
  almanac-store build SRC_DIR OUT_DIR --key KEYFILE [--name NAME] [--date YYYY-MM-DD]
  almanac-store verify OUT_DIR --pub PUBFILE|HEX";

fn option<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
}

fn keygen(path: &str) -> Result<(), String> {
    if Path::new(path).exists() {
        return Err(format!("{path} is already there: not overwritten"));
    }
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| e.to_string())?;
    let k = Key::from_seed(seed);
    write_secret(path, &k.file_text())?;
    let pubhex = hex(&k.public());
    fs::write(format!("{path}.pub"), format!("{pubhex}\n")).map_err(|e| e.to_string())?;
    println!("{path}: the secret key (keep it safe; never publish it)");
    println!("{path}.pub: {pubhex}");
    println!("fingerprint: {}", fingerprint(&k.public()));
    Ok(())
}

#[cfg(unix)]
fn write_secret(path: &str, text: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|e| format!("{path}: {e}"))?;
    f.write_all(text.as_bytes()).map_err(|e| e.to_string())
}

#[cfg(not(unix))]
fn write_secret(path: &str, text: &str) -> Result<(), String> {
    fs::write(path, text).map_err(|e| format!("{path}: {e}"))
}

fn build(src: &str, out: &str, args: &[String]) -> Result<(), String> {
    let keyfile = option(args, "--key").ok_or("build needs --key KEYFILE")?;
    let key = Key::from_file_text(&fs::read_to_string(keyfile).map_err(|e| format!("{keyfile}: {e}"))?)
        .ok_or_else(|| format!("{keyfile}: not a key file"))?;
    let name = option(args, "--name").unwrap_or("Almanac apps");
    let date = option(args, "--date").map(str::to_string).unwrap_or_else(today);
    // every package of each app: (version, file, package, file time)
    let mut all: BTreeMap<String, Vec<(String, Vec<u8>, store_core::Package, String)>> = BTreeMap::new();
    let mut names: Vec<_> = fs::read_dir(src).map_err(|e| format!("{src}: {e}"))?.filter_map(|e| e.ok()).collect();
    names.sort_by_key(|e| e.file_name());
    let mut refused = 0;
    for e in names {
        let fname = e.file_name().to_string_lossy().into_owned();
        let app_id = package::id_of_file(&fname);
        if app_id.is_none() && !fname.ends_with(".zip") {
            continue;
        }
        let data = fs::read(e.path()).map_err(|e| e.to_string())?;
        let package = match if app_id.is_some() { package::read(&data) } else { plugin::read(&data) } {
            Ok(p) => p,
            Err(why) => {
                eprintln!("almanac-store: {fname}: left out: {why}");
                refused += 1;
                continue;
            }
        };
        let id = app_id.unwrap_or_else(|| plugin::id(&package));
        let when = e.metadata().and_then(|m| m.modified()).map(date_of).unwrap_or_else(|_| date.clone());
        let list = all.entry(id.clone()).or_default();
        let v = package.version();
        if list.iter().any(|(_, _, p, _)| p.kind != package.kind) {
            return Err(format!("{id} is an app and a plugin: each needs its own id"));
        }
        if list.iter().any(|(old, ..)| version_cmp(old, &v).is_eq()) {
            eprintln!("almanac-store: {fname}: version {v} is there twice; left out");
            continue;
        }
        list.push((v, data, package, when));
    }
    let changes_of = |id: &str, version: &str, newest: bool| -> Result<String, String> {
        let mut t = fs::read_to_string(Path::new(src).join(format!("{id}.{version}.changes.md"))).unwrap_or_default();
        if t.trim().is_empty() && newest {
            t = fs::read_to_string(Path::new(src).join(format!("{id}.changes.md"))).unwrap_or_default();
        }
        let t = t.trim().to_string();
        if t.len() > CHANGES_MAX {
            return Err(format!("{id} {version}: what's new is over {CHANGES_MAX} bytes"));
        }
        Ok(t)
    };
    let mut newest: BTreeMap<String, Listing> = BTreeMap::new();
    for (id, mut list) in all {
        list.sort_by(|a, b| version_cmp(&b.0, &a.0));
        list.truncate(PAGE_VERSIONS);
        let mut it = list.into_iter();
        let (version, file, package, _) = it.next().unwrap();
        let notes = fs::read_to_string(Path::new(src).join(format!("{id}.md"))).unwrap_or_default();
        let (summary, description) = if notes.trim().is_empty() && package.kind == Kind::Plugin {
            plugin::notes(&package)
        } else {
            store_core::split_notes(&notes)
        };
        let changes = changes_of(&id, &version, true)?;
        let mut older = Vec::new();
        for (v, f, p, when) in it {
            older.push(OldVersion {
                changes: changes_of(&id, &v, false)?,
                size: f.len() as u64,
                sha256: sha256(&f),
                date: when,
                api: p.api(),
                revision: p.manifest["revision"].as_i64(),
                file: Some(f),
                version: v,
            });
        }
        newest.insert(id.clone(), Listing { id, size: file.len() as u64, sha256: sha256(&file), file: Some(file), package: package.into(), summary, description, updated: date.clone(), changes, older });
    }
    let listings: Vec<Listing> = newest.into_values().collect();
    let files = build_source(name, &date, &listings, &key, None);
    for (rel, bytes) in &files {
        let p = Path::new(out).join(rel);
        fs::create_dir_all(p.parent().unwrap()).map_err(|e| e.to_string())?;
        fs::write(&p, bytes).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    let versions: usize = listings.iter().map(|l| 1 + l.older.len()).sum();
    println!("{out}: {} app(s), {versions} version(s), {refused} left out; signed by {}", listings.len(), fingerprint(&key.public()));
    Ok(())
}

fn verify_cmd(dir: &str, args: &[String]) -> Result<(), String> {
    let p = option(args, "--pub").ok_or("verify needs --pub PUBFILE|HEX")?;
    let text = fs::read_to_string(p).unwrap_or_else(|_| p.to_string());
    let public: [u8; 32] = unhex(&text).and_then(|b| b.try_into().ok()).ok_or("not a public key")?;
    let d = Path::new(dir);
    let index = fs::read(d.join("index.json")).map_err(|e| format!("index.json: {e}"))?;
    let sig: [u8; 64] = fs::read(d.join("index.sig")).map_err(|e| format!("index.sig: {e}"))?
        .try_into().map_err(|_| "index.sig is not 64 bytes")?;
    if !verify(&public, &index, &sig) {
        return Err("the index's signature is not this key's".into());
    }
    let v: serde_json::Value = serde_json::from_slice(&index).map_err(|e| e.to_string())?;
    let mut bad = 0;
    for a in v["apps"].as_array().ok_or("no apps")? {
        let id = a["id"].as_str().unwrap_or("");
        let ver = a["version"].as_str().unwrap_or("");
        let kind = Kind::of_name(a["kind"].as_str().unwrap_or("app"));
        let checks = [
            (format!("pkg/{id}.{ver}.{}", kind.ext()), a["sha256"].as_str()),
            (format!("apps/{id}.json"), a["page_sha256"].as_str()),
            (format!("icons/{id}.{}", kind.icon_ext()), a["icon_sha256"].as_str()),
        ];
        let page: serde_json::Value = fs::read(d.join(format!("apps/{id}.json"))).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let mut checks = checks.to_vec();
        for v in page["versions"].as_array().into_iter().flatten().skip(1) {
            checks.push((format!("pkg/{id}.{}.{}", v["version"].as_str().unwrap_or(""), kind.ext()), v["sha256"].as_str()));
        }
        for (rel, want) in checks {
            let Some(want) = want else { continue };
            match fs::read(d.join(&rel)) {
                Ok(b) if hex(&sha256(&b)) == want => {}
                _ => {
                    eprintln!("almanac-store: {rel}: missing or not as the index says");
                    bad += 1;
                }
            }
        }
    }
    if bad > 0 {
        return Err(format!("{bad} file(s) wrong"));
    }
    println!("{dir}: signed by {}; {} app(s), every file as listed", fingerprint(&public), v["apps"].as_array().map_or(0, |a| a.len()));
    Ok(())
}
