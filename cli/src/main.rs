//! almanac-store: makes and checks Almanac app store sources (the OS's docs/store.md).
//!
//!   almanac-store keygen KEYFILE
//!       a new source key: KEYFILE (the secret: keep it safe, never publish it) and
//!       KEYFILE.pub (the public key, 64 hex digits, given to devices)
//!   almanac-store build SRC_DIR OUT_DIR --key KEYFILE [--name NAME] [--date YYYY-MM-DD]
//!       every .pda in SRC_DIR (the newest version of each app), checked as the device
//!       checks them, with <id>.md beside it for the summary (first paragraph) and the
//!       description; OUT_DIR becomes a source any web host (or a GitHub repository's
//!       almanac/ folder) can serve
//!   almanac-store verify OUT_DIR --pub PUBFILE|HEX
//!       checks a source as a device would: the index's signature, then every package's,
//!       page's and icon's SHA-256

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use store_core::{build_source, fingerprint, hex, sha256, unhex, verify, Key, Listing};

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

/// Today's date (UTC) from the system clock, as YYYY-MM-DD.
fn today() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let days = (secs / 86400) as i64;
    // days since 1970-01-01 to a civil date (Howard Hinnant's algorithm)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}")
}

fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    // the device's rule (os/store_idx.c): runs of digits as numbers
    let parts = |s: &str| -> Vec<(u64, String)> {
        let mut out = Vec::new();
        let mut it = s.chars().peekable();
        while it.peek().is_some() {
            let mut n = String::new();
            while let Some(c) = it.peek().filter(|c| c.is_ascii_digit()) {
                n.push(*c);
                it.next();
            }
            let mut t = String::new();
            while let Some(c) = it.peek().filter(|c| !c.is_ascii_digit()) {
                t.push(*c);
                it.next();
            }
            out.push((n.parse().unwrap_or(0), t));
        }
        out
    };
    parts(a).cmp(&parts(b))
}

fn build(src: &str, out: &str, args: &[String]) -> Result<(), String> {
    let keyfile = option(args, "--key").ok_or("build needs --key KEYFILE")?;
    let key = Key::from_file_text(&fs::read_to_string(keyfile).map_err(|e| format!("{keyfile}: {e}"))?)
        .ok_or_else(|| format!("{keyfile}: not a key file"))?;
    let name = option(args, "--name").unwrap_or("Almanac apps");
    let date = option(args, "--date").map(str::to_string).unwrap_or_else(today);
    let mut newest: BTreeMap<String, Listing> = BTreeMap::new();
    let mut names: Vec<_> = fs::read_dir(src).map_err(|e| format!("{src}: {e}"))?.filter_map(|e| e.ok()).collect();
    names.sort_by_key(|e| e.file_name());
    let mut refused = 0;
    for e in names {
        let fname = e.file_name().to_string_lossy().into_owned();
        let Some(id) = store_core::package::id_of_file(&fname) else { continue };
        let data = fs::read(e.path()).map_err(|e| e.to_string())?;
        let package = match store_core::package::read(&data) {
            Ok(p) => p,
            Err(why) => {
                eprintln!("almanac-store: {fname}: left out: {why}");
                refused += 1;
                continue;
            }
        };
        let notes = fs::read_to_string(Path::new(src).join(format!("{id}.md"))).unwrap_or_default();
        let (summary, description) = store_core::split_notes(&notes);
        let l = Listing { id: id.clone(), file: data, package, summary, description, updated: date.clone() };
        match newest.get(&id) {
            Some(old) if version_cmp(&old.package.version(), &l.package.version()).is_ge() => {}
            _ => {
                newest.insert(id, l);
            }
        }
    }
    let listings: Vec<Listing> = newest.into_values().collect();
    let files = build_source(name, &date, &listings, &key, None);
    for (rel, bytes) in &files {
        let p = Path::new(out).join(rel);
        fs::create_dir_all(p.parent().unwrap()).map_err(|e| e.to_string())?;
        fs::write(&p, bytes).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    println!("{out}: {} app(s), {} left out; signed by {}", listings.len(), refused, fingerprint(&key.public()));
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
        let checks = [
            (format!("pkg/{id}.{ver}.pda"), a["sha256"].as_str()),
            (format!("apps/{id}.json"), a["page_sha256"].as_str()),
            (format!("icons/{id}.pbm"), a["icon_sha256"].as_str()),
        ];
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        use std::cmp::Ordering::*;
        assert_eq!(version_cmp("1.10", "1.9"), Greater);
        assert_eq!(version_cmp("1.0", "1.0"), Equal);
        assert_eq!(version_cmp("1.0", "1.0.1"), Less);
    }
}
