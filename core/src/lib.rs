//! The Almanac app store's formats (the OS's docs/store.md): one-file packages, and a
//! source: `index.json` signed by `index.sig` (Ed25519), the apps' pages, icons and
//! packages, all static files any web host can serve.

pub mod package;
pub mod plugin;

use std::collections::BTreeMap;

use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub use package::{Kind, Package};

/// An app or a plugin put in a source: its package and what the store says about it.
pub struct Listing {
    pub id: String,
    pub size: u64,
    pub sha256: [u8; 32],
    /// The package file, when the source's files are written out (as OldVersion's).
    pub file: Option<Vec<u8>>,
    pub package: std::sync::Arc<Package>,
    pub summary: String,
    pub description: String,
    pub updated: String, // YYYY-MM-DD
    /// What's new in this version (Markdown; may be empty).
    pub changes: String,
    /// The versions before it, newest first (the page lists them so a device can go
    /// back to one; their packages are checked by the SHA-256 the signed page gives).
    pub older: Vec<OldVersion>,
}

/// An earlier version of a listed app.
pub struct OldVersion {
    pub version: String,
    pub size: u64,
    pub sha256: [u8; 32],
    pub date: String, // YYYY-MM-DD
    pub changes: String,
    pub api: i64,
    pub revision: Option<i64>,
    /// The package, when the source's files are written out (`almanac-store build`);
    /// None when they are served from elsewhere (the server's packages/).
    pub file: Option<Vec<u8>>,
}

/// The longest "What's new" text a version may have.
pub const CHANGES_MAX: usize = 2000;
/// An app page lists at most this many versions, the newest first.
pub const PAGE_VERSIONS: usize = 20;
/// Older versions' changes are left off a page past this size (the device reads a
/// page into 64 KB).
pub const PAGE_BUDGET: usize = 48 * 1024;

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// Splits `<id>.md`: its first paragraph is the summary, the rest the description.
pub fn split_notes(text: &str) -> (String, String) {
    let text = text.trim();
    match text.split_once("\n\n") {
        Some((a, b)) => (a.replace('\n', " ").trim().to_string(), b.trim().to_string()),
        None => (text.replace('\n', " "), String::new()),
    }
}

/// Today's date (UTC) from the system clock, as YYYY-MM-DD.
pub fn today() -> String {
    date_of(std::time::SystemTime::now())
}

/// A time's date (UTC), as YYYY-MM-DD.
pub fn date_of(t: std::time::SystemTime) -> String {
    let secs = t.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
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

/// Compares two versions as the device does.
pub fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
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

/// A source's key (the signing half stays with the source's owner).
pub struct Key(SigningKey);

impl Key {
    pub fn from_seed(seed: [u8; 32]) -> Key {
        Key(SigningKey::from_bytes(&seed))
    }

    /// A key file: the 32-byte seed as 64 hex digits.
    pub fn from_file_text(t: &str) -> Option<Key> {
        let b: [u8; 32] = unhex(t)?.try_into().ok()?;
        Some(Key::from_seed(b))
    }

    pub fn file_text(&self) -> String {
        hex(self.0.as_bytes()) + "\n"
    }

    pub fn public(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    pub fn sign(&self, data: &[u8]) -> [u8; 64] {
        self.0.sign(data).to_bytes()
    }
}

/// Whether `sig` signs `data` with public key `public`.
pub fn verify(public: &[u8; 32], data: &[u8], sig: &[u8; 64]) -> bool {
    let Ok(k) = VerifyingKey::from_bytes(public) else { return false };
    k.verify(data, &ed25519_dalek::Signature::from_bytes(sig)).is_ok()
}

/// A key's fingerprint as the device shows it: the SHA-256's first 16 bytes in eight
/// groups of four consonants (easy to read out and compare).
pub fn fingerprint(public: &[u8; 32]) -> String {
    const L: &[u8] = b"bcdfghjklmnpqrstvwxz";
    let h = sha256(public);
    let mut out = String::new();
    for g in 0..8 {
        if g > 0 {
            out.push(' ');
        }
        let mut v = u16::from_be_bytes([h[g * 2], h[g * 2 + 1]]) as u32;
        for _ in 0..4 {
            out.push(L[(v % 20) as usize] as char);
            v /= 20;
        }
    }
    out
}

/// The source's files (path -> bytes): index.json, index.sig, key.pub, apps/<id>.json,
/// icons/<id>.pbm, pkg/<id>.<version>.pda; a plugin's icon is a .png and its package a
/// .zip. Sorted by id.
pub fn build_source(name: &str, updated: &str, listings: &[Listing], key: &Key, next_key: Option<[u8; 32]>) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut apps = Vec::new();
    let mut sorted: Vec<&Listing> = listings.iter().collect();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));
    for l in sorted {
        let p = &l.package;
        let m = &p.manifest;
        let version = p.version();
        let mut versions = vec![json!({
            "version": version, "date": l.updated, "size": l.size,
            "sha256": hex(&l.sha256), "api": p.api(), "changes": l.changes,
        })];
        if let Some(r) = m["revision"].as_i64() {
            versions[0]["revision"] = json!(r);
        }
        for o in l.older.iter().take(PAGE_VERSIONS - 1) {
            let mut v = json!({
                "version": o.version, "date": o.date, "size": o.size,
                "sha256": hex(&o.sha256), "api": o.api, "changes": o.changes,
            });
            if let Some(r) = o.revision {
                v["revision"] = json!(r);
            }
            versions.push(v);
            if let Some(f) = &o.file {
                files.insert(format!("pkg/{}.{}.{}", l.id, o.version, p.kind.ext()), f.clone());
            }
        }
        let mut page = json!({
            "id": l.id, "name": m["name"], "version": version, "author": m["author"],
            "summary": l.summary, "description": l.description, "changes": l.changes,
            "categories": p.strings("categories"), "languages": p.strings("languages"),
            "needs": p.needs(), "files": p.count, "unpacked": p.unpacked,
            "native": m["native"].is_string(), "versions": versions,
        });
        let uses: serde_json::Map<String, Value> =
            p.uses().into_iter().map(|(k, need)| (k, json!(if need { "needed" } else { "optional" }))).collect();
        if !uses.is_empty() {
            page["uses"] = json!(uses);
        }
        if let Some(m) = p.machines() {
            page["machines"] = json!(m);
        }
        // a page too big for the device loses its oldest versions' changes first
        let mut n = page["versions"].as_array().unwrap().len();
        while n > 1 && serde_json::to_vec_pretty(&page).unwrap().len() > PAGE_BUDGET {
            n -= 1;
            page["versions"][n]["changes"] = json!("");
        }
        let page = serde_json::to_vec_pretty(&page).unwrap();
        let mut entry = json!({
            "id": l.id, "kind": p.kind.name(), "name": m["name"], "version": version,
            "api": p.api(), "author": m["author"].as_str().unwrap_or(""),
            "summary": l.summary, "categories": p.strings("categories"),
            "languages": p.strings("languages"), "needs": p.needs(),
            "size": l.size, "sha256": hex(&l.sha256),
            "page_sha256": hex(&sha256(&page)), "price": 0, "updated": l.updated,
        });
        if !uses.is_empty() {
            entry["uses"] = json!(uses);
        }
        if let Some(m) = p.machines() {
            entry["machines"] = json!(m);
        }
        if m["names"].is_object() {
            entry["names"] = m["names"].clone();
        }
        if let Some(r) = m["revision"].as_i64() {
            entry["revision"] = json!(r);
        }
        if p.kind == Kind::Plugin {
            entry["for"] = json!("studio");
        }
        if let Some(icon) = p.files.get(p.kind.icon()) {
            entry["icon_sha256"] = json!(hex(&sha256(icon)));
            files.insert(format!("icons/{}.{}", l.id, p.kind.icon_ext()), icon.clone());
        }
        files.insert(format!("apps/{}.json", l.id), page);
        if let Some(f) = &l.file {
            files.insert(format!("pkg/{}.{}.{}", l.id, version, p.kind.ext()), f.clone());
        }
        apps.push(entry);
    }
    let index = json!({
        "store": 1, "name": name, "updated": updated,
        "next_key": next_key.map(|k| Value::String(hex(&k))).unwrap_or(Value::Null),
        "apps": apps,
    });
    let mut text = serde_json::to_vec(&index).unwrap();
    text.push(b'\n');
    // the public key, for adding the source on a device: it shows the fingerprint to be
    // compared with the one the source's owner publishes (trust on first use)
    files.insert("key.pub".into(), format!("{}\n", hex(&key.public())).into_bytes());
    files.insert("index.sig".into(), key.sign(&text).to_vec());
    files.insert("index.json".into(), text);
    files
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_and_notes() {
        let k = Key::from_seed([7; 32]);
        let k2 = Key::from_file_text(&k.file_text()).unwrap();
        assert_eq!(k.public(), k2.public());
        let s = k.sign(b"index");
        assert!(verify(&k.public(), b"index", &s));
        assert!(!verify(&k.public(), b"indeX", &s));
        assert_eq!(fingerprint(&k.public()).len(), 39);
        use std::cmp::Ordering::*;
        assert_eq!(version_cmp("1.10", "1.9"), Greater);
        assert_eq!(version_cmp("1.0", "1.0"), Equal);
        assert_eq!(version_cmp("1.0", "1.0.1"), Less);
        assert_eq!(today().len(), 10);
        assert_eq!(split_notes("Short one.\nStill.\n\nLong text."), ("Short one. Still.".into(), "Long text.".into()));
    }

    #[test]
    fn page_lists_versions() {
        let zip = package::tests::zip(&[("manifest.json", br#"{"name":"T","version":"1.1","api":1,"uses":{"location":"needed","nfc":"optional","x":1,"BAD":"needed"}}"#.as_slice()), ("main.lua", b"x")]);
        let pkg = package::read(&zip).unwrap();
        let old = OldVersion {
            version: "1.0".into(), size: 3, sha256: sha256(b"old"), date: "2026-12-01".into(),
            changes: "First.".into(), api: 1, revision: Some(5), file: Some(b"old".to_vec()),
        };
        let l = Listing {
            id: "t".into(), size: zip.len() as u64, sha256: sha256(&zip), file: Some(zip.clone()), package: pkg.into(), summary: "S".into(), description: "D".into(),
            updated: "2026-12-10".into(), changes: "Faster.".into(), older: vec![old],
        };
        let files = build_source("x", "2026-12-10", &[l], &Key::from_seed([1; 32]), None);
        let page: serde_json::Value = serde_json::from_slice(&files["apps/t.json"]).unwrap();
        assert_eq!(page["changes"], "Faster.");
        let v = page["versions"].as_array().unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0]["version"], "1.1");
        assert_eq!(v[0]["sha256"], hex(&sha256(&zip)));
        assert_eq!(v[1]["version"], "1.0");
        assert_eq!(v[1]["revision"], 5);
        assert_eq!(v[1]["changes"], "First.");
        assert_eq!(files["pkg/t.1.0.pda"], b"old");
        let index: serde_json::Value = serde_json::from_slice(&files["index.json"]).unwrap();
        for u in [&page["uses"], &index["apps"][0]["uses"]] {
            assert_eq!(*u, json!({"location": "needed", "nfc": "optional"}));
        }
        assert!(page["machines"].is_null()); // Lua runs anywhere
    }

    #[test]
    fn machines_come_from_the_files() {
        let manifest = br#"{"name":"N","version":"1.0","api":1,"native":"app.bin"}"#.as_slice();
        let read = |files: &[(&str, &[u8])]| package::read(&package::tests::zip(files));
        let both = read(&[("manifest.json", manifest), ("app.bin", b"a"), ("app.riscv32.bin", b"r")]).unwrap();
        assert_eq!(both.machines(), Some(vec!["arm", "riscv32"]));
        let one = read(&[("manifest.json", manifest), ("app.riscv32.bin", b"r")]).unwrap();
        assert_eq!(one.machines(), Some(vec!["riscv32"]));
        assert!(read(&[("manifest.json", manifest), ("app.vax.bin", b"v")]).is_err());
    }
}
