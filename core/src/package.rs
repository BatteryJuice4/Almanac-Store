//! One-file app packages (`.pda`, the OS's docs/store.md and os/pkgzip.h): reading the ZIP,
//! the device's rules, and the manifest. Plugins for Almanac Studio (`.zip`, plugin.rs) are
//! read by the same code, with their own limits.

use std::collections::BTreeMap;

pub const MAX_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_FILES: usize = 256;
pub const MAX_DEPTH: usize = 4;
pub const ID_MAX: usize = 24;

/// What a package is: an app for the device, or a plugin for Almanac Studio.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    App,
    Plugin,
}

impl Kind {
    /// The catalog's "kind" (and the server's database's).
    pub fn name(self) -> &'static str {
        match self {
            Kind::App => "app",
            Kind::Plugin => "plugin",
        }
    }

    pub fn of_name(n: &str) -> Kind {
        if n == "plugin" { Kind::Plugin } else { Kind::App }
    }

    /// The package file's extension (a plugin is an ordinary ZIP of its folder).
    pub fn ext(self) -> &'static str {
        match self {
            Kind::App => "pda",
            Kind::Plugin => "zip",
        }
    }

    /// Its icon: in the package, and the extension in the source's icons/.
    pub fn icon(self) -> &'static str {
        match self {
            Kind::App => "icon.pbm",
            Kind::Plugin => "icon.png",
        }
    }

    pub fn icon_ext(self) -> &'static str {
        &self.icon()[5..]
    }
}

/// A package read into memory: its files (top folder taken off) and manifest
/// (manifest.json, or a plugin's plugin.json).
#[derive(Debug)]
pub struct Package {
    pub kind: Kind,
    pub files: BTreeMap<String, Vec<u8>>,
    /// How many files it has and their size, also after `trim`.
    pub count: usize,
    pub unpacked: u64,
    pub manifest: serde_json::Value,
}

/// What a ZIP may hold.
pub(crate) struct Limits {
    pub bytes: u64,
    pub files: usize,
    pub depth: usize,
    /// Any one shared top folder is taken off (a plugin's folder), not only "<x>.pda/".
    pub any_top: bool,
}

const APP: Limits = Limits { bytes: MAX_BYTES, files: MAX_FILES, depth: MAX_DEPTH, any_top: false };

/// The device's id rule (os/pkg.c): 1-24 of a-z, 0-9, '-', '_'.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= ID_MAX
        && id.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
}

/// The id a package file's name gives (`tally.pda`, `tally.1.2.pda`).
pub fn id_of_file(name: &str) -> Option<String> {
    let stem = name.strip_suffix(".pda")?;
    let id = stem.split('.').next()?;
    valid_id(id).then(|| id.to_string())
}

/// An app's id or a plugin's (plugin.rs): what a source's file names may start with.
pub fn valid_any_id(id: &str) -> bool {
    valid_id(id) || crate::plugin::valid_id(id)
}

fn name_ok(n: &str, depth: usize) -> bool {
    n.matches('/').count() <= depth
        && n.split('/').all(|p| !p.is_empty() && !p.starts_with('.'))
        && !n.chars().any(|c| (c as u32) < 32 || c == '\u{7f}' || c == '\\' || c == ':')
}

fn u16_at(d: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(i..i + 2)?.try_into().ok()?))
}

fn u32_at(d: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(i..i + 4)?.try_into().ok()?))
}

/// One file in the ZIP's directory.
struct Entry {
    name: String,
    flags: u16,
    method: u16,
    packed: usize,
    size: u64,
    at: usize,
}

/// The ZIP's directory, and how much of every name is the shared top folder.
fn directory(data: &[u8], any_top: bool) -> Result<(Vec<Entry>, usize), String> {
    // the end of central directory record, searched from the end
    let min = data.len().saturating_sub(22 + 65535);
    let end = (min..data.len().saturating_sub(21))
        .rev()
        .find(|&i| data[i..i + 4] == [0x50, 0x4b, 5, 6])
        .ok_or("not a ZIP file")?;
    let count = u16_at(data, end + 10).ok_or("damaged")? as usize;
    let mut at = u32_at(data, end + 16).ok_or("damaged")? as usize;
    let mut entries = Vec::new();
    for _ in 0..count {
        if data.get(at..at + 4) != Some(&[0x50, 0x4b, 1, 2]) {
            return Err("damaged central directory".into());
        }
        let flags = u16_at(data, at + 8).ok_or("damaged")?;
        let method = u16_at(data, at + 10).ok_or("damaged")?;
        let csize = u32_at(data, at + 20).ok_or("damaged")? as usize;
        let usize_ = u32_at(data, at + 24).ok_or("damaged")? as u64;
        let nlen = u16_at(data, at + 28).ok_or("damaged")? as usize;
        let elen = u16_at(data, at + 30).ok_or("damaged")? as usize;
        let clen = u16_at(data, at + 32).ok_or("damaged")? as usize;
        let off = u32_at(data, at + 42).ok_or("damaged")? as usize;
        let name = String::from_utf8(data.get(at + 46..at + 46 + nlen).ok_or("damaged")?.to_vec())
            .map_err(|_| "a file name is not UTF-8")?;
        entries.push(Entry { name, flags, method, packed: csize, size: usize_, at: off });
        at += 46 + nlen + elen + clen;
    }
    // one shared top folder "<x>.pda/" is taken off, as the device does
    let top = entries.first().and_then(|e| e.name.find('/').map(|i| e.name[..=i].to_string()));
    let skip = match top {
        Some(t) if (any_top || t.ends_with(".pda/")) && entries.iter().all(|e| e.name.starts_with(&t)) => t.len(),
        _ => 0,
    };
    Ok((entries, skip))
}

/// What a package file is, from the names in it (no file is unpacked).
pub fn kind_of(data: &[u8]) -> Result<Kind, String> {
    let (entries, skip) = directory(data, true)?;
    let has = |n: &str| entries.iter().any(|e| &e.name[skip..] == n);
    Ok(if has("plugin.json") && !has("manifest.json") { Kind::Plugin } else { Kind::App })
}

/// Reads a package of either kind.
pub fn read_any(data: &[u8]) -> Result<Package, String> {
    match kind_of(data)? {
        Kind::App => read(data),
        Kind::Plugin => crate::plugin::read(data),
    }
}

/// Unpacks a ZIP within the limits: its files, and their size.
pub(crate) fn unzip(data: &[u8], lim: &Limits) -> Result<(BTreeMap<String, Vec<u8>>, u64), String> {
    let (entries, skip) = directory(data, lim.any_top)?;
    let mut files = BTreeMap::new();
    let mut total = 0u64;
    for Entry { name, flags, method, packed: csize, size: usize_, at: off } in entries {
        let rel = &name[skip..];
        if rel.is_empty() || rel.ends_with('/') {
            if !rel.is_empty() && !name_ok(rel.trim_end_matches('/'), lim.depth) {
                return Err(format!("{rel}: a name that is not allowed"));
            }
            continue;
        }
        if !name_ok(rel, lim.depth) {
            return Err(format!("{rel}: a name that is not allowed"));
        }
        if flags & 1 != 0 || (method != 0 && method != 8) {
            return Err(format!("{rel}: encrypted, or packed in a way that can't be unpacked"));
        }
        total += usize_;
        if files.len() >= lim.files || total > lim.bytes {
            return Err(format!("over the limits: {} files, {} bytes unpacked", lim.files, lim.bytes));
        }
        if data.get(off..off + 4) != Some(&[0x50, 0x4b, 3, 4]) {
            return Err(format!("{rel}: damaged"));
        }
        let start = off + 30 + u16_at(data, off + 26).ok_or("damaged")? as usize + u16_at(data, off + 28).ok_or("damaged")? as usize;
        let body = data.get(start..start + csize).ok_or_else(|| format!("{rel}: damaged"))?;
        let bytes = if method == 8 {
            miniz_oxide::inflate::decompress_to_vec_with_limit(body, usize_ as usize)
                .map_err(|_| format!("{rel}: damaged"))?
        } else {
            body.to_vec()
        };
        if bytes.len() as u64 != usize_ {
            return Err(format!("{rel}: damaged"));
        }
        if files.insert(rel.to_string(), bytes).is_some() {
            return Err(format!("{rel}: there twice"));
        }
    }
    Ok((files, total))
}

/// The kinds of processor native code can be for, and what comes before the ".bin" in the name
/// of each one's file (os/native_bin.c: native_bin_file). `app.bin` is Arm's.
pub const MACHINES: [(&str, &str); 2] = [("arm", ""), ("riscv32", ".riscv32")];

/// The processors a native app's package has code for.
fn machines<V>(native: &str, files: &std::collections::BTreeMap<String, V>) -> Vec<&'static str> {
    let Some(stem) = native.strip_suffix(".bin") else { return Vec::new() };
    MACHINES
        .iter()
        .filter(|(_, part)| files.contains_key(&format!("{stem}{part}.bin")))
        .map(|(name, _)| *name)
        .collect()
}

/// Reads a `.pda` file and checks it as the device would (os/pkgzip.c).
pub fn read(data: &[u8]) -> Result<Package, String> {
    let (files, unpacked) = unzip(data, &APP)?;
    let m = files.get("manifest.json").ok_or("no manifest.json")?;
    let manifest: serde_json::Value =
        serde_json::from_slice(m).map_err(|e| format!("manifest.json: {e}"))?;
    if !manifest.is_object() {
        return Err("manifest.json is not an object".into());
    }
    if manifest["name"].as_str().unwrap_or("").is_empty() {
        return Err("manifest.json has no \"name\"".into());
    }
    let native = manifest["native"].as_str();
    let main = native.unwrap_or("main.lua");
    if !files.contains_key(main) && (native.is_none() || machines(main, &files).is_empty()) {
        return Err(format!("no {main}"));
    }
    Ok(Package { kind: Kind::App, count: files.len(), unpacked, files, manifest })
}

impl Package {
    /// The processors it has code for; None for what runs on any (Lua apps, plugins).
    pub fn machines(&self) -> Option<Vec<&'static str>> {
        (self.kind == Kind::App)
            .then(|| self.manifest["native"].as_str())
            .flatten()
            .map(|n| machines(n, &self.files))
    }

    pub fn version(&self) -> String {
        self.manifest["version"].as_str().unwrap_or("0").to_string()
    }

    pub fn api(&self) -> i64 {
        self.manifest[if self.kind == Kind::App { "api" } else { "studio_api" }].as_i64().unwrap_or(1)
    }

    /// What it asks for: "net", "records", "tracks", "mic" (manifest keys set to true), or a
    /// plugin's permissions.
    pub fn needs(&self) -> Vec<String> {
        if self.kind == Kind::Plugin {
            let mut v = self.strings("permissions");
            v.sort();
            v.dedup();
            return v;
        }
        ["net", "records", "tracks", "mic"]
            .into_iter()
            .filter(|k| self.manifest[*k].as_bool() == Some(true))
            .map(str::to_string)
            .collect()
    }

    /// The device's parts it needs (true) or only makes use of (false): the manifest's
    /// "uses", for the catalog and the website. What isn't a "needed" or "optional" is left out.
    pub fn uses(&self) -> Vec<(String, bool)> {
        if self.kind == Kind::Plugin {
            return Vec::new();
        }
        let Some(o) = self.manifest["uses"].as_object() else { return Vec::new() };
        let ok = |k: &str| (1..=15).contains(&k.len()) && k.bytes().all(|c| c.is_ascii_lowercase());
        o.iter()
            .filter(|(k, _)| ok(k))
            .filter_map(|(k, v)| match v.as_str()? {
                "needed" => Some((k.clone(), true)),
                "optional" => Some((k.clone(), false)),
                _ => None,
            })
            .take(32)
            .collect()
    }

    /// Lets go of every file but the icon and the manifest (what lists and pages need).
    pub fn trim(&mut self) {
        let icon = self.kind.icon();
        self.files.retain(|n, _| n == icon);
    }

    pub fn strings(&self, key: &str) -> Vec<String> {
        self.manifest[key]
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
            .unwrap_or_default()
    }
}

/// A part's name for people (the OS's os/part.c); one this version doesn't know as it is.
pub fn part_title(name: &str) -> &str {
    match name {
        "wifi" => "Wi-Fi",
        "bluetooth" => "Bluetooth",
        "nfc" => "NFC",
        "remote" => "Infrared remote",
        "irbeam" => "Infrared beaming",
        "location" => "GPS",
        "camera" => "Camera",
        "microphone" => "Microphone",
        "speaker" => "Speaker",
        "mesh" => "Mesh radio",
        "cellular" => "Cellular",
        "climate" => "Air sensors",
        "thermal" => "Thermal camera",
        "fingerprint" => "Fingerprint reader",
        "keyboard" => "Keyboard",
        "serial" => "Serial port",
        "color" => "Color screen",
        "touch" => "Touchscreen",
        "light" => "Screen light",
        "card" => "Memory card",
        "modules" => "Module connector",
        n => n,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A stored ZIP of the given files (CRCs left 0: the reader doesn't check them).
    pub fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in files {
            let off = out.len() as u32;
            let head = |sig: u32, central: bool| {
                let mut h = Vec::new();
                h.extend_from_slice(&sig.to_le_bytes());
                if central {
                    h.extend_from_slice(&20u16.to_le_bytes());
                }
                h.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
                h.extend_from_slice(&(data.len() as u32).to_le_bytes());
                h.extend_from_slice(&(data.len() as u32).to_le_bytes());
                h.extend_from_slice(&(name.len() as u16).to_le_bytes());
                h.extend_from_slice(&0u16.to_le_bytes());
                if central {
                    h.extend_from_slice(&[0; 10]);
                    h.extend_from_slice(&off.to_le_bytes());
                }
                h.extend_from_slice(name.as_bytes());
                h
            };
            out.extend(head(0x0403_4b50, false));
            out.extend_from_slice(data);
            central.extend(head(0x0201_4b50, true));
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn ids() {
        assert_eq!(id_of_file("tally.1.2.pda").as_deref(), Some("tally"));
        assert_eq!(id_of_file("tally.pda").as_deref(), Some("tally"));
        assert_eq!(id_of_file("Tally.pda"), None);
        assert_eq!(id_of_file("tally.zip"), None);
        assert!(valid_id("my-app_2") && !valid_id("") && !valid_id(&"a".repeat(25)));
    }

    #[test]
    fn names() {
        assert!(name_ok("a/b/c.txt", 4) && !name_ok("../x", 4) && !name_ok("a/.x", 4) && !name_ok("a\\b", 4));
        assert!(!name_ok("a/b/c/d/e/f", 4));
    }
}
