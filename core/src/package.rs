//! One-file app packages (`.pda`, the OS's docs/store.md and os/pkgzip.h): reading the ZIP,
//! the device's rules, and the manifest.

use std::collections::BTreeMap;

pub const MAX_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_FILES: usize = 256;
pub const MAX_DEPTH: usize = 4;
pub const ID_MAX: usize = 24;

/// A package read into memory: its files (top folder taken off) and manifest.
#[derive(Debug)]
pub struct Package {
    pub files: BTreeMap<String, Vec<u8>>,
    pub manifest: serde_json::Value,
}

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

fn name_ok(n: &str) -> bool {
    n.matches('/').count() <= MAX_DEPTH
        && n.split('/').all(|p| !p.is_empty() && !p.starts_with('.'))
        && !n.chars().any(|c| (c as u32) < 32 || c == '\u{7f}' || c == '\\' || c == ':')
}

fn u16_at(d: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(i..i + 2)?.try_into().ok()?))
}

fn u32_at(d: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(i..i + 4)?.try_into().ok()?))
}

/// Reads a `.pda` file and checks it as the device would (os/pkgzip.c).
pub fn read(data: &[u8]) -> Result<Package, String> {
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
        entries.push((name, flags, method, csize, usize_, off));
        at += 46 + nlen + elen + clen;
    }
    // one shared top folder "<x>.pda/" is taken off, as the device does
    let top = entries.first().and_then(|e| e.0.find('/').map(|i| e.0[..=i].to_string()));
    let skip = match top {
        Some(t) if t.ends_with(".pda/") && entries.iter().all(|e| e.0.starts_with(&t)) => t.len(),
        _ => 0,
    };
    let mut files = BTreeMap::new();
    let mut total = 0u64;
    for (name, flags, method, csize, usize_, off) in entries {
        let rel = &name[skip..];
        if rel.is_empty() || rel.ends_with('/') {
            if !rel.is_empty() && !name_ok(rel.trim_end_matches('/')) {
                return Err(format!("{rel}: a name the device refuses"));
            }
            continue;
        }
        if !name_ok(rel) {
            return Err(format!("{rel}: a name the device refuses"));
        }
        if flags & 1 != 0 || (method != 0 && method != 8) {
            return Err(format!("{rel}: encrypted, or packed in a way the device can't unpack"));
        }
        total += usize_;
        if files.len() >= MAX_FILES || total > MAX_BYTES {
            return Err(format!("over the limits: {MAX_FILES} files, {MAX_BYTES} bytes unpacked"));
        }
        if data.get(off..off + 4) != Some(&[0x50, 0x4b, 3, 4]) {
            return Err(format!("{rel}: damaged"));
        }
        let start = off + 30 + u16_at(data, off + 26).ok_or("damaged")? as usize + u16_at(data, off + 28).ok_or("damaged")? as usize;
        let body = data.get(start..start + csize).ok_or_else(|| format!("{rel}: damaged"))?;
        let bytes = if method == 8 {
            miniz_oxide::inflate::decompress_to_vec_with_limit(body, MAX_BYTES as usize)
                .map_err(|_| format!("{rel}: damaged"))?
        } else {
            body.to_vec()
        };
        if bytes.len() as u64 != usize_ {
            return Err(format!("{rel}: damaged"));
        }
        files.insert(rel.to_string(), bytes);
    }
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
    if !files.contains_key(main) {
        return Err(format!("no {main}"));
    }
    Ok(Package { files, manifest })
}

impl Package {
    pub fn version(&self) -> String {
        self.manifest["version"].as_str().unwrap_or("0").to_string()
    }

    pub fn api(&self) -> i64 {
        self.manifest["api"].as_i64().unwrap_or(1)
    }

    /// What it asks for: "net", "records", "tracks" (manifest keys set to true).
    pub fn needs(&self) -> Vec<&'static str> {
        ["net", "records", "tracks"]
            .into_iter()
            .filter(|k| self.manifest[*k].as_bool() == Some(true))
            .collect()
    }

    pub fn strings(&self, key: &str) -> Vec<String> {
        self.manifest[key]
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
            .unwrap_or_default()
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
        assert!(name_ok("a/b/c.txt") && !name_ok("../x") && !name_ok("a/.x") && !name_ok("a\\b"));
        assert!(!name_ok("a/b/c/d/e/f"));
    }
}
