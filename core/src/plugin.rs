//! Plugins for Almanac Studio (the Studio repository's docs/plugins.md): an ordinary ZIP
//! holding the plugin's folder. The rules are Studio's (`PluginInfo::read` and
//! `unpackPlugin`): keep them in step.

use crate::package::{unzip, Kind, Limits, Package};

pub const MAX_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_FILES: usize = 1000;
pub const MAX_DEPTH: usize = 10;
/// The package file itself.
pub const MAX_PACKED: usize = 12 * 1024 * 1024;
pub const ID_MAX: usize = 40;
pub const ICON_MAX: usize = 32 * 1024;

const LIMITS: Limits = Limits { bytes: MAX_BYTES, files: MAX_FILES, depth: MAX_DEPTH, any_top: true };

/// What a plugin may ask for, in the words a person reads (Studio's pluginPermissionText).
pub const PERMISSIONS: &[(&str, &str)] = &[
    ("ai", "be an AI in the AI panel, which gets what is written there and the project's files and screens it asks for"),
    ("build", "take part in building and running apps"),
    ("device", "use the simulated device"),
    ("helpers", "start its own programs, which can do anything the person using it can"),
    ("net", "use the web"),
    ("net.local", "talk to other programs on the computer"),
    ("problems", "add to the Problems list"),
    ("project.read", "read the open project's files"),
    ("project.write", "change the open project's files"),
];

pub fn permission_text(p: &str) -> &'static str {
    PERMISSIONS.iter().find(|(k, _)| *k == p).map_or("something new", |(_, t)| t)
}

/// Studio's id rule: 1-40 of a-z, 0-9, '-', '_', a letter first.
pub fn valid_id(id: &str) -> bool {
    id.len() <= ID_MAX
        && id.starts_with(|c: char| c.is_ascii_lowercase())
        && id.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
}

/// Reads a plugin's ZIP and checks it as Studio would.
pub fn read(data: &[u8]) -> Result<Package, String> {
    if data.len() > MAX_PACKED {
        return Err(format!("over {} MB packed", MAX_PACKED >> 20));
    }
    let (files, unpacked) = unzip(data, &LIMITS)?;
    let m = files.get("plugin.json").ok_or("no plugin.json")?;
    let manifest: serde_json::Value = serde_json::from_slice(m).map_err(|e| format!("plugin.json: {e}"))?;
    let id = manifest["id"].as_str().unwrap_or("");
    if !valid_id(id) {
        return Err("plugin.json: \"id\" must be 1 to 40 small letters, digits, - or _, starting with a letter".into());
    }
    if manifest["name"].as_str().unwrap_or("").trim().is_empty() {
        return Err("plugin.json has no \"name\"".into());
    }
    if manifest["studio_api"].as_i64().unwrap_or(0) < 1 {
        return Err("plugin.json has no \"studio_api\"".into());
    }
    if manifest["price"].as_f64().unwrap_or(0.0) != 0.0 {
        return Err("plugins are free for now: \"price\" must be 0 or left out".into());
    }
    if !files.contains_key("main.lua") {
        return Err("no main.lua".into());
    }
    // names that are one file on Windows and macOS
    let mut seen = std::collections::BTreeSet::new();
    if let Some(n) = files.keys().find(|n| !seen.insert(n.to_lowercase())) {
        return Err(format!("{n}: there twice, with big and small letters"));
    }
    if let Some(i) = files.get("icon.png") {
        if !i.starts_with(b"\x89PNG\r\n\x1a\n") || i.len() > ICON_MAX {
            return Err(format!("icon.png is not a PNG picture of at most {} KB", ICON_MAX >> 10));
        }
    }
    let p = Package { kind: Kind::Plugin, count: files.len(), unpacked, files, manifest };
    if let Some(x) = p.needs().iter().find(|n| !PERMISSIONS.iter().any(|(k, _)| k == n)) {
        return Err(format!("plugin.json asks for \"{x}\", which is no permission"));
    }
    Ok(p)
}

/// A plugin's id (its plugin.json's).
pub fn id(p: &Package) -> String {
    p.manifest["id"].as_str().unwrap_or("").to_string()
}

/// The summary and description a plugin brings itself: plugin.json's "description", and
/// README.md without its first heading (the page has the name already).
pub fn notes(p: &Package) -> (String, String) {
    let summary = p.manifest["description"].as_str().unwrap_or("").split_whitespace().collect::<Vec<_>>().join(" ");
    let readme = p.files.get("README.md").map(|b| String::from_utf8_lossy(b).replace("\r\n", "\n")).unwrap_or_default();
    let readme = readme.trim_start_matches('\u{feff}').trim();
    let text = match readme.strip_prefix("# ") {
        Some(rest) => rest.split_once('\n').map_or("", |(_, t)| t),
        None => readme,
    };
    (summary, text.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::{kind_of, read_any, tests::zip};

    fn plug(json: &str, more: &[(&str, &[u8])]) -> Vec<u8> {
        let mut f: Vec<(&str, &[u8])> = vec![("w/plugin.json", json.as_bytes()), ("w/main.lua", b"")];
        f.extend_from_slice(more);
        zip(&f)
    }

    #[test]
    fn reads() {
        let z = plug(
            r#"{"id":"wordcount","name":"W","version":"1.0.0","studio_api":1,"permissions":["problems","project.read"],"description":"Counts\n words."}"#,
            &[("w/README.md", b"# Word Count\n\nMore **here**.\n"), ("w/templates/projects/x/manifest.json", b"{}")],
        );
        assert_eq!(kind_of(&z).unwrap(), Kind::Plugin);
        let p = read_any(&z).unwrap();
        assert_eq!((id(&p).as_str(), p.version().as_str(), p.api(), p.count), ("wordcount", "1.0.0", 1, 4));
        assert_eq!(p.needs(), ["problems", "project.read"]);
        assert_eq!(notes(&p), ("Counts words.".into(), "More **here**.".into()));
        // an app stays an app
        let a = zip(&[("manifest.json", b"{\"name\":\"A\"}"), ("main.lua", b""), ("plugin.json", b"{}")]);
        assert_eq!(kind_of(&a).unwrap(), Kind::App);
    }

    #[test]
    fn refuses() {
        let bad = |json: &str, more: &[(&str, &[u8])]| read(&plug(json, more)).unwrap_err();
        assert!(bad(r#"{"id":"Word","name":"W","studio_api":1}"#, &[]).contains("id"));
        assert!(bad(r#"{"id":"w","name":"W"}"#, &[]).contains("studio_api"));
        assert!(bad(r#"{"id":"w","name":"W","studio_api":1,"permissions":["root"]}"#, &[]).contains("root"));
        assert!(bad(r#"{"id":"w","name":"W","studio_api":1,"price":5}"#, &[]).contains("free"));
        let ok = r#"{"id":"w","name":"W","studio_api":1}"#;
        assert!(bad(ok, &[("w/icon.png", b"<svg>")]).contains("icon.png"));
        assert!(bad(ok, &[("w/../x", b"")]).contains("not allowed"));
        assert!(bad(ok, &[("w/Main.lua", b"")]).contains("twice"));
        assert!(read(&zip(&[("plugin.json", ok.as_bytes())])).unwrap_err().contains("main.lua"));
    }
}
