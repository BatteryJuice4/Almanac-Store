//! The store's state: its database, key and signed source, and publishing.
//!
//! A data folder holds `store.db` (SQLite: accounts, sessions, API tokens, apps and
//! their versions), `store.key` (the source's secret key) and `packages/` (every
//! published package, named `<id>.<version>.pda`, or `.zip` for a Studio plugin). The source (index.json, index.sig,
//! key.pub, apps/, icons/) is rebuilt in memory after each change and served from there;
//! packages are served from `packages/`.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use rusqlite::{params, Connection, OptionalExtension};
use store_core::{build_source, package, plugin, split_notes, unhex, version_cmp, Key, Kind, Listing, OldVersion, Package, CHANGES_MAX, PAGE_VERSIONS};

/// The longest summary (a catalog line) and description (the device reads an app's page
/// into 16 KB).
pub const SUMMARY_MAX: usize = 100;
/// A plugin's summary is its plugin.json's "description"; no device reads it.
pub const PLUGIN_SUMMARY_MAX: usize = 240;
pub const DESCRIPTION_MAX: usize = 8000;

pub struct Store {
    pub dir: PathBuf,
    pub db: Mutex<Connection>,
    pub key: Key,
    /// The site's public address, ending in '/' (devices add the store by it).
    pub url: String,
    source: RwLock<Arc<BTreeMap<String, Vec<u8>>>>,
    /// The packages listed now, read and trimmed to their manifest and icon (a published
    /// package never changes).
    read: Mutex<HashMap<PathBuf, Arc<Package>>>,
    /// Failed sign-ins by email: (count, first failure's time).
    pub fails: Mutex<HashMap<String, (u32, u64)>>,
}

pub type Shared = Arc<Store>;

/// One version of an app, as the website lists it.
#[derive(Clone, Debug)]
pub struct Version {
    pub version: String,
    pub size: i64,
    pub sha256: String,
    pub summary: String,
    pub description: String,
    pub published: String,
    /// What's new in it (Markdown; may be empty).
    pub changes: String,
    /// pda.h's version and the lowest revision it needs (from its manifest).
    pub api: Option<i64>,
    pub revision: Option<i64>,
}

/// An app with its newest version and package, for the website.
pub struct AppInfo {
    pub id: String,
    pub owner: String,
    pub latest: Version,
    pub package: Arc<Package>,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    pass TEXT NOT NULL,
    created TEXT NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions (
    hash BLOB PRIMARY KEY,
    account INTEGER NOT NULL REFERENCES accounts(id),
    csrf TEXT NOT NULL,
    expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS tokens (
    id INTEGER PRIMARY KEY,
    account INTEGER NOT NULL REFERENCES accounts(id),
    name TEXT NOT NULL,
    hash BLOB NOT NULL UNIQUE,
    created TEXT NOT NULL,
    used TEXT);
CREATE TABLE IF NOT EXISTS apps (
    id TEXT PRIMARY KEY,
    owner INTEGER NOT NULL REFERENCES accounts(id),
    created TEXT NOT NULL,
    removed INTEGER NOT NULL DEFAULT 0); -- 1 by its owner, 2 by the store
CREATE TABLE IF NOT EXISTS versions (
    app TEXT NOT NULL REFERENCES apps(id),
    version TEXT NOT NULL,
    size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    summary TEXT NOT NULL,
    description TEXT NOT NULL,
    published TEXT NOT NULL,
    PRIMARY KEY (app, version));
";

/// Columns added since the first schema (2026-12-10: what's new, and each version's
/// pda.h needs, for the app pages' version lists).
const ADDED: &[(&str, &str)] = &[
    ("versions", "changes TEXT NOT NULL DEFAULT ''"),
    ("versions", "api INTEGER"),
    ("versions", "revision INTEGER"),
    // 2026-12-11: "app" or "plugin" (for Almanac Studio); they share the ids
    ("apps", "kind TEXT NOT NULL DEFAULT 'app'"),
];

fn add_columns(db: &Connection) -> Result<(), String> {
    for (table, col) in ADDED {
        let name = col.split(' ').next().unwrap();
        let has: bool = db
            .prepare(&format!("SELECT 1 FROM pragma_table_info('{table}') WHERE name = ?1"))
            .and_then(|mut q| q.exists([name]))
            .map_err(|e| e.to_string())?;
        if !has {
            db.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {col}")).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// A version is put in a file name and a URL: a digit first, then digits, letters, '.',
/// '-' or '+', at most 16.
pub fn valid_version(v: &str) -> bool {
    v.len() <= 16
        && v.starts_with(|c: char| c.is_ascii_digit())
        && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '+')
        && !v.contains("..")
}

impl Store {
    /// Makes a new store in `dir`: the database and a new key. Refuses if one is there.
    pub fn init(dir: &Path, name: &str) -> Result<Key, String> {
        if dir.join("store.key").exists() || dir.join("store.db").exists() {
            return Err(format!("{}: a store is already there", dir.display()));
        }
        fs::create_dir_all(dir.join("packages")).map_err(|e| e.to_string())?;
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|e| e.to_string())?;
        let key = Key::from_seed(seed);
        write_secret(&dir.join("store.key"), &key.file_text())?;
        let db = Connection::open(dir.join("store.db")).map_err(|e| e.to_string())?;
        db.execute_batch(SCHEMA).map_err(|e| e.to_string())?;
        add_columns(&db)?;
        db.execute("INSERT INTO settings VALUES ('name', ?1)", [name]).map_err(|e| e.to_string())?;
        Ok(key)
    }

    /// Opens the store in `dir` (made by `init`, or by `with_key` for tests).
    pub fn open(dir: &Path, url: &str) -> Result<Shared, String> {
        let kp = dir.join("store.key");
        let text = fs::read_to_string(&kp).map_err(|e| format!("{}: {e}", kp.display()))?;
        let key = Key::from_file_text(&text).ok_or_else(|| format!("{}: not a key file", kp.display()))?;
        Self::with_key(dir, url, key)
    }

    pub fn with_key(dir: &Path, url: &str, key: Key) -> Result<Shared, String> {
        fs::create_dir_all(dir.join("packages")).map_err(|e| e.to_string())?;
        let db = Connection::open(dir.join("store.db")).map_err(|e| e.to_string())?;
        db.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;").map_err(|e| e.to_string())?;
        db.execute_batch(SCHEMA).map_err(|e| e.to_string())?;
        add_columns(&db)?;
        db.execute("INSERT OR IGNORE INTO settings VALUES ('name', 'Almanac Store')", []).map_err(|e| e.to_string())?;
        let mut url = url.to_string();
        if !url.ends_with('/') {
            url.push('/');
        }
        let st = Arc::new(Store {
            dir: dir.to_path_buf(),
            db: Mutex::new(db),
            key,
            url,
            source: RwLock::new(Arc::new(BTreeMap::new())),
            read: Mutex::new(HashMap::new()),
            fails: Mutex::new(HashMap::new()),
        });
        st.rebuild()?;
        Ok(st)
    }

    pub fn name(&self) -> String {
        let db = self.db.lock().unwrap();
        db.query_row("SELECT value FROM settings WHERE key = 'name'", [], |r| r.get(0)).unwrap_or_else(|_| "Almanac Store".into())
    }

    /// A file of the signed source (index.json, index.sig, key.pub, apps/..., icons/...).
    pub fn source_file(&self, path: &str) -> Option<Vec<u8>> {
        self.source.read().unwrap().get(path).cloned()
    }

    pub fn package_path(&self, kind: Kind, id: &str, version: &str) -> PathBuf {
        self.dir.join("packages").join(format!("{id}.{version}.{}", kind.ext()))
    }

    /// A published package's manifest, icon and counts.
    fn package(&self, kind: Kind, id: &str, version: &str) -> Result<Arc<Package>, String> {
        let path = self.package_path(kind, id, version);
        if let Some(p) = self.read.lock().unwrap().get(&path) {
            return Ok(p.clone());
        }
        let data = fs::read(&path).map_err(|e| format!("{id} {version}: {e}"))?;
        let mut p = package::read_any(&data).map_err(|e| format!("{id} {version}: {e}"))?;
        p.trim();
        let p = Arc::new(p);
        self.read.lock().unwrap().insert(path, p.clone());
        Ok(p)
    }

    /// Every version of an app, newest first.
    pub fn versions(&self, id: &str) -> Vec<Version> {
        let db = self.db.lock().unwrap();
        let mut q = db
            .prepare("SELECT version, size, sha256, summary, description, published, changes, api, revision FROM versions WHERE app = ?1")
            .unwrap();
        let mut v: Vec<Version> = q
            .query_map([id], |r| {
                Ok(Version {
                    version: r.get(0)?,
                    size: r.get(1)?,
                    sha256: r.get(2)?,
                    summary: r.get(3)?,
                    description: r.get(4)?,
                    published: r.get(5)?,
                    changes: r.get(6)?,
                    api: r.get(7)?,
                    revision: r.get(8)?,
                })
            })
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        v.sort_by(|a, b| version_cmp(&b.version, &a.version));
        v
    }

    /// What is listed (not removed), with its owner's name and kind, sorted by id.
    pub fn listed(&self) -> Vec<(String, String, Kind)> {
        let db = self.db.lock().unwrap();
        let mut q = db
            .prepare("SELECT apps.id, accounts.name, apps.kind FROM apps JOIN accounts ON accounts.id = apps.owner WHERE apps.removed = 0 AND accounts.disabled = 0 ORDER BY apps.id")
            .unwrap();
        q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, Kind::of_name(&r.get::<_, String>(2)?)))).unwrap().filter_map(Result::ok).collect()
    }

    /// A listed app with its newest version's package read.
    pub fn app(&self, id: &str) -> Option<AppInfo> {
        let (_, owner, kind) = self.listed().into_iter().find(|(a, ..)| a == id)?;
        let latest = self.versions(id).into_iter().next()?;
        let package = self.package(kind, id, &latest.version).ok()?;
        Some(AppInfo { id: id.to_string(), owner, latest, package })
    }

    /// Every listed app (for the website's lists).
    pub fn apps(&self) -> Vec<AppInfo> {
        self.listed().into_iter().filter_map(|(id, ..)| self.app(&id)).collect()
    }

    /// Rebuilds and signs the source from the listed apps' newest versions.
    pub fn rebuild(&self) -> Result<(), String> {
        let mut listings = Vec::new();
        let mut updated = String::new();
        for (id, _, kind) in self.listed() {
            let mut all = self.versions(&id).into_iter();
            let Some(v) = all.next() else { continue };
            let package = self.package(kind, &id, &v.version)?;
            let sha256 = unhex(&v.sha256).and_then(|b| b.try_into().ok()).ok_or_else(|| format!("{id} {}: no SHA-256", v.version))?;
            if v.published > updated {
                updated = v.published.clone();
            }
            let mut older = Vec::new();
            for o in all.take(PAGE_VERSIONS - 1) {
                let Some(sha) = unhex(&o.sha256).and_then(|b| <[u8; 32]>::try_from(b).ok()) else { continue };
                let (api, revision) = match o.api {
                    Some(a) => (a, o.revision),
                    None => self.needs_of(kind, &id, &o.version),
                };
                older.push(OldVersion { version: o.version, size: o.size as u64, sha256: sha, date: o.published, changes: o.changes, api, revision, file: None });
            }
            listings.push(Listing { id, size: v.size as u64, sha256, file: None, package, summary: v.summary, description: v.description, updated: v.published, changes: v.changes, older });
        }
        if updated.is_empty() {
            updated = store_core::today();
        }
        let files = build_source(&self.name(), &updated, &listings, &self.key, None);
        *self.source.write().unwrap() = Arc::new(files);
        Ok(())
    }

    /// A version's pda.h needs from its package, saved for next time (versions published
    /// before the columns were added).
    fn needs_of(&self, kind: Kind, id: &str, version: &str) -> (i64, Option<i64>) {
        let Ok(p) = self.package(kind, id, version) else { return (1, None) };
        let (api, rev) = (p.api(), p.manifest["revision"].as_i64());
        let _ = self.db.lock().unwrap().execute(
            "UPDATE versions SET api = ?3, revision = ?4 WHERE app = ?1 AND version = ?2",
            params![id, version, api, rev],
        );
        (api, rev)
    }

    /// Publishes a package for an account: the id from `id` or the file's name
    /// (`tally.pda`, `tally.1.2.pda`), the summary and description from `notes` (its
    /// first paragraph, then the rest; the last version's when left out) and what's new
    /// in this version from `changes` (may be empty). A plugin for Almanac Studio says its id
    /// itself, and without `notes` its summary and description are its own
    /// (plugin::notes). Returns the id and version.
    pub fn publish(&self, account: i64, id: Option<&str>, file_name: &str, data: &[u8], notes: Option<&str>, changes: Option<&str>) -> Result<(String, String), String> {
        let refused = |e: String| format!("the package was refused: {e}");
        let pkg = package::read_any(data).map_err(refused)?;
        let kind = pkg.kind;
        if data.len() > package::MAX_BYTES as usize + 512 * 1024 && kind == Kind::App {
            return Err(refused("bigger than its files can need".into()));
        }
        let id = match id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(i) if kind == Kind::Plugin && i != plugin::id(&pkg) => {
                return Err(format!("the plugin's own id is \"{}\", not \"{i}\"", plugin::id(&pkg)));
            }
            _ if kind == Kind::Plugin => plugin::id(&pkg),
            Some(i) if package::valid_id(i) => i.to_string(),
            Some(i) => return Err(format!("\"{i}\" is not an app id (1-24 of a-z, 0-9, - and _)")),
            None => package::id_of_file(file_name)
                .ok_or("name the file after the app's id (tally.pda or tally.1.2.pda), or give the id")?,
        };
        let version = pkg.version();
        if pkg.manifest["version"].as_str().is_none() || !valid_version(&version) {
            let manifest = if kind == Kind::App { "manifest.json" } else { "plugin.json" };
            return Err(format!("{manifest} needs a \"version\" such as \"1.2\" (a digit first; digits, letters, '.', '-', '+')"));
        }
        let (mut summary, mut description) = match notes.map(str::trim).filter(|s| !s.is_empty()) {
            Some(n) => split_notes(n),
            None if kind == Kind::Plugin => {
                let n = plugin::notes(&pkg);
                if n.0.is_empty() {
                    return Err("plugin.json needs a \"description\": the store shows it".into());
                }
                n
            }
            None => (String::new(), String::new()),
        };
        let previous = self.versions(&id);
        if summary.is_empty() {
            if let Some(p) = previous.first() {
                summary = p.summary.clone();
                description = p.description.clone();
            } else {
                return Err("the first version needs notes: a summary (the first paragraph), then a description".into());
            }
        }
        let most = if kind == Kind::App { SUMMARY_MAX } else { PLUGIN_SUMMARY_MAX };
        if summary.chars().count() > most {
            let what = if kind == Kind::App { "the summary" } else { "the summary (plugin.json's \"description\")" };
            return Err(format!("{what} is over {most} characters"));
        }
        if description.len() > DESCRIPTION_MAX {
            let what = if kind == Kind::App { "the description" } else { "the description (README.md)" };
            return Err(format!("{what} is over {DESCRIPTION_MAX} bytes"));
        }
        let changes = changes.unwrap_or("").trim().replace("\r\n", "\n");
        if changes.len() > CHANGES_MAX {
            return Err(format!("what's new is over {CHANGES_MAX} bytes"));
        }
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction().map_err(|e| e.to_string())?;
        let row: Option<(i64, i64, String)> = tx
            .query_row("SELECT owner, removed, kind FROM apps WHERE id = ?1", [&id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()
            .map_err(|e| e.to_string())?;
        match row {
            Some((owner, ..)) if owner != account => return Err(format!("the id \"{id}\" belongs to another author")),
            Some((_, _, k)) if k != kind.name() => {
                let (is, new) = if k == "plugin" { ("a plugin's", "app") } else { ("an app's", "plugin") };
                return Err(format!("the id \"{id}\" is {is} in this store: choose another for this {new}"));
            }
            Some((_, 2, _)) => return Err(format!("\"{id}\" was taken down by the store")),
            Some(_) => {}
            None => {
                tx.execute("INSERT INTO apps (id, owner, created, kind) VALUES (?1, ?2, ?3, ?4)", params![id, account, store_core::today(), kind.name()])
                    .map_err(|e| e.to_string())?;
            }
        }
        if let Some(p) = previous.first() {
            if version_cmp(&version, &p.version).is_le() {
                return Err(format!("version {version} is not newer than {}, the last one published", p.version));
            }
        }
        let sha = store_core::hex(&store_core::sha256(data));
        tx.execute(
            "INSERT INTO versions (app, version, size, sha256, summary, description, published, changes, api, revision) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![id, version, data.len() as i64, sha, summary, description, store_core::today(), changes, pkg.api(), pkg.manifest["revision"].as_i64()],
        )
        .map_err(|e| e.to_string())?;
        tx.execute("UPDATE apps SET removed = 0 WHERE id = ?1", [&id]).map_err(|e| e.to_string())?;
        let path = self.package_path(kind, &id, &version);
        fs::write(&path, data).map_err(|e| format!("{}: {e}", path.display()))?;
        if let Err(e) = tx.commit() {
            let _ = fs::remove_file(&path);
            return Err(e.to_string());
        }
        drop(db);
        self.rebuild()?;
        Ok((id, version))
    }

    /// Takes an app out of the source: `by_store` for the store's own take-downs (its
    /// owner can't publish it again), else its owner's choice (it can come back).
    pub fn remove(&self, id: &str, account: Option<i64>, by_store: bool) -> Result<(), String> {
        let db = self.db.lock().unwrap();
        let n = match account {
            Some(a) => db.execute("UPDATE apps SET removed = 1 WHERE id = ?1 AND owner = ?2 AND removed = 0", params![id, a]),
            None => db.execute("UPDATE apps SET removed = ?2 WHERE id = ?1", params![id, if by_store { 2 } else { 1 }]),
        }
        .map_err(|e| e.to_string())?;
        drop(db);
        if n == 0 {
            return Err(format!("no app \"{id}\" to remove"));
        }
        self.rebuild()
    }

    /// Turns an account off: it can't sign in, and its apps leave the source.
    pub fn disable(&self, email: &str) -> Result<(), String> {
        let db = self.db.lock().unwrap();
        let n = db.execute("UPDATE accounts SET disabled = 1 WHERE email = ?1", [email]).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err(format!("no account {email}"));
        }
        db.execute("DELETE FROM sessions WHERE account IN (SELECT id FROM accounts WHERE email = ?1)", [email]).map_err(|e| e.to_string())?;
        db.execute("DELETE FROM tokens WHERE account IN (SELECT id FROM accounts WHERE email = ?1)", [email]).map_err(|e| e.to_string())?;
        drop(db);
        self.rebuild()
    }
}

#[cfg(unix)]
fn write_secret(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(text.as_bytes()).map_err(|e| e.to_string())
}

#[cfg(not(unix))]
fn write_secret(path: &Path, text: &str) -> Result<(), String> {
    fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}
