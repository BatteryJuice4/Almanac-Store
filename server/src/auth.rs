//! Accounts, sign-in sessions (a cookie) and API tokens (for Studio's Publish).
//!
//! Passwords are kept as Argon2id hashes. Session cookies and API tokens are random;
//! only their SHA-256 is stored, so a copy of the database signs no one in.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use rusqlite::{params, OptionalExtension};
use store_core::{hex, sha256};

use crate::store::{now_secs, Store};

pub const SESSION_DAYS: u64 = 30;
pub const PASSWORD_MIN: usize = 10;
/// Failed sign-ins allowed for one email in `FAIL_WINDOW` seconds.
pub const FAIL_MAX: u32 = 10;
pub const FAIL_WINDOW: u64 = 15 * 60;

/// The signed-in account.
#[derive(Clone, Debug)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    /// The session's form token (every form that changes something carries it).
    pub csrf: String,
}

pub fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::getrandom(&mut b).expect("no random numbers");
    hex(&b)
}

pub fn hash_password(pw: &str) -> String {
    let mut salt = [0u8; 16];
    getrandom::getrandom(&mut salt).expect("no random numbers");
    let salt = SaltString::encode_b64(&salt).expect("salt");
    Argon2::default().hash_password(pw.as_bytes(), &salt).expect("argon2").to_string()
}

pub fn check_password(pw: &str, stored: &str) -> bool {
    PasswordHash::new(stored).map(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok()).unwrap_or(false)
}

/// The author name rule: 2-32 of letters, digits, space, '.', '-', '_', not starting or
/// ending with a space.
pub fn valid_name(n: &str) -> bool {
    (2..=32).contains(&n.chars().count())
        && n.chars().all(|c| c.is_alphanumeric() || " .-_".contains(c))
        && n.trim() == n
}

pub fn valid_email(e: &str) -> bool {
    e.len() <= 254 && !e.contains(char::is_whitespace) && matches!(e.split_once('@'), Some((a, b)) if !a.is_empty() && b.contains('.'))
}

impl Store {
    /// Makes an account (the password already checked by the caller's rules).
    pub fn sign_up(&self, email: &str, name: &str, password: &str) -> Result<i64, String> {
        if !valid_email(email) {
            return Err("That doesn't look like an email address.".into());
        }
        if !valid_name(name) {
            return Err("An author name is 2-32 letters, digits, spaces, '.', '-' or '_'.".into());
        }
        if password.chars().count() < PASSWORD_MIN || password.len() > 200 {
            return Err(format!("A password needs at least {PASSWORD_MIN} characters."));
        }
        let hash = hash_password(password);
        let db = self.db.lock().unwrap();
        let taken: Option<String> = db
            .query_row("SELECT CASE WHEN email = ?1 THEN 'email' ELSE 'name' END FROM accounts WHERE email = ?1 OR name = ?2", params![email, name], |r| r.get(0))
            .optional()
            .map_err(|e| e.to_string())?;
        match taken.as_deref() {
            Some("email") => return Err("There is already an account with that email.".into()),
            Some(_) => return Err("That author name is taken.".into()),
            None => {}
        }
        db.execute("INSERT INTO accounts (email, name, pass, created) VALUES (?1, ?2, ?3, ?4)", params![email, name, hash, store_core::today()])
            .map_err(|e| e.to_string())?;
        Ok(db.last_insert_rowid())
    }

    /// Checks an email and password; at most `FAIL_MAX` failures per email in
    /// `FAIL_WINDOW` seconds. Returns the account.
    pub fn sign_in(&self, email: &str, password: &str) -> Result<i64, String> {
        let k = email.to_lowercase();
        let now = now_secs();
        {
            let mut f = self.fails.lock().unwrap();
            f.retain(|_, (_, t)| now - *t < FAIL_WINDOW);
            if f.get(&k).is_some_and(|(n, _)| *n >= FAIL_MAX) {
                return Err("Too many tries. Wait 15 minutes and try again.".into());
            }
        }
        let row: Option<(i64, String, i64)> = {
            let db = self.db.lock().unwrap();
            db.query_row("SELECT id, pass, disabled FROM accounts WHERE email = ?1", [email], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .optional()
                .map_err(|e| e.to_string())?
        };
        match row {
            Some((id, hash, 0)) if check_password(password, &hash) => {
                self.fails.lock().unwrap().remove(&k);
                Ok(id)
            }
            Some((_, hash, _)) if check_password(password, &hash) => Err("This account has been turned off.".into()),
            other => {
                if other.is_none() {
                    // as slow as a real check, so the time taken doesn't tell who has an account
                    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    check_password(password, DUMMY.get_or_init(|| hash_password("not a password")));
                }
                self.fails.lock().unwrap().entry(k).or_insert((0, now)).0 += 1;
                Err("The email or password is wrong.".into())
            }
        }
    }

    /// Starts a session; returns the cookie's value.
    pub fn new_session(&self, account: i64) -> String {
        let token = random_hex(32);
        let db = self.db.lock().unwrap();
        let now = now_secs();
        let _ = db.execute("DELETE FROM sessions WHERE expires < ?1", [now as i64]);
        db.execute(
            "INSERT INTO sessions VALUES (?1, ?2, ?3, ?4)",
            params![sha256(token.as_bytes()).to_vec(), account, random_hex(16), (now + SESSION_DAYS * 86400) as i64],
        )
        .expect("session");
        token
    }

    pub fn end_session(&self, token: &str) {
        let db = self.db.lock().unwrap();
        let _ = db.execute("DELETE FROM sessions WHERE hash = ?1", [sha256(token.as_bytes()).to_vec()]);
    }

    /// The account a session cookie signs in.
    pub fn session_user(&self, token: &str) -> Option<User> {
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT accounts.id, accounts.name, accounts.email, sessions.csrf FROM sessions JOIN accounts ON accounts.id = sessions.account
             WHERE sessions.hash = ?1 AND sessions.expires > ?2 AND accounts.disabled = 0",
            params![sha256(token.as_bytes()).to_vec(), now_secs() as i64],
            |r| Ok(User { id: r.get(0)?, name: r.get(1)?, email: r.get(2)?, csrf: r.get(3)? }),
        )
        .ok()
    }

    /// Makes an API token; returns it (shown once: only its hash is kept).
    pub fn new_token(&self, account: i64, name: &str) -> Result<String, String> {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 40 {
            return Err("Give the token a name (up to 40 characters), such as \"Studio on my laptop\".".into());
        }
        let token = format!("alm_{}", random_hex(24));
        let db = self.db.lock().unwrap();
        let n: i64 = db.query_row("SELECT COUNT(*) FROM tokens WHERE account = ?1", [account], |r| r.get(0)).unwrap_or(0);
        if n >= 20 {
            return Err("An account can have 20 tokens. Delete one first.".into());
        }
        db.execute(
            "INSERT INTO tokens (account, name, hash, created) VALUES (?1, ?2, ?3, ?4)",
            params![account, name, sha256(token.as_bytes()).to_vec(), store_core::today()],
        )
        .map_err(|e| e.to_string())?;
        Ok(token)
    }

    /// An account's tokens: (id, name, created, last used).
    pub fn tokens(&self, account: i64) -> Vec<(i64, String, String, Option<String>)> {
        let db = self.db.lock().unwrap();
        let mut q = db.prepare("SELECT id, name, created, used FROM tokens WHERE account = ?1 ORDER BY id").unwrap();
        q.query_map([account], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap().filter_map(Result::ok).collect()
    }

    pub fn delete_token(&self, account: i64, id: i64) {
        let db = self.db.lock().unwrap();
        let _ = db.execute("DELETE FROM tokens WHERE id = ?1 AND account = ?2", params![id, account]);
    }

    /// The account an API token belongs to (and notes when it was used).
    pub fn token_user(&self, token: &str) -> Option<i64> {
        let db = self.db.lock().unwrap();
        let h = sha256(token.as_bytes()).to_vec();
        let id: i64 = db
            .query_row("SELECT tokens.account FROM tokens JOIN accounts ON accounts.id = tokens.account WHERE tokens.hash = ?1 AND accounts.disabled = 0", [&h], |r| r.get(0))
            .ok()?;
        let _ = db.execute("UPDATE tokens SET used = ?1 WHERE hash = ?2", params![store_core::today(), h]);
        Some(id)
    }

    /// An account's apps: (id, removed: 0 listed, 1 by its owner, 2 by the store).
    pub fn apps_of(&self, account: i64) -> Vec<(String, i64)> {
        let db = self.db.lock().unwrap();
        let mut q = db.prepare("SELECT id, removed FROM apps WHERE owner = ?1 ORDER BY id").unwrap();
        q.query_map([account], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().filter_map(Result::ok).collect()
    }
}
