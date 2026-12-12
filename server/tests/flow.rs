//! The server's whole flow through its router: accounts, tokens, publishing by the API
//! and the website, the signed source a device reads, ownership, versions, removal.

use std::path::PathBuf;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use store_core::{hex, sha256, verify, Key};
use store_server::{png::crc32, router, Shared, Store};
use tower::ServiceExt;

/// A stored (unpacked) ZIP of the given files.
fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let off = out.len() as u32;
        let crc = crc32(data);
        let head = |sig: u32, central: bool| {
            let mut h = Vec::new();
            h.extend_from_slice(&sig.to_le_bytes());
            if central {
                h.extend_from_slice(&20u16.to_le_bytes());
            }
            h.extend_from_slice(&20u16.to_le_bytes()); // version needed
            h.extend_from_slice(&0u16.to_le_bytes()); // flags
            h.extend_from_slice(&0u16.to_le_bytes()); // stored
            h.extend_from_slice(&0u32.to_le_bytes()); // time, date
            h.extend_from_slice(&crc.to_le_bytes());
            h.extend_from_slice(&(data.len() as u32).to_le_bytes());
            h.extend_from_slice(&(data.len() as u32).to_le_bytes());
            h.extend_from_slice(&(name.len() as u16).to_le_bytes());
            h.extend_from_slice(&0u16.to_le_bytes()); // extra
            if central {
                h.extend_from_slice(&[0; 6]); // comment length, disk, internal attributes
                h.extend_from_slice(&0u32.to_le_bytes()); // external attributes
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

fn app(name: &str, version: &str) -> Vec<u8> {
    let manifest = format!(r#"{{"name": "{name}", "version": "{version}", "author": "Test Author", "categories": ["Games"], "net": true, "uses": {{"location": "needed"}}}}"#);
    zip(&[("manifest.json", manifest.as_bytes()), ("main.lua", b"-- test\n"), ("icon.pbm", b"P1\n4 2\n1001\n0110\n")])
}

struct T {
    st: Shared,
}

struct Resp {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Vec<u8>,
}

impl Resp {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    fn cookie(&self) -> String {
        let c = self.headers.get(header::SET_COOKIE).expect("a cookie").to_str().unwrap();
        c.split(';').next().unwrap().to_string()
    }
}

const BOUNDARY: &str = "XyZtestBoundary42";

fn multipart(fields: &[(&str, &str)], file: Option<(&str, &[u8])>) -> Vec<u8> {
    let mut b = Vec::new();
    for (k, v) in fields {
        b.extend_from_slice(format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n").as_bytes());
    }
    if let Some((name, data)) = file {
        b.extend_from_slice(
            format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"package\"; filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes(),
        );
        b.extend_from_slice(data);
        b.extend_from_slice(b"\r\n");
    }
    b.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    b
}

impl T {
    fn new(name: &str) -> T {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = std::fs::remove_dir_all(&dir);
        let st = Store::with_key(&dir, "http://store.test/", Key::from_seed([42; 32])).unwrap();
        T { st }
    }

    async fn send(&self, req: Request<Body>) -> Resp {
        let r = router(self.st.clone()).oneshot(req).await.unwrap();
        let status = r.status();
        let headers = r.headers().clone();
        let body = r.into_body().collect().await.unwrap().to_bytes().to_vec();
        Resp { status, headers, body }
    }

    async fn get(&self, path: &str, cookie: &str) -> Resp {
        self.send(Request::get(path).header(header::COOKIE, cookie).body(Body::empty()).unwrap()).await
    }

    async fn form(&self, path: &str, cookie: &str, body: &str) -> Resp {
        self.send(
            Request::post(path)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
    }

    async fn upload(&self, path: &str, auth: (&str, &str), fields: &[(&str, &str)], file: Option<(&str, &[u8])>) -> Resp {
        self.send(
            Request::post(path)
                .header(auth.0, auth.1)
                .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={BOUNDARY}"))
                .body(Body::from(multipart(fields, file)))
                .unwrap(),
        )
        .await
    }

    async fn sign_up(&self, email: &str, name: &str) -> String {
        let r = self.form("/signup", "", &format!("email={email}&name={name}&password=correct+horse+battery")).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
        r.cookie()
    }

    /// The csrf value in a signed-in page's forms.
    async fn csrf(&self, cookie: &str) -> String {
        let t = self.get("/account", cookie).await.text();
        let i = t.find("name=\"csrf\" value=\"").expect("a form") + 19;
        t[i..i + 32].to_string()
    }

    async fn token(&self, cookie: &str) -> String {
        let csrf = self.csrf(cookie).await;
        let t = self.form("/account/tokens", cookie, &format!("csrf={csrf}&name=Studio")).await.text();
        let i = t.find("alm_").expect("a token");
        t[i..i + 52].to_string()
    }

    /// index.json, checked against index.sig with the store's key.
    async fn index(&self) -> serde_json::Value {
        let index = self.get("/index.json", "").await.body;
        let sig: [u8; 64] = self.get("/index.sig", "").await.body.try_into().unwrap();
        assert!(verify(&Key::from_seed([42; 32]).public(), &index, &sig), "the index is signed");
        serde_json::from_slice(&index).unwrap()
    }
}

#[tokio::test]
async fn accounts() {
    let t = T::new("accounts");
    let c = t.sign_up("ann@example.com", "Ann").await;
    assert!(t.get("/account", &c).await.text().contains("Signed in as ann@example.com"));
    // the same email or name again, a short password
    assert!(t.form("/signup", "", "email=ANN@example.com&name=Other&password=correct+horse+battery").await.text().contains("already an account"));
    assert!(t.form("/signup", "", "email=b@example.com&name=ann&password=correct+horse+battery").await.text().contains("taken"));
    assert!(t.form("/signup", "", "email=b@example.com&name=Bob&password=short").await.text().contains("at least 10"));
    // signing in
    assert_eq!(t.form("/login", "", "email=ann@example.com&password=wrong+password").await.status, StatusCode::UNAUTHORIZED);
    let r = t.form("/login", "", "email=ann@example.com&password=correct+horse+battery").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let c2 = r.cookie();
    // signing out needs the form's token
    t.form("/logout", &c2, "csrf=nope").await;
    assert!(t.get("/account", &c2).await.text().contains("Signed in"));
    let csrf = t.csrf(&c2).await;
    t.form("/logout", &c2, &format!("csrf={csrf}")).await;
    assert_eq!(t.get("/account", &c2).await.status, StatusCode::SEE_OTHER);
    // too many wrong passwords
    for _ in 0..10 {
        t.form("/login", "", "email=ann@example.com&password=wrong+password").await;
    }
    assert!(t.form("/login", "", "email=ann@example.com&password=correct+horse+battery").await.text().contains("Too many tries"));
}

#[tokio::test]
async fn publishing() {
    let t = T::new("publishing");
    let ann = t.sign_up("ann@example.com", "Ann").await;
    let token = t.token(&ann).await;
    let bearer = format!("Bearer {token}");
    let auth = ("authorization", bearer.as_str());
    let v1 = app("Tally", "1.0");

    // the API: no token, then a first version without notes, then with
    assert_eq!(t.upload("/api/publish", ("authorization", "Bearer alm_nope"), &[], Some(("tally.pda", &v1))).await.status, StatusCode::UNAUTHORIZED);
    let r = t.upload("/api/publish", auth, &[], Some(("tally.pda", &v1))).await;
    assert!(r.text().contains("needs notes"), "{}", r.text());
    let notes = "Counts things.\n\nA **counter**. <script>alert(1)</script> [bad](javascript:alert(1)) [good](https://example.com)";
    let r = t.upload("/api/publish", auth, &[("notes", notes)], Some(("tally.pda", &v1))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(r.text().contains("\"version\":\"1.0\""));
    assert!(t.get("/api/whoami", "").await.status == StatusCode::UNAUTHORIZED);

    // the signed source, as a device reads it
    let idx = t.index().await;
    let a = &idx["apps"][0];
    assert_eq!((a["id"].as_str(), a["version"].as_str(), a["summary"].as_str()), (Some("tally"), Some("1.0"), Some("Counts things.")));
    assert_eq!(a["needs"][0], "net");
    assert_eq!(a["uses"]["location"], "needed");
    assert!(t.get("/app/tally", "").await.text().contains("<th>Needs parts</th><td>GPS (built into"));
    let pkg = t.get("/pkg/tally.1.0.pda", "").await.body;
    assert_eq!(a["sha256"].as_str().unwrap(), hex(&sha256(&pkg)));
    assert_eq!(a["page_sha256"].as_str().unwrap(), hex(&sha256(&t.get("/apps/tally.json", "").await.body)));
    assert_eq!(a["icon_sha256"].as_str().unwrap(), hex(&sha256(&t.get("/icons/tally.pbm", "").await.body)));
    assert_eq!(t.get("/key.pub", "").await.text(), format!("{}\n", hex(&Key::from_seed([42; 32]).public())));
    assert!(t.get("/icon/tally.png", "").await.body.starts_with(b"\x89PNG"));
    assert_eq!(t.get("/pkg/..%2fstore.key", "").await.status, StatusCode::NOT_FOUND);
    assert_eq!(t.get("/pkg/tally.9.pda", "").await.status, StatusCode::NOT_FOUND);

    // the website: listed, searched, its page made safe
    assert!(t.get("/", "").await.text().contains("Counts things."));
    assert!(!t.get("/?q=zebra", "").await.text().contains("Counts things."));
    assert!(t.get("/?cat=Games", "").await.text().contains("Counts things."));
    let p = t.get("/app/tally", "").await;
    let page = p.text();
    assert!(page.contains("<strong>counter</strong>"));
    assert!(page.contains("&lt;script&gt;") && !page.contains("<script>"));
    assert!(!page.contains("javascript:") && page.contains("href=\"https://example.com\""));
    assert!(page.contains("the network"));
    assert!(p.headers.get("content-security-policy").is_some());
    assert!(t.get("/author/Ann", "").await.text().contains("Tally"));

    // versions must go up; notes left out are kept
    assert!(t.upload("/api/publish", auth, &[], Some(("tally.pda", &v1))).await.text().contains("not newer"));
    let r = t.upload("/api/publish", auth, &[("changes", "Counts **faster**.")], Some(("tally.1.10.pda", &app("Tally", "1.10")))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let idx = t.index().await;
    assert_eq!((idx["apps"][0]["version"].as_str(), idx["apps"][0]["summary"].as_str()), (Some("1.10"), Some("Counts things.")));

    // the app's page lists both versions, with what's new, each package as listed
    let page_bytes = t.get("/apps/tally.json", "").await.body;
    assert_eq!(idx["apps"][0]["page_sha256"].as_str().unwrap(), hex(&sha256(&page_bytes)));
    let page: serde_json::Value = serde_json::from_slice(&page_bytes).unwrap();
    assert_eq!(page["changes"], "Counts **faster**.");
    let vs = page["versions"].as_array().unwrap();
    assert_eq!((vs.len(), vs[0]["version"].as_str(), vs[1]["version"].as_str()), (2, Some("1.10"), Some("1.0")));
    assert_eq!(vs[1]["sha256"].as_str().unwrap(), hex(&sha256(&pkg)));
    assert_eq!(vs[1]["api"], 1);
    assert_eq!(vs[0]["changes"], "Counts **faster**.");
    let web = t.get("/app/tally", "").await.text();
    assert!(web.contains("What's new in 1.10") && web.contains("<strong>faster</strong>") && web.contains("/pkg/tally.1.0.pda"));
    assert!(t.upload("/api/publish", auth, &[("changes", &"x".repeat(2001))], Some(("tally.pda", &app("Tally", "1.11")))).await.text().contains("what's new"));
    assert!(t.upload("/api/publish", auth, &[], Some(("tally.pda", &app("Tally", "1.9")))).await.text().contains("not newer"));

    // refused packages: not a zip, no version, a bad id
    assert!(t.upload("/api/publish", auth, &[("notes", "x")], Some(("junk.pda", b"hello"))).await.text().contains("refused"));
    let nover = zip(&[("manifest.json", br#"{"name": "N"}"#), ("main.lua", b"")]);
    assert!(t.upload("/api/publish", auth, &[("notes", "x")], Some(("nover.pda", &nover))).await.text().contains("\\\"version\\\""));
    assert!(t.upload("/api/publish", auth, &[("notes", "x"), ("id", "Bad Id")], Some(("x.pda", &v1))).await.text().contains("not an app id"));

    // another author can't take the id; the website's form publishes too
    let bob = t.sign_up("bob@example.com", "Bob").await;
    let csrf = t.csrf(&bob).await;
    let cookie = ("cookie", bob.as_str());
    let r = t.upload("/publish", cookie, &[("csrf", &csrf)], Some(("tally.pda", &app("Tally", "2.0")))).await;
    assert!(r.text().contains("belongs to another author"), "{}", r.text());
    let r = t.upload("/publish", cookie, &[("csrf", "wrong"), ("notes", "Mine.")], Some(("bobs.pda", &app("Bobs", "1.0")))).await;
    assert_eq!(r.headers.get("location").unwrap(), "/login");
    let r = t.upload("/publish", cookie, &[("csrf", &csrf), ("notes", "Mine.")], Some(("bobs.pda", &app("Bobs", "1.0")))).await;
    assert_eq!(r.headers.get("location").unwrap(), "/app/bobs");
    assert_eq!(t.index().await["apps"].as_array().unwrap().len(), 2);

    // taken out by its owner: gone from the source, back with a new version
    let csrf = t.csrf(&ann).await;
    assert!(t.get("/app/tally", &ann).await.text().contains("Take it out"));
    assert!(!t.get("/app/tally", &bob).await.text().contains("Take it out"));
    t.form("/app/tally/remove", &bob, &format!("csrf={}", t.csrf(&bob).await)).await; // not Bob's
    assert_eq!(t.index().await["apps"].as_array().unwrap().len(), 2);
    t.form("/app/tally/remove", &ann, &format!("csrf={csrf}")).await;
    let idx = t.index().await;
    assert_eq!(idx["apps"].as_array().unwrap().len(), 1);
    assert_eq!(t.get("/pkg/tally.1.10.pda", "").await.status, StatusCode::NOT_FOUND);
    assert_eq!(t.get("/app/tally", "").await.status, StatusCode::NOT_FOUND);
    assert!(t.get("/account", &ann).await.text().contains("taken out by you"));
    let r = t.upload("/api/publish", auth, &[], Some(("tally.pda", &app("Tally", "1.11")))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    // taken down by the store: can't come back; a turned-off account's apps leave
    t.st.remove("tally", None, true).unwrap();
    assert!(t.upload("/api/publish", auth, &[], Some(("tally.pda", &app("Tally", "1.12")))).await.text().contains("taken down"));
    t.st.disable("bob@example.com").unwrap();
    assert_eq!(t.index().await["apps"].as_array().unwrap().len(), 0);
    assert_eq!(t.get("/account", &bob).await.status, StatusCode::SEE_OTHER);

    // the store comes back the same from its files
    drop(t.st);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("publishing");
    let st = Store::with_key(&dir, "http://store.test/", Key::from_seed([42; 32])).unwrap();
    assert_eq!(st.versions("tally").len(), 3);
}

fn plugin(id: &str, version: &str, more: &str) -> Vec<u8> {
    let json = format!(
        r#"{{"id": "{id}", "name": "Word Count", "version": "{version}", "author": "Ann", "studio_api": 1, "licence": "MIT",
            "description": "Counts an app's words.", "permissions": ["project.read"{more}]}}"#
    );
    let f = |n: &str| format!("{id}/{n}");
    zip(&[
        (&f("plugin.json"), json.as_bytes()),
        (&f("main.lua"), b"studio.log('hi')\n"),
        (&f("README.md"), b"# Word Count\n\nCounts **words**.\n"),
        (&f("icon.png"), b"\x89PNG\r\n\x1a\nrest"),
    ])
}

#[tokio::test]
async fn plugins() {
    let t = T::new("plugins");
    let ann = t.sign_up("ann@example.com", "Ann").await;
    let bearer = format!("Bearer {}", t.token(&ann).await);
    let auth = ("authorization", bearer.as_str());
    let r = t.upload("/api/publish", auth, &[("notes", "Counts taps.")], Some(("tally.pda", &app("Tally", "1.0")))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(!t.get("/", "").await.text().contains("kind=plugin"), "no plugins yet: not mentioned");

    // its id, summary and description are its own
    let id = "word-count-for-almanac-apps"; // longer than an app's may be
    let v1 = plugin(id, "1.0.0", "");
    assert!(t.upload("/api/publish", auth, &[("id", "other")], Some(("x.zip", &v1))).await.text().contains("own id"));
    let r = t.upload("/api/publish", auth, &[], Some(("anything.zip", &v1))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(t.upload("/api/publish", auth, &[], Some(("x.zip", &plugin("tally", "2.0", "")))).await.text().contains("an app's"));

    let idx = t.index().await;
    let a = idx["apps"].as_array().unwrap().iter().find(|a| a["kind"] == "plugin").unwrap();
    assert_eq!((a["id"].as_str(), a["for"].as_str(), a["api"].as_i64()), (Some(id), Some("studio"), Some(1)));
    assert_eq!((a["summary"].as_str(), a["needs"][0].as_str()), (Some("Counts an app's words."), Some("project.read")));
    let pkg = t.get(&format!("/pkg/{id}.1.0.0.zip"), "").await;
    assert_eq!(a["sha256"].as_str().unwrap(), hex(&sha256(&pkg.body)));
    assert!(pkg.headers["content-disposition"].to_str().unwrap().contains(".zip"));
    assert_eq!(t.get(&format!("/pkg/{id}.1.0.0.pda"), "").await.status, StatusCode::NOT_FOUND);
    let page = t.get(&format!("/apps/{id}.json"), "").await.body;
    assert_eq!(a["page_sha256"].as_str().unwrap(), hex(&sha256(&page)));
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&page).unwrap()["description"], "Counts **words**.");
    assert_eq!(a["icon_sha256"].as_str().unwrap(), hex(&sha256(&t.get(&format!("/icons/{id}.png"), "").await.body)));

    // the website: apps and plugins apart
    let home = t.get("/", "").await.text();
    assert!(home.contains("kind=plugin") && !home.contains("Word Count") && home.contains("Tally"));
    let list = t.get("/?kind=plugin", "").await.text();
    assert!(list.contains("Word Count") && !list.contains("Tally"));
    let web = t.get(&format!("/app/{id}"), "").await.text();
    assert!(web.contains("<strong>words</strong>") && web.contains("read the open project") && web.contains("Manage Plugins"));
    assert!(!web.contains("starts its own programs"));

    // a new version with helper programs is marked; nonsense is refused
    let r = t.upload("/api/publish", auth, &[("changes", "Faster.")], Some(("x.zip", &plugin(id, "1.1.0", r#", "helpers""#)))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(t.get(&format!("/app/{id}"), "").await.text().contains("starts its own programs"));
    assert!(t.upload("/api/publish", auth, &[], Some(("x.zip", &plugin(id, "1.2.0", r#", "root""#)))).await.text().contains("no permission"));

    // the same after a restart, from the files
    let before = t.index().await;
    drop(t.st);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("plugins");
    let st = Store::with_key(&dir, "http://store.test/", Key::from_seed([42; 32])).unwrap();
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&st.source_file("index.json").unwrap()).unwrap(), before);
}
