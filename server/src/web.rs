//! The website (pages rendered here, no scripts), the publishing API and the signed
//! source's files.
//!
//! Source (what devices read): /index.json, /index.sig, /key.pub, /apps/<id>.json,
//! /icons/<id>.pbm, /pkg/<id>.<version>.pda (a Studio plugin's: .png, .zip). Website: /, /app/<id>, /author/<name>,
//! /signup, /login, /logout, /account, /publish. API: POST /api/publish and
//! GET /api/whoami with `Authorization: Bearer <token>`.

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use serde::Deserialize;
use serde_json::json;
use store_core::{fingerprint, package, plugin, Kind};

use crate::auth::{User, PASSWORD_MIN};
use crate::store::{valid_version, Shared, SUMMARY_MAX};
use store_core::CHANGES_MAX;

/// The site's own source, linked on every page (AGPL section 13). Running a changed version?
/// Point this at your source.
const SOURCE_URL: &str = "https://github.com/BatteryJuice4/Almanac-Store";

const COOKIE: &str = "almanac_session";
/// The biggest package is a plugin's (an app's are held to 4 MB when read); uploads get a
/// little room over that.
pub const UPLOAD_MAX: usize = plugin::MAX_PACKED + 1024 * 1024;

pub fn router(st: Shared) -> Router {
    Router::new()
        .route("/", get(home))
        .route("/app/{id}", get(app_page))
        .route("/app/{id}/remove", post(app_remove))
        .route("/author/{name}", get(author_page))
        .route("/icon/{file}", get(icon_png))
        .route("/signup", get(signup_page).post(signup))
        .route("/login", get(login_page).post(login))
        .route("/logout", post(logout))
        .route("/account", get(account))
        .route("/account/tokens", post(token_new))
        .route("/account/tokens/{id}/delete", post(token_delete))
        .route("/publish", get(publish_page).post(publish_form))
        .route("/api/publish", post(api_publish))
        .route("/api/whoami", get(api_whoami))
        .route("/style.css", get(style))
        .route("/index.json", get(index_json))
        .route("/index.sig", get(index_sig))
        .route("/key.pub", get(key_pub))
        .route("/apps/{file}", get(app_json))
        .route("/icons/{file}", get(icon_pbm))
        .route("/pkg/{file}", get(pkg_file))
        .layer(DefaultBodyLimit::max(UPLOAD_MAX))
        .layer(axum::middleware::map_response(security_headers))
        .with_state(st)
}

async fn security_headers(mut r: Response) -> Response {
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; img-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
    );
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    r
}

// ---------------------------------------------------------------- page helpers

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

/// Markdown to HTML, safely: raw HTML is shown as text, links go only to http(s) and
/// mailto, and pictures become links (the page loads nothing from elsewhere).
pub fn markdown(text: &str) -> String {
    use pulldown_cmark::{CowStr, Event, Options, Parser, Tag, TagEnd};
    let safe = |u: CowStr<'static>| -> CowStr<'static> {
        let l = u.to_ascii_lowercase();
        if l.starts_with("https://") || l.starts_with("http://") || l.starts_with("mailto:") {
            u
        } else {
            CowStr::Borrowed("#")
        }
    };
    let text = text.to_string();
    let events: Vec<Event<'static>> = Parser::new_ext(&text, Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH)
        .map(|e| e.into_static())
        .map(|e| match e {
            Event::Html(h) | Event::InlineHtml(h) => Event::Text(h),
            Event::Start(Tag::Link { link_type, dest_url, title, id }) => Event::Start(Tag::Link { link_type, dest_url: safe(dest_url), title, id }),
            Event::Start(Tag::Image { link_type, dest_url, title, id }) => Event::Start(Tag::Link { link_type, dest_url: safe(dest_url), title, id }),
            Event::End(TagEnd::Image) => Event::End(TagEnd::Link),
            e => e,
        })
        .collect();
    let mut out = String::new();
    pulldown_cmark::html::push_html(&mut out, events.into_iter());
    out
}

fn session_token(h: &HeaderMap) -> Option<String> {
    h.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|kv| {
        let (k, v) = kv.trim().split_once('=')?;
        (k == COOKIE).then(|| v.to_string())
    })
}

fn current(st: &Shared, h: &HeaderMap) -> Option<User> {
    st.session_user(&session_token(h)?)
}

fn page(st: &Shared, user: Option<&User>, title: &str, body: &str) -> Response {
    let name = esc(&st.name());
    let nav = match user {
        Some(u) => format!(
            "<a href=\"/publish\">Publish</a> <a href=\"/account\">{}</a> <form method=\"post\" action=\"/logout\" class=\"inline\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><button>Sign out</button></form>",
            esc(&u.name),
            esc(&u.csrf)
        ),
        None => "<a href=\"/login\">Sign in</a> <a href=\"/signup\">Make an account</a>".to_string(),
    };
    let title = if title.is_empty() { name.clone() } else { format!("{} - {name}", esc(title)) };
    let html = format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<title>{title}</title><link rel=\"stylesheet\" href=\"/style.css\"></head><body>\
<header><a class=\"brand\" href=\"/\">{name}</a><nav>{nav}</nav></header><main>{body}</main>\
<footer><p>Add this store on your Almanac: open <b>Store</b>, tap <b>Sources</b>, then <b>Add...</b>, and type <code>{url}</code>. \
Check that the key's fingerprint it shows is <code>{fp}</code>.</p>\
<p><a href=\"{SOURCE_URL}\">Source code</a> of this site (GNU Affero GPL).</p></footer></body></html>",
        url = esc(&st.url),
        fp = fingerprint(&st.key.public()),
    );
    Html(html).into_response()
}

fn error_page(st: &Shared, user: Option<&User>, code: StatusCode, msg: &str) -> Response {
    let reason = code.canonical_reason().unwrap_or("Error");
    let mut r = page(st, user, reason, &format!("<h1>{reason}</h1><p>{}</p>", esc(msg)));
    *r.status_mut() = code;
    r
}

fn redirect(to: &str) -> Response {
    Redirect::to(to).into_response()
}

fn with_cookie(mut r: Response, st: &Shared, value: &str, max_age: u64) -> Response {
    let secure = if st.url.starts_with("https://") { "; Secure" } else { "" };
    let c = format!("{COOKIE}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}");
    r.headers_mut().append(header::SET_COOKIE, HeaderValue::from_str(&c).unwrap());
    r
}

fn size_text(n: i64) -> String {
    if n < 1024 {
        format!("{n} bytes")
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{:.2} MB", n as f64 / 1048576.0)
    }
}

fn needs_text(kind: Kind, n: &str) -> &'static str {
    if kind == Kind::Plugin {
        return plugin::permission_text(n);
    }
    match n {
        "net" => "the network",
        "records" => "your Date Book, To Do and Address records",
        "tracks" => "your GPS tracks",
        "mic" => "the microphone",
        _ => "something new",
    }
}

fn app_row(a: &crate::store::AppInfo) -> String {
    let m = &a.package.manifest;
    format!(
        "<li class=\"app\"><a href=\"/app/{id}\"><img class=\"icon\" src=\"/icon/{id}.png\" alt=\"\"><span><b>{name}</b> <small>{ver}</small><br>{summary}<br><small>{author}</small></span></a></li>",
        id = esc(&a.id),
        name = esc(m["name"].as_str().unwrap_or(&a.id)),
        ver = esc(&a.latest.version),
        summary = esc(&a.latest.summary),
        author = esc(m["author"].as_str().filter(|s| !s.is_empty()).unwrap_or(&a.owner)),
    )
}

// ---------------------------------------------------------------- website

#[derive(Deserialize)]
struct HomeQ {
    q: Option<String>,
    cat: Option<String>,
    kind: Option<String>,
}

async fn home(State(st): State<Shared>, h: HeaderMap, Query(q): Query<HomeQ>) -> Response {
    let user = current(&st, &h);
    let (apps, plugins): (Vec<_>, Vec<_>) = st.apps().into_iter().partition(|a| a.package.kind == Kind::App);
    let plug = q.kind.as_deref() == Some("plugin");
    let kinds = if plugins.is_empty() && !plug {
        String::new()
    } else {
        let on = |b: bool| if b { " class=\"on\"" } else { "" };
        format!(
            "<p class=\"cats kinds\"><a href=\"/\"{}>Apps for the Almanac</a> <a href=\"/?kind=plugin\"{}>Plugins for Almanac Studio</a></p>",
            on(!plug),
            on(plug)
        )
    };
    let (apps, what) = if plug { (plugins, "plugins") } else { (apps, "apps") };
    let mut cats: Vec<String> = apps.iter().flat_map(|a| a.package.strings("categories")).collect();
    cats.sort();
    cats.dedup();
    let needle = q.q.as_deref().unwrap_or("").trim().to_lowercase();
    let cat = q.cat.as_deref().unwrap_or("");
    let shown: Vec<&crate::store::AppInfo> = apps
        .iter()
        .filter(|a| cat.is_empty() || a.package.strings("categories").iter().any(|c| c == cat))
        .filter(|a| {
            needle.is_empty() || {
                let m = &a.package.manifest;
                [a.id.as_str(), m["name"].as_str().unwrap_or(""), &a.latest.summary, m["author"].as_str().unwrap_or(""), &a.owner]
                    .iter()
                    .any(|s| s.to_lowercase().contains(&needle))
            }
        })
        .collect();
    let mut body = format!(
        "{kinds}<form class=\"search\" action=\"/\">{}<input type=\"search\" name=\"q\" value=\"{}\" placeholder=\"Search {what}\" aria-label=\"Search {what}\"><button>Search</button></form>",
        if plug { "<input type=\"hidden\" name=\"kind\" value=\"plugin\">" } else { "" },
        esc(q.q.as_deref().unwrap_or(""))
    );
    if !cats.is_empty() {
        body.push_str("<p class=\"cats\">");
        body.push_str(&format!("<a href=\"/\"{}>All</a> ", if cat.is_empty() { " class=\"on\"" } else { "" }));
        for c in &cats {
            body.push_str(&format!(
                "<a href=\"/?cat={}\"{}>{}</a> ",
                esc(&url_encode(c)),
                if c == cat { " class=\"on\"" } else { "" },
                esc(c)
            ));
        }
        body.push_str("</p>");
    }
    if shown.is_empty() {
        body.push_str(&format!("<p>No {what} {}.</p>", if apps.is_empty() { "yet" } else { "match" }));
    } else {
        body.push_str("<ul class=\"apps\">");
        for a in shown {
            body.push_str(&app_row(a));
        }
        body.push_str("</ul>");
    }
    page(&st, user.as_ref(), "", &body)
}

fn url_encode(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

async fn app_page(State(st): State<Shared>, h: HeaderMap, Path(id): Path<String>) -> Response {
    let user = current(&st, &h);
    let Some(a) = st.app(&id) else { return error_page(&st, user.as_ref(), StatusCode::NOT_FOUND, "There is no app by that name here.") };
    let m = &a.package.manifest;
    let p = &a.package;
    let name = m["name"].as_str().unwrap_or(&a.id);
    let author = m["author"].as_str().filter(|s| !s.is_empty());
    let by = match author {
        Some(au) if au != a.owner => format!("By {} &middot; published by <a href=\"/author/{}\">{}</a>", esc(au), esc(&url_encode(&a.owner)), esc(&a.owner)),
        _ => format!("By <a href=\"/author/{}\">{}</a>", esc(&url_encode(&a.owner)), esc(&a.owner)),
    };
    let plug = p.kind == Kind::Plugin;
    let ext = p.kind.ext();
    let file = format!("{}.{}.{ext}", a.id, a.latest.version);
    let mut facts = vec![
        ("Version", esc(&a.latest.version)),
        ("Updated", esc(&a.latest.published)),
        ("Size", size_text(a.latest.size)),
        ("Kind", if plug { "Plugin for Almanac Studio".into() } else if m["native"].is_string() { "Native app".into() } else { "Lua app".into() }),
    ];
    if let Some(m) = p.machines() {
        let v: Vec<_> = m.iter().map(|m| if *m == "arm" { "Arm" } else { "RISC-V" }).collect();
        facts.push(("Runs on", format!("Devices with {} processors", v.join(" or "))));
    }
    let needs = p.needs();
    facts.push((
        "Asks to use",
        if needs.is_empty() { if plug { "Nothing beyond its own commands and settings" } else { "Nothing beyond its own files" }.into() } else { needs.iter().map(|n| needs_text(p.kind, n)).collect::<Vec<_>>().join(", ") },
    ));
    for (label, need) in [("Needs parts", true), ("Can use", false)] {
        let v: Vec<_> = p.uses().iter().filter(|u| u.1 == need).map(|u| package::part_title(&u.0).to_string()).collect();
        if !v.is_empty() {
            facts.push((label, esc(&format!("{}{}", v.join(", "), if need { " (built into the device, or from a module)" } else { "" }))));
        }
    }
    let mut system = if plug { format!("Almanac Studio with plugin version {}", p.api()) } else { format!("pda.h {}", p.api()) };
    if let Some(r) = m["revision"].as_i64() {
        system.push_str(&format!(", revision {r} or later"));
    }
    facts.push(("Needs", esc(&system)));
    if let Some(l) = m["licence"].as_str().filter(|_| plug) {
        facts.push(("Licence", esc(l)));
    }
    for (label, key) in [("Languages", "languages"), ("Categories", "categories")] {
        let v = p.strings(key);
        if !v.is_empty() {
            facts.push((label, esc(&v.join(", "))));
        }
    }
    let facts: String = facts.iter().map(|(k, v)| format!("<tr><th>{k}</th><td>{v}</td></tr>")).collect();
    let versions: String = st
        .versions(&a.id)
        .iter()
        .map(|v| {
            let file = format!("{}.{}.{ext}", a.id, v.version);
            let line = format!(
                "{} &middot; {} &middot; {} &middot; <a href=\"/pkg/{f}\">download</a>",
                esc(&v.version),
                esc(&v.published),
                size_text(v.size),
                f = esc(&file)
            );
            if v.changes.is_empty() {
                format!("<li>{line}</li>")
            } else {
                format!("<li><details><summary>{line}</summary><div class=\"changes\">{}</div></details></li>", markdown(&v.changes))
            }
        })
        .collect();
    let whats_new = if a.latest.changes.is_empty() {
        String::new()
    } else {
        format!(
            "<details class=\"new\"><summary>What's new in {}</summary><div class=\"changes\">{}</div></details>",
            esc(&a.latest.version),
            markdown(&a.latest.changes)
        )
    };
    let mut body = format!(
        "<div class=\"head\"><img class=\"icon big\" src=\"/icon/{id}.png\" alt=\"\"><div><h1>{name}</h1><p class=\"summary\">{summary}</p><p class=\"by\">{by}</p></div></div>\
<p><a class=\"button\" href=\"/pkg/{file}\">Download {file}</a></p>\
{own}{whats_new}<div class=\"desc\">{desc}</div><table class=\"facts\">{facts}</table>\
<h2>Installing it</h2>{how}\
<h2>Versions</h2><p>{any}</p><ul class=\"versions\">{versions}</ul>",
        own = if plug && needs.iter().any(|n| n == "helpers") {
            "<p class=\"note\"><b>This plugin starts its own programs.</b> Almanac Studio can't hold them back: install it only if you trust its author.</p>"
        } else {
            ""
        },
        how = if plug {
            format!(
                "<p>In Almanac Studio, open <b>Plugins &gt; Manage Plugins...</b>, choose <b>Browse</b> (with this store added under Stores: <code>{}</code>) and install <b>{}</b>. \
Or unpack the downloaded file and drop its folder on Studio's window.</p>",
                esc(&st.url),
                esc(name)
            )
        } else {
            format!(
                "<p>On your Almanac, open <b>Store</b> (with this store added: see below) and tap <b>{}</b>. \
Or copy the downloaded file into the <code>PDA/apps/</code> folder on its card: it is installed the next time the Almanac starts.</p>",
                esc(name)
            )
        },
        any = if plug { "Almanac Studio can install any of these." } else { "An Almanac's Store can install any of these: choose it under Version on the app's page." },
        id = esc(&a.id),
        name = esc(name),
        summary = esc(&a.latest.summary),
        file = esc(&file),
        desc = markdown(&a.latest.description),
    );
    if let Some(u) = user.as_ref().filter(|u| u.name.eq_ignore_ascii_case(&a.owner)) {
        body.push_str(&format!(
            "<h2>Yours</h2><p>Publish a new version from <a href=\"/publish\">Publish</a>. Taking it out of the store leaves it on devices that have it.</p>\
<form method=\"post\" action=\"/app/{}/remove\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><button>Take it out of the store</button></form>",
            esc(&a.id),
            esc(&u.csrf)
        ));
    }
    page(&st, user.as_ref(), name, &body)
}

#[derive(Deserialize)]
struct CsrfForm {
    csrf: String,
}

async fn app_remove(State(st): State<Shared>, h: HeaderMap, Path(id): Path<String>, Form(f): Form<CsrfForm>) -> Response {
    let Some(u) = current(&st, &h).filter(|u| u.csrf == f.csrf) else { return redirect("/login") };
    match st.remove(&id, Some(u.id), false) {
        Ok(()) => redirect("/account"),
        Err(e) => error_page(&st, Some(&u), StatusCode::BAD_REQUEST, &e),
    }
}

async fn author_page(State(st): State<Shared>, h: HeaderMap, Path(name): Path<String>) -> Response {
    let user = current(&st, &h);
    let apps: Vec<_> = st.apps().into_iter().filter(|a| a.owner.eq_ignore_ascii_case(&name)).collect();
    if apps.is_empty() {
        return error_page(&st, user.as_ref(), StatusCode::NOT_FOUND, "No apps by that author here.");
    }
    let owner = apps[0].owner.clone();
    let rows: String = apps.iter().map(app_row).collect();
    page(&st, user.as_ref(), &owner, &format!("<h1>{}</h1><ul class=\"apps\">{rows}</ul>", esc(&owner)))
}

async fn icon_png(State(st): State<Shared>, Path(file): Path<String>) -> Response {
    let id = file.strip_suffix(".png").unwrap_or("");
    if !package::valid_any_id(id) {
        return (StatusCode::NOT_FOUND, "not found\n").into_response();
    }
    let png = match st.source_file(&format!("icons/{id}.png")) {
        Some(p) => Some(p), // a plugin's, a PNG as it came
        None => st.source_file(&format!("icons/{id}.pbm")).and_then(|p| crate::png::pbm_to_png(&p)),
    };
    match png {
        Some(b) => ([(header::CONTENT_TYPE, "image/png"), (header::CACHE_CONTROL, "max-age=3600")], b).into_response(),
        // no icon: a plain frame, as the launcher draws for an app without one
        None => ([(header::CONTENT_TYPE, "image/png")], crate::png::pbm_to_png(DEFAULT_ICON).unwrap()).into_response(),
    }
}

const DEFAULT_ICON: &[u8] = b"P1 8 8 11111111 10000001 10000001 10000001 10000001 10000001 10000001 11111111";

async fn style() -> Response {
    ([(header::CONTENT_TYPE, "text/css"), (header::CACHE_CONTROL, "max-age=3600")], include_str!("style.css")).into_response()
}

// ---------------------------------------------------------------- accounts

#[derive(Deserialize, Default)]
struct AccountForm {
    email: String,
    #[serde(default)]
    name: String,
    password: String,
}

fn signup_body(error: &str, f: &AccountForm) -> String {
    format!(
        "<h1>Make an account</h1>{}<p>An account lets you publish apps. Your author name is shown on your apps' pages; your email is not.</p>\
<form method=\"post\" action=\"/signup\" class=\"stack\">\
<label>Email <input type=\"email\" name=\"email\" required value=\"{}\" autocomplete=\"email\"></label>\
<label>Author name <input name=\"name\" required minlength=\"2\" maxlength=\"32\" value=\"{}\"></label>\
<label>Password (at least {PASSWORD_MIN} characters) <input type=\"password\" name=\"password\" required minlength=\"{PASSWORD_MIN}\" autocomplete=\"new-password\"></label>\
<button>Make the account</button></form>",
        error_box(error),
        esc(&f.email),
        esc(&f.name)
    )
}

fn error_box(e: &str) -> String {
    if e.is_empty() {
        String::new()
    } else {
        format!("<p class=\"error\">{}</p>", esc(e))
    }
}

async fn signup_page(State(st): State<Shared>, h: HeaderMap) -> Response {
    let user = current(&st, &h);
    page(&st, user.as_ref(), "Make an account", &signup_body("", &AccountForm::default()))
}

async fn signup(State(st): State<Shared>, Form(f): Form<AccountForm>) -> Response {
    let st2 = st.clone();
    let (email, name, pw) = (f.email.trim().to_string(), f.name.trim().to_string(), f.password.clone());
    let r = tokio::task::spawn_blocking(move || st2.sign_up(&email, &name, &pw)).await.unwrap();
    match r {
        Ok(id) => {
            let token = st.new_session(id);
            with_cookie(redirect("/account"), &st, &token, crate::auth::SESSION_DAYS * 86400)
        }
        Err(e) => page(&st, None, "Make an account", &signup_body(&e, &f)),
    }
}

fn login_body(error: &str, email: &str) -> String {
    format!(
        "<h1>Sign in</h1>{}<form method=\"post\" action=\"/login\" class=\"stack\">\
<label>Email <input type=\"email\" name=\"email\" required value=\"{}\" autocomplete=\"email\"></label>\
<label>Password <input type=\"password\" name=\"password\" required autocomplete=\"current-password\"></label>\
<button>Sign in</button></form><p>No account? <a href=\"/signup\">Make one</a>.</p>",
        error_box(error),
        esc(email)
    )
}

async fn login_page(State(st): State<Shared>, h: HeaderMap) -> Response {
    let user = current(&st, &h);
    page(&st, user.as_ref(), "Sign in", &login_body("", ""))
}

async fn login(State(st): State<Shared>, Form(f): Form<AccountForm>) -> Response {
    let st2 = st.clone();
    let (email, pw) = (f.email.trim().to_string(), f.password.clone());
    let r = tokio::task::spawn_blocking(move || st2.sign_in(&email, &pw)).await.unwrap();
    match r {
        Ok(id) => {
            let token = st.new_session(id);
            with_cookie(redirect("/account"), &st, &token, crate::auth::SESSION_DAYS * 86400)
        }
        Err(e) => {
            let mut r = page(&st, None, "Sign in", &login_body(&e, &f.email));
            *r.status_mut() = StatusCode::UNAUTHORIZED;
            r
        }
    }
}

async fn logout(State(st): State<Shared>, h: HeaderMap, Form(f): Form<CsrfForm>) -> Response {
    if let (Some(t), Some(u)) = (session_token(&h), current(&st, &h)) {
        if u.csrf == f.csrf {
            st.end_session(&t);
        }
    }
    with_cookie(redirect("/"), &st, "", 0)
}

fn account_body(st: &Shared, u: &User, new_token: Option<&str>, error: &str) -> String {
    let apps: String = st
        .apps_of(u.id)
        .iter()
        .map(|(id, removed)| {
            let state = match removed {
                0 => "",
                1 => " (taken out by you: publish a new version to bring it back)",
                _ => " (taken down by the store)",
            };
            format!("<li><a href=\"/app/{id}\">{id}</a>{state}</li>", id = esc(id))
        })
        .collect();
    let apps = if apps.is_empty() { "<p>None yet. <a href=\"/publish\">Publish one</a>.</p>".to_string() } else { format!("<ul>{apps}</ul>") };
    let tokens: String = st
        .tokens(u.id)
        .iter()
        .map(|(id, name, created, used)| {
            format!(
                "<li>{} &middot; made {} &middot; {} <form method=\"post\" action=\"/account/tokens/{id}/delete\" class=\"inline\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><button>Delete</button></form></li>",
                esc(name),
                esc(created),
                used.as_deref().map(|d| format!("last used {}", esc(d))).unwrap_or_else(|| "never used".into()),
                esc(&u.csrf)
            )
        })
        .collect();
    let shown = match new_token {
        Some(t) => format!("<p class=\"note\">Your new token (shown only now: copy it into Almanac Studio's Publish settings):<br><code class=\"token\">{}</code></p>", esc(t)),
        None => String::new(),
    };
    format!(
        "<h1>{name}</h1><p>Signed in as {email}.</p><h2>Your apps</h2>{apps}\
<h2>API tokens</h2><p>A token lets Almanac Studio publish for you. Anyone with one can publish your apps: delete any you no longer use.</p>{shown}{err}<ul>{tokens}</ul>\
<form method=\"post\" action=\"/account/tokens\" class=\"inline\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<input name=\"name\" placeholder=\"Token name, such as Studio on my laptop\" maxlength=\"40\" required aria-label=\"Token name\"> <button>Make a token</button></form>",
        name = esc(&u.name),
        email = esc(&u.email),
        err = error_box(error),
        csrf = esc(&u.csrf),
    )
}

async fn account(State(st): State<Shared>, h: HeaderMap) -> Response {
    let Some(u) = current(&st, &h) else { return redirect("/login") };
    page(&st, Some(&u), "Your account", &account_body(&st, &u, None, ""))
}

#[derive(Deserialize)]
struct TokenForm {
    csrf: String,
    name: String,
}

async fn token_new(State(st): State<Shared>, h: HeaderMap, Form(f): Form<TokenForm>) -> Response {
    let Some(u) = current(&st, &h).filter(|u| u.csrf == f.csrf) else { return redirect("/login") };
    let mut r = match st.new_token(u.id, &f.name) {
        Ok(t) => page(&st, Some(&u), "Your account", &account_body(&st, &u, Some(&t), "")),
        Err(e) => page(&st, Some(&u), "Your account", &account_body(&st, &u, None, &e)),
    };
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

async fn token_delete(State(st): State<Shared>, h: HeaderMap, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> Response {
    let Some(u) = current(&st, &h).filter(|u| u.csrf == f.csrf) else { return redirect("/login") };
    st.delete_token(u.id, id);
    redirect("/account")
}

// ---------------------------------------------------------------- publishing

#[derive(Default)]
struct Upload {
    file_name: String,
    data: Vec<u8>,
    notes: String,
    changes: String,
    id: String,
    csrf: String,
}

async fn read_upload(mut mp: Multipart) -> Result<Upload, String> {
    let mut u = Upload::default();
    while let Some(f) = mp.next_field().await.map_err(|e| format!("the upload failed: {e}"))? {
        let name = f.name().unwrap_or("").to_string();
        match name.as_str() {
            "package" => {
                u.file_name = f.file_name().unwrap_or("").to_string();
                u.data = f.bytes().await.map_err(|e| format!("the upload failed: {e}"))?.to_vec();
            }
            "notes" => u.notes = f.text().await.map_err(|e| e.to_string())?,
            "changes" => u.changes = f.text().await.map_err(|e| e.to_string())?,
            "id" => u.id = f.text().await.map_err(|e| e.to_string())?,
            "csrf" => u.csrf = f.text().await.map_err(|e| e.to_string())?,
            _ => {}
        }
    }
    if u.data.is_empty() {
        return Err("choose a package file to publish".into());
    }
    Ok(u)
}

fn publish_body(u: &User, error: &str, notes: &str, changes: &str, id: &str) -> String {
    format!(
        "<h1>Publish an app or a plugin</h1>{err}<p>Choose the app's <code>.pda</code> file (Almanac Studio's Make Package File, <code>cargo pda pack</code> or \
<code>tools/mkpda.py</code> make one). A plugin for Almanac Studio is a <code>.zip</code> of its folder; Studio's Publish to Store does it for you. \
It is checked as an Almanac or Studio checks it, and if it passes it is in the store straight away. \
The first account to publish an id owns it; each new version must have a higher <code>\"version\"</code> in its manifest.</p>\
<form method=\"post\" action=\"/publish\" enctype=\"multipart/form-data\" class=\"stack\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<label>Package <input type=\"file\" name=\"package\" accept=\".pda,.zip\" required></label>\
<label>App id (left empty, it comes from the file's name: <code>tally.pda</code> is <code>tally</code>; a plugin has its own) <input name=\"id\" maxlength=\"40\" value=\"{id}\"></label>\
<label>Notes: the first paragraph is the summary (up to {SUMMARY_MAX} characters), the rest the description, in Markdown. \
Leave them empty to keep the last version's, or for a plugin to use its own description and README.md.<textarea name=\"notes\" rows=\"12\">{notes}</textarea></label>\
<label>What's new in this version (Markdown, up to {CHANGES_MAX} bytes; may be empty). The Store shows it with the update.\
<textarea name=\"changes\" rows=\"6\" maxlength=\"{CHANGES_MAX}\">{changes}</textarea></label>\
<button>Publish</button></form>",
        err = error_box(error),
        csrf = esc(&u.csrf),
        id = esc(id),
        notes = esc(notes),
        changes = esc(changes),
    )
}

async fn publish_page(State(st): State<Shared>, h: HeaderMap) -> Response {
    let Some(u) = current(&st, &h) else { return redirect("/login") };
    page(&st, Some(&u), "Publish", &publish_body(&u, "", "", "", ""))
}

async fn do_publish(st: &Shared, account: i64, up: Upload) -> Result<(String, String), String> {
    let st = st.clone();
    tokio::task::spawn_blocking(move || {
        let notes = Some(up.notes.as_str());
        st.publish(account, Some(up.id.as_str()), &up.file_name, &up.data, notes, Some(up.changes.as_str()))
    })
    .await
    .map_err(|e| e.to_string())?
}

async fn publish_form(State(st): State<Shared>, h: HeaderMap, mp: Multipart) -> Response {
    let Some(u) = current(&st, &h) else { return redirect("/login") };
    let up = match read_upload(mp).await {
        Ok(up) => up,
        Err(e) => return page(&st, Some(&u), "Publish", &publish_body(&u, &e, "", "", "")),
    };
    if up.csrf != u.csrf {
        return redirect("/login");
    }
    let (notes, changes, id) = (up.notes.clone(), up.changes.clone(), up.id.clone());
    match do_publish(&st, u.id, up).await {
        Ok((id, _)) => redirect(&format!("/app/{id}")),
        Err(e) => {
            let mut r = page(&st, Some(&u), "Publish", &publish_body(&u, &e, &notes, &changes, &id));
            *r.status_mut() = StatusCode::BAD_REQUEST;
            r
        }
    }
}

fn bearer(st: &Shared, h: &HeaderMap) -> Option<i64> {
    let v = h.get(header::AUTHORIZATION)?.to_str().ok()?;
    st.token_user(v.strip_prefix("Bearer ")?.trim())
}

fn api_error(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({ "error": msg }))).into_response()
}

async fn api_publish(State(st): State<Shared>, h: HeaderMap, mp: Multipart) -> Response {
    let Some(account) = bearer(&st, &h) else { return api_error(StatusCode::UNAUTHORIZED, "a valid API token is needed (Authorization: Bearer ...)") };
    let up = match read_upload(mp).await {
        Ok(up) => up,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, &e),
    };
    match do_publish(&st, account, up).await {
        Ok((id, version)) => Json(json!({ "id": id, "version": version, "page": format!("{}app/{id}", st.url) })).into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, &e),
    }
}

async fn api_whoami(State(st): State<Shared>, h: HeaderMap) -> Response {
    let Some(account) = bearer(&st, &h) else { return api_error(StatusCode::UNAUTHORIZED, "a valid API token is needed") };
    let name: String = st.db.lock().unwrap().query_row("SELECT name FROM accounts WHERE id = ?1", [account], |r| r.get(0)).unwrap_or_default();
    Json(json!({ "name": name, "store": st.name(), "url": st.url })).into_response()
}

// ---------------------------------------------------------------- the source

fn source(st: &Shared, path: &str, kind: &'static str) -> Response {
    match st.source_file(path) {
        Some(b) => ([(header::CONTENT_TYPE, kind), (header::CACHE_CONTROL, "no-cache")], Bytes::from(b)).into_response(),
        None => (StatusCode::NOT_FOUND, "not found\n").into_response(),
    }
}

async fn index_json(State(st): State<Shared>) -> Response {
    source(&st, "index.json", "application/json")
}

async fn index_sig(State(st): State<Shared>) -> Response {
    source(&st, "index.sig", "application/octet-stream")
}

async fn key_pub(State(st): State<Shared>) -> Response {
    source(&st, "key.pub", "text/plain")
}

async fn app_json(State(st): State<Shared>, Path(file): Path<String>) -> Response {
    match file.strip_suffix(".json").filter(|id| package::valid_any_id(id)) {
        Some(id) => source(&st, &format!("apps/{id}.json"), "application/json"),
        None => (StatusCode::NOT_FOUND, "not found\n").into_response(),
    }
}

async fn icon_pbm(State(st): State<Shared>, Path(file): Path<String>) -> Response {
    match file.rsplit_once('.').filter(|(id, _)| package::valid_any_id(id)) {
        Some((id, "pbm")) => source(&st, &format!("icons/{id}.pbm"), "image/x-portable-bitmap"),
        Some((id, "png")) => source(&st, &format!("icons/{id}.png"), "image/png"),
        _ => (StatusCode::NOT_FOUND, "not found\n").into_response(),
    }
}

async fn pkg_file(State(st): State<Shared>, Path(file): Path<String>) -> Response {
    let not_found = || (StatusCode::NOT_FOUND, "not found\n").into_response();
    let Some((stem, ext)) = file.rsplit_once('.') else { return not_found() };
    let Some((id, version)) = stem.split_once('.') else { return not_found() };
    if !package::valid_any_id(id) || !valid_version(version) {
        return not_found();
    }
    let Some(kind) = st.listed().iter().find(|(a, _, k)| a == id && k.ext() == ext).map(|l| l.2) else { return not_found() };
    match tokio::fs::read(st.package_path(kind, id, version)).await {
        Ok(b) => (
            [
                (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{file}\"")),
                (header::CACHE_CONTROL, "max-age=86400".to_string()),
            ],
            b,
        )
            .into_response(),
        Err(_) => not_found(),
    }
}
