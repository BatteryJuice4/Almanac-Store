//! almanac-server: the Almanac app store's server and website.
//!
//!   almanac-server init DATA_DIR [--name NAME]
//!       a new store in DATA_DIR: its database and its key (store.key: the secret that
//!       signs the catalog; keep it safe and back it up)
//!   almanac-server serve DATA_DIR [--listen ADDR:PORT] [--url PUBLIC_URL]
//!       the website, the publishing API and the signed source devices read; PUBLIC_URL
//!       (default http://ADDR:PORT/) is the address people add on their Almanacs
//!   almanac-server dev DATA_DIR [--listen ADDR:PORT] [--seed DIR]
//!       a store for testing on this computer: made if missing, with a test account and
//!       API token (kept in DATA_DIR/dev-account.txt), the .pda files in DIR published
//!       (with <id>.md beside them as notes), a script for the simulator
//!       (DATA_DIR/simulator.txt), then served; it prints how to use it
//!   almanac-server remove DATA_DIR ID
//!       takes an app down (its owner can't publish it again)
//!   almanac-server disable DATA_DIR EMAIL
//!       turns an account off and takes its apps out of the source

mod dev;

use std::path::Path;
use std::process::ExitCode;

use store_core::fingerprint;
use store_server::{router, Store};

const USAGE: &str = "usage:
  almanac-server init DATA_DIR [--name NAME]
  almanac-server serve DATA_DIR [--listen ADDR:PORT] [--url PUBLIC_URL]
  almanac-server dev DATA_DIR [--listen ADDR:PORT] [--seed DIR]
  almanac-server remove DATA_DIR ID
  almanac-server disable DATA_DIR EMAIL";

pub(crate) fn option<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match (args.first().map(String::as_str), args.get(1)) {
        (Some("init"), Some(dir)) => init(dir, &args[2..]),
        (Some("serve"), Some(dir)) => serve(dir, &args[2..]),
        (Some("dev"), Some(dir)) => dev::run(dir, &args[2..]),
        (Some("remove"), Some(dir)) if args.len() == 3 => {
            Store::open(Path::new(dir), "http://localhost/").and_then(|st| st.remove(&args[2], None, true)).map(|()| println!("{}: taken down", args[2]))
        }
        (Some("disable"), Some(dir)) if args.len() == 3 => {
            Store::open(Path::new(dir), "http://localhost/").and_then(|st| st.disable(&args[2])).map(|()| println!("{}: turned off", args[2]))
        }
        _ => Err(USAGE.into()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("almanac-server: {e}");
            ExitCode::FAILURE
        }
    }
}

fn init(dir: &str, args: &[String]) -> Result<(), String> {
    let name = option(args, "--name").unwrap_or("Almanac Store");
    let key = Store::init(Path::new(dir), name)?;
    println!("{dir}: a new store, \"{name}\"");
    println!("{dir}/store.key: its secret key (keep it safe, back it up, never publish it)");
    println!("fingerprint: {}", fingerprint(&key.public()));
    Ok(())
}

fn serve(dir: &str, args: &[String]) -> Result<(), String> {
    let listen = option(args, "--listen").unwrap_or("127.0.0.1:8080");
    let url = option(args, "--url").map(str::to_string).unwrap_or_else(|| format!("http://{listen}/"));
    let st = Store::open(Path::new(dir), &url)?;
    println!("{}: {url}", st.name());
    println!("fingerprint: {}", fingerprint(&st.key.public()));
    run_server(st, listen)
}

pub(crate) fn run_server(st: store_server::Shared, listen: &str) -> Result<(), String> {
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(async {
        let l = tokio::net::TcpListener::bind(listen).await.map_err(|e| format!("{listen}: {e}"))?;
        axum::serve(l, router(st)).await.map_err(|e| e.to_string())
    })
}
