//! The Almanac app store's server and website (the OS's docs/store.md, step 4).

pub mod auth;
pub mod png;
pub mod store;
pub mod web;

pub use store::{Shared, Store};
pub use web::router;
