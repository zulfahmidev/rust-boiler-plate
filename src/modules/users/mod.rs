pub mod model;
mod repo;
mod routes;
mod service;

pub use routes::router;
pub use service::{
    create, credentials_by_email, lock_credentials, password_hash, replace_password_hash,
};
