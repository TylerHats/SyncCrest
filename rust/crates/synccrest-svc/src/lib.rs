pub mod agent;
pub mod platform;
pub mod server;
#[cfg(windows)]
pub mod service_win;
#[cfg(windows)]
pub mod sspi_win;
pub mod tls;
pub mod turnbuckle_ipc;

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
