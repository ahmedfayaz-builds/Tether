pub mod agent;
pub mod cli;
pub mod config;
pub mod device_creds;
pub mod diag;
pub mod editor;
pub mod gui;
pub mod http;
pub mod integrations;
pub mod known_hosts;
pub mod netscan;
pub mod nfs;
pub mod ppk;
pub mod rawterm;
pub mod share;
pub mod ssh;
pub mod telnet;
pub mod terminal;
pub mod tftp;
pub mod ui;
pub mod vault;
pub mod x11;
pub mod xserver;

pub fn banner() -> &'static str {
    concat!("tether ", env!("CARGO_PKG_VERSION"))
}
