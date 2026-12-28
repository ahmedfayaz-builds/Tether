pub mod agent;
pub mod cli;
pub mod config;
pub mod diag;
pub mod gui;
pub mod http;
pub mod integrations;
pub mod known_hosts;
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

pub fn banner() -> &'static str {
    "tether 0.1.0"
}
