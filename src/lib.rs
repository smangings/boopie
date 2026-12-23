//! `aac-broker`: an Agent Access listener that releases one credential only
//! after someone approves it on a web page, and the `boopie` management
//! console (sessions, trust model, injecting proxy). See docs/README.md.

pub mod admin_api;
pub mod admin_cli;
pub mod agent_api;
pub mod agent_cli;
pub mod audit;
pub mod broker;
pub mod bws;
pub mod canary;
pub mod client_config;
pub mod config;
pub mod config_cli;
pub mod console;
pub mod gate;
pub mod identities;
mod kill_switch;
pub mod metrics;
mod passkey;
pub mod permission;
pub mod persist;
#[cfg(target_os = "linux")]
mod process_peer;
pub mod push;
pub mod relay;
pub mod run;
pub mod safe_file;
pub mod schedule;
pub mod sealed;
pub mod secret_grant;
pub mod secret_protocol;
pub mod secret_store;
mod secret_writer;
pub mod secrets;
pub mod git_sign;
pub mod session_client;
pub mod socket;
pub mod ssh;
pub mod ssh_agent;
pub mod state_backup;
pub mod stores;
pub mod update;
pub mod util;
pub mod web;

#[cfg(test)]
mod testutil;
