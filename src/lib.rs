//! `aac-broker`: an Agent Access listener that releases one credential only
//! after someone approves it on a web page, and the `boopie` management
//! console (sessions, trust model, injecting proxy, SSH and git signing).
//! See the README.

pub mod agent_api;
pub mod agent_cli;
pub mod audit;
pub mod broker;
pub mod bws;
pub mod config;
pub mod console;
pub mod gate;
pub mod git_sign;
pub mod identities;
pub mod permission;
pub mod persist;
pub mod push;
pub mod relay;
pub mod run;
pub mod safe_file;
pub mod sealed;
pub mod secret_grant;
pub mod secret_protocol;
pub mod secrets;
pub mod socket;
pub mod ssh;
pub mod ssh_agent;
pub mod stores;
pub mod util;
pub mod web;

#[cfg(test)]
mod testutil;
