//! `aac-broker`: an Agent Access listener that releases one credential only
//! after someone approves it on a web page, and the `boopie` management
//! console (sessions, trust model, injecting proxy). See the README.

pub mod audit;
pub mod broker;
pub mod config;
pub mod console;
pub mod gate;
pub mod permission;
pub mod persist;
pub mod push;
pub mod relay;
pub mod secrets;
pub mod socket;
pub mod stores;
pub mod util;
pub mod web;

#[cfg(test)]
mod testutil;
